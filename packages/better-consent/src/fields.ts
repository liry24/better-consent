/* oxlint-disable no-await-in-loop -- Field validators and resolvers run in declaration order before any DB writes. */
import type { DBFieldAttribute, DBPrimitive } from '@better-auth/core/db'
import type { StandardSchemaV1 } from '@standard-schema/spec'
import { APIError } from 'better-auth/api'

import type { ConsentField, ConsentFields, ConsentResolveContext } from './types'

export const DEFAULT_MAX_FIELD_BYTES = 65_536

const forbiddenKeys = new Set(['__proto__', 'prototype', 'constructor'])
const maxJsonDepth = 20
const maxJsonNodes = 10_000

function invalidFields(message: string): never {
    throw new APIError('BAD_REQUEST', { code: 'CONSENT_INVALID_FIELDS', message })
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) return false
    const proto: unknown = Object.getPrototypeOf(value)
    return proto === Object.prototype || proto === null
}

type JSONScalar = string | number | boolean | null
type JSONContainer = Record<string, unknown> | unknown[]
type JSONResult = { ok: true; value: JSONScalar | JSONContainer } | { ok: false }

export function normalizeJsonValue(
    value: unknown,
    seen = new Set<object>(),
    depth = 0,
    budget = { count: 0 },
): JSONResult {
    if (depth > maxJsonDepth || ++budget.count > maxJsonNodes) return { ok: false }
    if (value === null || typeof value === 'string' || typeof value === 'boolean') return { ok: true, value }
    if (typeof value === 'number') return Number.isFinite(value) ? { ok: true, value } : { ok: false }
    if (typeof value !== 'object' || seen.has(value)) return { ok: false }
    seen.add(value)
    try {
        if (Array.isArray(value)) {
            if (
                Object.getPrototypeOf(value) !== Array.prototype ||
                Reflect.ownKeys(value).length !== value.length + 1
            ) {
                return { ok: false }
            }
            const out: unknown[] = []
            for (let index = 0; index < value.length; index++) {
                const descriptor = Object.getOwnPropertyDescriptor(value, String(index))
                if (!descriptor || !descriptor.enumerable || !('value' in descriptor)) {
                    return { ok: false }
                }
                const child = normalizeJsonValue(descriptor.value, seen, depth + 1, budget)
                if (!child.ok) return { ok: false }
                out.push(child.value)
            }
            return { ok: true, value: out }
        }
        if (isPlainObject(value)) {
            const out: Record<string, unknown> = {}
            for (const key of Reflect.ownKeys(value)) {
                if (typeof key !== 'string' || forbiddenKeys.has(key)) {
                    return { ok: false }
                }
                const descriptor = Object.getOwnPropertyDescriptor(value, key)
                if (!descriptor || !descriptor.enumerable || !('value' in descriptor)) {
                    return { ok: false }
                }
                if (descriptor.value === undefined) {
                    if (++budget.count > maxJsonNodes) return { ok: false }
                    continue
                }
                const child = normalizeJsonValue(descriptor.value, seen, depth + 1, budget)
                if (!child.ok) return { ok: false }
                out[key] = child.value
            }
            return { ok: true, value: out }
        }
        return { ok: false }
    } finally {
        seen.delete(value)
    }
}

export function normalizeJsonContainer(value: unknown): JSONContainer | undefined {
    const result = normalizeJsonValue(value)
    return result.ok && result.value !== null && typeof result.value === 'object' ? result.value : undefined
}

export function normalizeRevisionsMap(value: unknown): Record<string, string> | null {
    if (value === undefined || value === null) return null
    if (!isPlainObject(value) || Reflect.ownKeys(value).length !== Object.keys(value).length) {
        throw new Error('Invalid revisions map: expected a plain object')
    }
    const entries = Object.entries(value)
    if (entries.length === 0) throw new Error('Invalid revisions map: cannot be empty')
    const out: Record<string, string> = {}
    for (const [variant, revision] of entries) {
        if (forbiddenKeys.has(variant) || !variant.length || variant.length > 64) {
            throw new Error(`Invalid revisions variant key: ${variant}`)
        }
        if (typeof revision !== 'string' || !revision.length || revision.length > 512) {
            throw new Error(`Invalid revision value for variant: ${variant}`)
        }
        out[variant] = revision
    }
    return out
}

export function matchesFieldType(value: unknown, field: DBFieldAttribute): boolean {
    if (value === null || value === undefined) return field.required === false
    if (Array.isArray(field.type)) return typeof value === 'string' && field.type.includes(value)
    switch (field.type) {
        case 'string':
            return typeof value === 'string'
        case 'number':
            return Number.isFinite(value)
        case 'boolean':
            return typeof value === 'boolean'
        case 'date':
            return value instanceof Date && Number.isFinite(value.getTime())
        case 'json':
            return normalizeJsonContainer(value) !== undefined
        case 'string[]':
            return (
                Array.isArray(value) && normalizeJsonValue(value).ok && value.every((item) => typeof item === 'string')
            )
        case 'number[]':
            return Array.isArray(value) && normalizeJsonValue(value).ok && value.every((item) => Number.isFinite(item))
        default:
            return false
    }
}

async function runValidator(validator: StandardSchemaV1, value: unknown): Promise<unknown> {
    let result: StandardSchemaV1.Result<unknown>
    try {
        result = await validator['~standard'].validate(value)
    } catch {
        throw new APIError('INTERNAL_SERVER_ERROR', {
            code: 'CONSENT_SCHEMA_ERROR',
            message: 'Consent field validator failed',
        })
    }
    if (result.issues) invalidFields('Consent field failed validation')
    return result.value
}

export function checkPayloadSize(value: unknown, maxBytes: number): void {
    try {
        const serialized = JSON.stringify(value)
        if (serialized !== undefined && new TextEncoder().encode(serialized).length <= maxBytes) return
    } catch {
        // Non-serializable inputs fail below.
    }
    invalidFields('Consent fields payload is not serializable or exceeds size limit')
}

export function wrapJsonFieldOutput(field: DBFieldAttribute): DBFieldAttribute {
    if (!['json', 'string[]', 'number[]'].includes(String(field.type))) return field
    const existingOutput = field.transform?.output
    return {
        ...field,
        transform: {
            ...field.transform,
            output: async (stored: DBPrimitive): Promise<DBPrimitive> => {
                if ((stored === null || (field.type === 'json' && stored === 'null')) && field.required === false) {
                    return null
                }
                const transformed = existingOutput ? await existingOutput(stored) : stored
                if (typeof transformed !== 'string') return transformed
                // Prevent Better Auth core fallback JSON parsing from turning ISO date strings inside JSON into Date objects.
                try {
                    const parsed: unknown = JSON.parse(transformed)
                    if (field.type === 'json' && parsed === null && field.required === false) return null
                    const normalized = normalizeJsonContainer(parsed)
                    if (normalized !== undefined) return normalized
                } catch {
                    // Retain native adapter handling if non-JSON string was stored by custom transform.
                }
                return transformed
            },
        },
    }
}

const normalizedCol = (name: string) => name.replace(/([a-z0-9])([A-Z])/gu, '$1_$2').toLowerCase()

export function validateAndWrapCustomFields<TContext>(
    rawFields: ConsentFields<TContext> | undefined,
    baseFields: Record<string, DBFieldAttribute>,
    label: string,
    allowResolve = true,
): { logical: ConsentFields<TContext>; schemaFields: Record<string, DBFieldAttribute> } {
    const logical: ConsentFields<TContext> = {}
    const schemaFields: Record<string, DBFieldAttribute> = {}
    const reservedLogical = new Set(
        ['id', ...Object.keys(baseFields), ...Object.getOwnPropertyNames(Object.prototype), 'prototype'].map((key) =>
            key.toLowerCase(),
        ),
    )
    const basePhysical = ['id', ...Object.entries(baseFields).map(([key, attr]) => attr.fieldName ?? key)]
    if (new Set(basePhysical.map(normalizedCol)).size !== basePhysical.length) {
        throw new Error(`Colliding ${label} base column mappings`)
    }
    const physicalCols = new Set(basePhysical.map((column) => column.toLowerCase()))
    const normalizedCols = new Set(basePhysical.map(normalizedCol))

    if (rawFields === undefined) return { logical, schemaFields }
    if (!isPlainObject(rawFields)) throw new Error(`Invalid ${label} fields configuration`)

    for (const [key, rawField] of Object.entries(rawFields)) {
        if (!isPlainObject(rawField)) throw new Error(`Invalid ${label} field definition: ${key}`)
        const column = rawField.fieldName ?? key
        if (
            !/^[a-zA-Z][a-zA-Z0-9_]{0,47}$/u.test(key) ||
            reservedLogical.has(key.toLowerCase()) ||
            !/^[a-zA-Z][a-zA-Z0-9_]{0,47}$/u.test(column) ||
            physicalCols.has(column.toLowerCase()) ||
            normalizedCols.has(normalizedCol(column))
        ) {
            throw new Error(`Unsafe or colliding ${label} field: ${key}`)
        }
        reservedLogical.add(key.toLowerCase())
        physicalCols.add(column.toLowerCase())
        normalizedCols.add(normalizedCol(column))

        if (
            rawField.bigint ||
            !(Array.isArray(rawField.type)
                ? rawField.type.length > 0 && rawField.type.every((v) => typeof v === 'string')
                : ['string', 'number', 'boolean', 'date', 'json', 'string[]', 'number[]'].includes(rawField.type))
        ) {
            throw new Error(`Unsupported ${label} field storage type: ${key}`)
        }
        if (rawField.validate && rawField.validator?.input) {
            throw new Error(`Conflicting ${label} input validators on field: ${key}`)
        }
        if (rawField.resolve !== undefined) {
            if (!allowResolve) {
                throw new Error(`${label} fields do not support resolve: ${key}`)
            }
            if (typeof rawField.resolve !== 'function') {
                throw new Error(`Invalid resolve handler on ${label} field: ${key}`)
            }
            if (rawField.input !== false) {
                throw new Error(`${label} resolve requires input: false on field: ${key}`)
            }
        }
        const required = rawField.required !== false
        if (
            rawField.input === false &&
            required &&
            rawField.defaultValue === undefined &&
            rawField.resolve === undefined
        ) {
            throw new Error(`Required non-input ${label} field needs a defaultValue or resolve: ${key}`)
        }

        const field: ConsentField<TContext> = {
            ...rawField,
            required,
            ...(rawField.validate ? { validator: { ...rawField.validator, input: rawField.validate } } : {}),
        }
        if (field.transform?.input) {
            const transformInput = field.transform.input
            field.transform = {
                ...field.transform,
                input: async (value: DBPrimitive): Promise<DBPrimitive> => {
                    if (value === null && !required) return null
                    let next = await transformInput(value)
                    if (field.type === 'json' && next !== null && next !== undefined) {
                        const normalized = normalizeJsonContainer(next)
                        if (normalized === undefined) invalidFields(`Invalid transformed ${label} field: ${key}`)
                        next = normalized as DBPrimitive
                    } else if (!matchesFieldType(next, field)) {
                        invalidFields(`Invalid transformed ${label} field: ${key}`)
                    }
                    return next
                },
            }
        }
        if (field.transform?.output && !required) {
            const transformOutput = field.transform.output
            field.transform = {
                ...field.transform,
                output: (value: DBPrimitive) => (value === null ? null : transformOutput(value)),
            }
        }
        logical[key] = field
        const { validate: _validate, resolve: _resolve, transform: _transform, ...dbAttr } = field
        schemaFields[key] = wrapJsonFieldOutput(dbAttr)
    }

    return { logical, schemaFields }
}

async function finalizePreparedValue<TContext>(
    key: string,
    field: ConsentField<TContext>,
    rawValue: unknown,
    isResolved: boolean,
): Promise<unknown> {
    if (rawValue === undefined || rawValue === null) {
        if (field.required !== false) {
            invalidFields(
                isResolved
                    ? `Resolved consent field cannot be empty: ${key}`
                    : `Required consent field is missing: ${key}`,
            )
        }
        return null
    }
    if (field.transform?.input) {
        // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- Better Auth DBFieldAttribute transform expects DBPrimitive while runtime values are validated by the transform wrapper.
        return field.transform.input(rawValue as DBPrimitive)
    }
    const value = field.type === 'date' && typeof rawValue === 'string' ? new Date(rawValue) : rawValue
    if (field.type === 'json') {
        const normalized = normalizeJsonContainer(value)
        if (normalized === undefined) {
            invalidFields(
                isResolved ? `Invalid resolved JSON consent field: ${key}` : `Invalid JSON consent field: ${key}`,
            )
        }
        return normalized
    }
    if (!matchesFieldType(value, field)) {
        invalidFields(
            isResolved ? `Invalid resolved value for consent field: ${key}` : `Invalid value for consent field: ${key}`,
        )
    }
    return value
}

export async function prepareFields<TContext>(
    fields: ConsentFields<TContext>,
    rawInput: unknown,
    resolveContext?: Omit<ConsentResolveContext<TContext>, 'changes'>,
    options?: { maxBytes?: number | undefined; allowManaged?: boolean | undefined },
): Promise<Record<string, unknown>> {
    const entries = Object.entries(fields)
    const maxBytes = options?.maxBytes ?? DEFAULT_MAX_FIELD_BYTES
    const input = rawInput === undefined ? {} : rawInput

    if (!isPlainObject(input) || Reflect.ownKeys(input).length !== Object.keys(input).length) {
        invalidFields('Expected plain object for consent fields')
    }
    checkPayloadSize(input, maxBytes)

    for (const key of Object.keys(input)) {
        if (!Object.hasOwn(fields, key)) invalidFields(`Unknown consent field: ${key}`)
        const field = fields[key]!
        if (!options?.allowManaged && field.input === false) {
            invalidFields(`Managed consent field cannot be supplied by client: ${key}`)
        }
    }

    const values: Record<string, unknown> = {}
    const deferredResolve: [string, ConsentField<TContext>][] = []

    for (const [key, field] of entries) {
        const hasSupplied = Object.hasOwn(input, key) && input[key] !== undefined
        if (field.resolve !== undefined && !hasSupplied) {
            deferredResolve.push([key, field])
            continue
        }

        let value: unknown
        let generated = false
        if (hasSupplied) {
            value = input[key]
        } else if (field.defaultValue !== undefined) {
            value = typeof field.defaultValue === 'function' ? field.defaultValue() : field.defaultValue
            generated = true
        } else {
            value = undefined
        }

        const inputValidator = field.validate ?? field.validator?.input
        if (!generated && inputValidator && !(value == null && field.required === false)) {
            value = await runValidator(inputValidator, value)
        }

        values[key] = await finalizePreparedValue(key, field, value, false)
    }

    for (const [key, field] of deferredResolve) {
        if (!resolveContext || !field.resolve) continue
        let resolvedValue: unknown
        try {
            resolvedValue = await field.resolve({ ...resolveContext, changes: Object.freeze({ ...values }) })
        } catch (error) {
            if (error instanceof APIError) throw error
            throw new APIError('INTERNAL_SERVER_ERROR', {
                code: 'CONSENT_RESOLVE_FAILED',
                message: `Failed to resolve managed consent field: ${key}`,
            })
        }
        values[key] = await finalizePreparedValue(key, field, resolvedValue, true)
    }

    checkPayloadSize(values, maxBytes)
    return values
}

function outputError(message: string): never {
    throw new APIError('INTERNAL_SERVER_ERROR', { code: 'CONSENT_OUTPUT_ERROR', message })
}

export async function presentFields<TContext>(
    fields: ConsentFields<TContext>,
    row: Record<string, unknown>,
): Promise<Record<string, unknown>> {
    const out: Record<string, unknown> = {}
    for (const [key, field] of Object.entries(fields)) {
        if (field.returned === false) continue
        let value: unknown = row[key] ?? null
        try {
            if (field.transform?.output) {
                // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- Better Auth DBFieldAttribute transform expects DBPrimitive at runtime.
                value = await field.transform.output(value as DBPrimitive)
            }
            if (field.validator?.output) {
                const validated = await field.validator.output['~standard'].validate(value)
                if (validated.issues) {
                    outputError(`Stored consent field failed output validation: ${key}`)
                }
                value = validated.value ?? null
            }
        } catch (error) {
            if (error instanceof APIError) throw error
            outputError(`Stored consent field failed output validation: ${key}`)
        }
        out[key] = value
    }
    return out
}
