import type { BetterAuthPluginDBSchema, DBFieldAttribute } from '@better-auth/core/db'

import { normalizeAuthPath } from './enforce'
import { isPlainObject, normalizeRevisionsMap, validateAndWrapCustomFields, wrapJsonFieldOutput } from './fields'
import type {
    ConsentDocumentConfig,
    ConsentRuntimeOptions,
    ConsentSchemaOptions,
    NormalizedConsentDocument,
    UserDeleteAction,
} from './types'

const allowedDeleteActions = new Set<UserDeleteAction>(['cascade', 'set null', 'restrict', 'no action'])
const coreTables = new Set(['user', 'session', 'account', 'verification'])
const forbiddenNames = new Set(['__proto__', 'prototype', 'constructor'])

function asDeleteAction(value: unknown): UserDeleteAction | undefined {
    switch (value) {
        case 'cascade':
        case 'set null':
        case 'restrict':
        case 'no action':
            return value
        default:
            return undefined
    }
}

export function userReference(onDelete: UserDeleteAction = 'cascade'): ConsentSchemaOptions {
    if (!allowedDeleteActions.has(onDelete)) {
        throw new Error(`Unsupported userReference onDelete action: ${onDelete}`)
    }
    return {
        consent: {
            fields: {
                userId: {
                    ...(onDelete === 'set null' ? { required: false } : {}),
                    references: {
                        model: 'user',
                        field: 'id',
                        onDelete,
                    },
                },
            },
        },
    }
}

export const baseConsentFields = {
    userId: {
        type: 'string',
        required: true,
        references: { model: 'user', field: 'id', onDelete: 'cascade' },
    },
    document: { type: 'string', required: true },
    version: { type: 'string', required: true },
    action: { type: 'string', required: true },
    variant: { type: 'string', required: false },
    revision: { type: 'string', required: false },
    createdAt: { type: 'date', required: true },
} satisfies Record<string, DBFieldAttribute>

export const baseReleaseFields = {
    document: { type: 'string', required: true },
    version: { type: 'string', required: true },
    revision: { type: 'string', required: false },
    revisions: { type: 'json', required: false },
    effectiveAt: { type: 'date', required: true },
    enforceAt: { type: 'date', required: false },
    createdAt: { type: 'date', required: true },
} satisfies Record<string, DBFieldAttribute>

function applyFieldOverrides(
    defaults: Record<string, DBFieldAttribute>,
    overrides: object | undefined,
    tableLabel: string,
    allowUserIdRef: boolean,
): Record<string, DBFieldAttribute> {
    const result: Record<string, DBFieldAttribute> = { ...defaults }
    if (overrides === undefined) return result
    if (!isPlainObject(overrides)) throw new Error(`Invalid ${tableLabel} schema fields`)

    for (const [key, rawOverride] of Object.entries(overrides)) {
        if (!Object.hasOwn(defaults, key)) throw new Error(`Invalid ${tableLabel} schema field: ${key}`)
        if (rawOverride === undefined) continue
        if (!isPlainObject(rawOverride)) throw new Error(`Invalid ${tableLabel} schema field override: ${key}`)
        for (const attr of Object.keys(rawOverride)) {
            const allowedForUserId =
                allowUserIdRef && key === 'userId' && (attr === 'references' || attr === 'required')
            if (attr !== 'fieldName' && !allowedForUserId) {
                throw new Error(`Unsupported ${tableLabel} base field override attribute ${attr} on ${key}`)
            }
        }
        const next: DBFieldAttribute = { ...result[key]! }
        if ('fieldName' in rawOverride && rawOverride.fieldName !== undefined) {
            if (
                typeof rawOverride.fieldName !== 'string' ||
                !/^[a-zA-Z][a-zA-Z0-9_]{0,47}$/u.test(rawOverride.fieldName)
            ) {
                throw new Error(`Invalid ${tableLabel} column mapping for ${key}`)
            }
            next.fieldName = rawOverride.fieldName
        }
        if (allowUserIdRef && key === 'userId') {
            if ('references' in rawOverride && rawOverride.references !== undefined) {
                const ref = rawOverride.references
                const refOnDelete =
                    isPlainObject(ref) && ref.onDelete !== undefined ? asDeleteAction(ref.onDelete) : undefined
                if (
                    !isPlainObject(ref) ||
                    ref.model !== 'user' ||
                    ref.field !== 'id' ||
                    (ref.onDelete !== undefined && refOnDelete === undefined)
                ) {
                    throw new Error('Consent userId must reference user.id with a supported onDelete action')
                }
                const onDelete = refOnDelete ?? 'cascade'
                next.references = { model: 'user', field: 'id', onDelete }
                if (onDelete === 'set null' && !('required' in rawOverride)) {
                    next.required = false
                }
            }
            if ('required' in rawOverride && rawOverride.required !== undefined) {
                if (typeof rawOverride.required !== 'boolean') {
                    throw new Error('Consent userId.required must be a boolean')
                }
                if (next.references?.onDelete === 'set null' && rawOverride.required) {
                    throw new Error('Consent userId cannot be required when onDelete is set null')
                }
                next.required = rawOverride.required
            }
        }
        result[key] = next
    }
    const seenCols = new Set<string>(['id'])
    for (const [key, attr] of Object.entries(result)) {
        const physical = attr.fieldName ?? key
        const col = physical.replace(/([a-z0-9])([A-Z])/gu, '$1_$2').toLowerCase()
        if (seenCols.has(col)) {
            throw new Error(`Colliding ${tableLabel} column mapping for ${key}: ${physical}`)
        }
        seenCols.add(col)
    }
    return result
}

function isValidEnforcePattern(pattern: unknown): boolean {
    if (pattern instanceof RegExp) return true
    if (typeof pattern !== 'string') return false
    if (pattern === '/*') return true
    const base = pattern.endsWith('/*') ? pattern.slice(0, -2) : pattern.endsWith('*') ? pattern.slice(0, -1) : pattern
    return normalizeAuthPath(base) !== null
}

function validateModelName(name: string | undefined, defaultName: string): string {
    const modelName = name ?? defaultName
    if (
        !/^[a-zA-Z][a-zA-Z0-9_]{0,47}$/u.test(modelName) ||
        coreTables.has(modelName.toLowerCase()) ||
        forbiddenNames.has(modelName)
    ) {
        throw new Error(`Invalid or colliding consent table name: ${modelName}`)
    }
    return modelName
}

function isPlainConfigValue(value: unknown): boolean {
    return isPlainObject(value)
}

function normalizeDocument<TContext>(
    id: string,
    raw: ConsentDocumentConfig<TContext>,
    hasDynamicSource: boolean,
): NormalizedConsentDocument<TContext> {
    if (!/^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$/u.test(id) || forbiddenNames.has(id)) {
        throw new Error(`Invalid consent document identifier: ${id}`)
    }
    if (!isPlainConfigValue(raw)) throw new Error(`Invalid consent document definition: ${id}`)
    if (
        raw.version !== undefined &&
        (typeof raw.version !== 'string' || !raw.version.length || raw.version.length > 128)
    ) {
        throw new Error(`Invalid version for consent document: ${id}`)
    }
    if (!hasDynamicSource && raw.version === undefined) {
        throw new Error(`Consent document "${id}" must define version unless releases.enabled or resolve is configured`)
    }
    if (raw.revision !== undefined && raw.revisions !== undefined) {
        throw new Error(`Consent document "${id}" cannot specify both revision and revisions`)
    }
    if (
        raw.revision !== undefined &&
        (typeof raw.revision !== 'string' || !raw.revision.length || raw.revision.length > 512)
    ) {
        throw new Error(`Invalid revision for consent document: ${id}`)
    }
    const revisions = normalizeRevisionsMap(raw.revisions)
    const effectiveAt = raw.effectiveAt ?? null
    if (effectiveAt !== null && (!(effectiveAt instanceof Date) || !Number.isFinite(effectiveAt.getTime()))) {
        throw new Error(`Invalid effectiveAt date for consent document: ${id}`)
    }
    const enforceAt = raw.enforceAt ?? effectiveAt
    if (enforceAt !== null && (!(enforceAt instanceof Date) || !Number.isFinite(enforceAt.getTime()))) {
        throw new Error(`Invalid enforceAt date for consent document: ${id}`)
    }
    if (effectiveAt !== null && enforceAt !== null && enforceAt.getTime() < effectiveAt.getTime()) {
        throw new Error(`Consent document "${id}" enforceAt cannot precede effectiveAt`)
    }
    if (raw.path !== undefined && (typeof raw.path !== 'string' || normalizeAuthPath(raw.path) === null)) {
        throw new Error(`Consent document "${id}" path must start with "/" and be a valid relative path`)
    }
    if (raw.when !== undefined && typeof raw.when !== 'function') {
        throw new Error(`Consent document "${id}" when must be a function`)
    }
    const scopes = raw.scopes
        ? raw.scopes.map((scope) => {
              if (typeof scope !== 'string' || !scope.length) {
                  throw new Error(`Invalid scope on consent document: ${id}`)
              }
              return scope
          })
        : []

    const required = raw.required !== false
    const explicitRevocable = raw.revocable !== undefined
    const revocable = raw.revocable ?? !required
    if (raw.allowLegacy !== undefined && typeof raw.allowLegacy !== 'boolean') {
        throw new Error(`Consent document "${id}" allowLegacy must be a boolean`)
    }
    const allowLegacy = raw.allowLegacy === true

    return {
        id,
        version: raw.version ?? null,
        required,
        revocable,
        explicitRevocable,
        allowLegacy,
        revision: raw.revision ?? null,
        revisions,
        effectiveAt,
        enforceAt,
        path: raw.path ?? null,
        scopes,
        when: raw.when,
    }
}

export function buildConsentConfig(options: ConsentRuntimeOptions) {
    if (!isPlainObject(options.documents)) {
        throw new Error('consent() requires a documents object')
    }
    const docEntries = Object.entries(options.documents)
    if (docEntries.length === 0) {
        throw new Error('consent() requires at least one declared document')
    }
    const releasesEnabled = options.releases?.enabled === true
    const hasDynamicSource = releasesEnabled || typeof options.resolve === 'function'
    const normalizedDocs = docEntries.map(([id, def]) => normalizeDocument(id, def, hasDynamicSource))
    const documentMap = new Map(normalizedDocs.map((doc) => [doc.id, doc]))

    const consentModelName = validateModelName(options.schema?.consent?.modelName, 'consent')
    const consentBase = applyFieldOverrides(baseConsentFields, options.schema?.consent?.fields, 'consent', true)
    const consentCustom = validateAndWrapCustomFields(options.fields, consentBase, 'consent')

    const schema: BetterAuthPluginDBSchema = {
        consent: {
            modelName: consentModelName,
            fields: {
                ...consentBase,
                ...consentCustom.schemaFields,
            },
            indexes: [{ fields: ['userId', 'document', 'createdAt'] }, { fields: ['userId', 'createdAt'] }],
        },
    }

    let releaseCustom: ReturnType<typeof validateAndWrapCustomFields<undefined>> = {
        logical: {},
        schemaFields: {},
    }
    let releaseModelName: string | undefined
    if (releasesEnabled) {
        releaseModelName = validateModelName(options.schema?.consentRelease?.modelName, 'consentRelease')
        if (releaseModelName.toLowerCase() === consentModelName.toLowerCase()) {
            throw new Error(`Colliding consent and consentRelease model names: ${releaseModelName}`)
        }
        const releaseBase = applyFieldOverrides(
            baseReleaseFields,
            options.schema?.consentRelease?.fields,
            'consentRelease',
            false,
        )
        const wrappedReleaseBase = {
            ...releaseBase,
            revisions: wrapJsonFieldOutput(releaseBase.revisions!),
        }
        releaseCustom = validateAndWrapCustomFields(
            options.releases?.fields,
            wrappedReleaseBase,
            'consentRelease',
            false,
        )
        schema.consentRelease = {
            modelName: releaseModelName,
            fields: {
                ...wrappedReleaseBase,
                ...releaseCustom.schemaFields,
            },
            indexes: [{ fields: ['document', 'version'], unique: true }, { fields: ['document', 'effectiveAt'] }],
        }
    }

    if (options.resolveCache !== undefined) {
        if (
            !isPlainObject(options.resolveCache) ||
            typeof options.resolveCache.ttlMs !== 'number' ||
            !Number.isFinite(options.resolveCache.ttlMs) ||
            options.resolveCache.ttlMs < 0
        ) {
            throw new Error('consent() resolveCache.ttlMs must be a finite non-negative number')
        }
        if (
            options.resolveCache.maxEntries !== undefined &&
            (typeof options.resolveCache.maxEntries !== 'number' ||
                !Number.isInteger(options.resolveCache.maxEntries) ||
                options.resolveCache.maxEntries < 1)
        ) {
            throw new Error('consent() resolveCache.maxEntries must be a positive integer')
        }
        if (options.resolveCache.key !== undefined && typeof options.resolveCache.key !== 'function') {
            throw new Error('consent() resolveCache.key must be a function')
        }
        if (
            typeof options.context === 'function' &&
            typeof options.resolve === 'function' &&
            typeof options.resolveCache.key !== 'function'
        ) {
            throw new Error(
                'consent() requires resolveCache.key when both context and resolve are configured with resolveCache',
            )
        }
    }

    if (options.context !== undefined && typeof options.context !== 'function') {
        throw new Error('consent() context must be a function')
    }
    if (options.resolve !== undefined && typeof options.resolve !== 'function') {
        throw new Error('consent() resolve must be a function')
    }
    if (options.onHookError !== undefined && typeof options.onHookError !== 'function') {
        throw new Error('consent() onHookError must be a function')
    }
    if (options.allowImpersonation !== undefined && typeof options.allowImpersonation !== 'boolean') {
        throw new Error('consent() allowImpersonation must be a boolean')
    }
    if (
        options.legacyAcceptedAt !== undefined &&
        typeof options.legacyAcceptedAt !== 'function' &&
        (!(options.legacyAcceptedAt instanceof Date) || !Number.isFinite(options.legacyAcceptedAt.getTime()))
    ) {
        throw new Error('consent() legacyAcceptedAt must be a finite Date or function')
    }
    if (options.limits !== undefined) {
        if (!isPlainObject(options.limits)) {
            throw new Error('consent() limits must be an object')
        }
        if (
            options.limits.maxBytes !== undefined &&
            (typeof options.limits.maxBytes !== 'number' ||
                !Number.isInteger(options.limits.maxBytes) ||
                options.limits.maxBytes < 1)
        ) {
            throw new Error('consent() limits.maxBytes must be a positive integer')
        }
        if (
            options.limits.maxBatch !== undefined &&
            (typeof options.limits.maxBatch !== 'number' ||
                !Number.isInteger(options.limits.maxBatch) ||
                options.limits.maxBatch < 1)
        ) {
            throw new Error('consent() limits.maxBatch must be a positive integer')
        }
    }
    if (options.signup !== undefined) {
        if (!isPlainObject(options.signup)) {
            throw new Error('consent() signup must be an object')
        }
        if (
            options.signup.mode !== undefined &&
            options.signup.mode !== 'off' &&
            options.signup.mode !== 'accept' &&
            options.signup.mode !== 'require'
        ) {
            throw new Error('consent() signup.mode must be off, accept, or require')
        }
        if (
            options.signup.field !== undefined &&
            (typeof options.signup.field !== 'string' ||
                !options.signup.field.length ||
                forbiddenNames.has(options.signup.field))
        ) {
            throw new Error('consent() signup.field must be a safe non-empty string')
        }
        if (
            options.signup.paths !== undefined &&
            (!Array.isArray(options.signup.paths) ||
                options.signup.paths.some((p) => typeof p !== 'string' || normalizeAuthPath(p) === null))
        ) {
            throw new Error('consent() signup.paths must contain valid relative paths')
        }
    }
    if (options.enforce !== undefined) {
        if (!isPlainObject(options.enforce)) {
            throw new Error('consent() enforce must be an object')
        }
        if (options.enforce.enabled !== undefined && typeof options.enforce.enabled !== 'boolean') {
            throw new Error('consent() enforce.enabled must be a boolean')
        }
        if (
            options.enforce.authoritativeSession !== undefined &&
            typeof options.enforce.authoritativeSession !== 'boolean'
        ) {
            throw new Error('consent() enforce.authoritativeSession must be a boolean')
        }
        if (
            options.enforce.paths !== undefined &&
            (!Array.isArray(options.enforce.paths) || options.enforce.paths.some((p) => !isValidEnforcePattern(p)))
        ) {
            throw new Error('consent() enforce.paths must contain valid relative path patterns or RegExps')
        }
        if (
            options.enforce.excludePaths !== undefined &&
            (!Array.isArray(options.enforce.excludePaths) ||
                options.enforce.excludePaths.some((p) => !isValidEnforcePattern(p)))
        ) {
            throw new Error('consent() enforce.excludePaths must contain valid relative path patterns or RegExps')
        }
    }

    return {
        documents: normalizedDocs,
        documentMap,
        consentFields: consentCustom.logical,
        releaseFields: releaseCustom.logical,
        releasesEnabled,
        consentModelName,
        releaseModelName,
        schema,
    }
}
