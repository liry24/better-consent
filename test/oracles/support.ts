// Shared mechanics for consent oracles. Records plain-data observations, runs in-memory DB adapters with
// optional failure/race injection, and compares observation traces against expected model entries.
import type { DBAdapter, Where } from '@better-auth/core/db/adapter'
import type { InternalLogger } from '@better-auth/core/env'
import { differs, pass, type Observation, type Verdict } from '@tanstack/oracles'
import { APIError } from 'better-auth/api'
import {
    array,
    boolean,
    constant,
    constantFrom,
    integer,
    oneof,
    record,
    shuffledSubarray,
    tuple,
    type Arbitrary,
} from 'fast-check'

export type { Arbitrary }
export const fc = { array, boolean, constant, constantFrom, integer, oneof, record, shuffledSubarray, tuple }

export type Entry = readonly [checkpoint: string, value: unknown]
export type Observe = (checkpoint: string, value: unknown) => void

export type Outcome =
    | { readonly returned: unknown }
    | {
          readonly threw: string
          readonly statusCode?: number
          readonly code?: string
          readonly missingDocuments?: readonly string[]
      }

export const SEEDS: readonly number[] = [20261208, 7]

export function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value)
}

export function serializeValue(value: unknown): unknown {
    if (value instanceof Date) {
        return Number.isFinite(value.getTime()) ? { dateIso: value.toISOString() } : { dateInvalid: true }
    }
    if (Array.isArray(value)) return value.map(serializeValue)
    if (isRecord(value)) {
        const entries = Object.keys(value)
            .toSorted()
            .map((key) => [key, serializeValue(value[key])] as const)
        return Object.fromEntries(entries)
    }
    return value
}

export function errorClass(error: unknown): string {
    if (error instanceof Error) return error.constructor.name
    return typeof error
}

export function toOutcome(error: unknown): Outcome {
    if (error instanceof APIError) {
        const body = isRecord(error.body) ? error.body : undefined
        const code = typeof body?.code === 'string' ? body.code : undefined
        const rawMissing = body?.missingDocuments
        const missingDocuments =
            Array.isArray(rawMissing) && rawMissing.every((item): item is string => typeof item === 'string')
                ? [...rawMissing]
                : undefined
        return {
            threw: 'APIError',
            statusCode: error.statusCode,
            ...(code !== undefined ? { code } : {}),
            ...(missingDocuments !== undefined ? { missingDocuments } : {}),
        }
    }
    return { threw: errorClass(error) }
}

export function outcome(run: () => unknown): Outcome {
    try {
        return { returned: serializeValue(run()) }
    } catch (error) {
        return toOutcome(error)
    }
}

export async function settled(run: () => Promise<unknown>): Promise<Outcome> {
    try {
        return { returned: serializeValue(await run()) }
    } catch (error) {
        return toOutcome(error)
    }
}

export function compareTrace(
    law: string,
    observations: ReadonlyArray<Observation>,
    expected: readonly Entry[],
): Verdict {
    const length = Math.max(observations.length, expected.length)
    for (let index = 0; index < length; index += 1) {
        const actual = observations[index]
        const owed = expected[index]
        const checkpoint = owed?.[0] ?? actual?.checkpoint ?? 'trace'
        const verdict = differs(
            checkpoint,
            law,
            actual === undefined ? undefined : [actual.checkpoint, actual.value],
            owed === undefined ? undefined : [owed[0], owed[1]],
            actual === undefined
                ? `missing observation ${index}`
                : owed === undefined
                  ? `unexpected observation ${index}`
                  : undefined,
        )
        if (verdict) return verdict
    }
    return pass
}

export function traceCheck(
    law: string,
    keep?: (checkpoint: string) => boolean,
): (_history: unknown, observations: ReadonlyArray<Observation>, expected: readonly Entry[]) => Verdict {
    return (_history, observations, expected) =>
        compareTrace(
            law,
            keep ? observations.filter((entry) => keep(entry.checkpoint)) : observations,
            keep ? expected.filter(([checkpoint]) => keep(checkpoint)) : expected,
        )
}

export function replaceAt(
    trace: ReadonlyArray<Observation>,
    checkpoint: string,
    value: (current: unknown) => unknown,
): ReadonlyArray<Observation> {
    return trace.map((entry) => (entry.checkpoint === checkpoint ? { checkpoint, value: value(entry.value) } : entry))
}

export function weighted<Ts extends unknown[]>(
    ...entries: { [K in keyof Ts]: readonly [weight: number, arbitrary: Arbitrary<Ts[K]>] }
): Arbitrary<Ts[number]> {
    return oneof(...entries.map(([weight, arbitrary]) => ({ weight, arbitrary })))
}

export interface MemoryAdapterOptions {
    readonly serialIds?: boolean
    readonly enforceReleaseUnique?: boolean
    readonly failOnFindMany?: (model: string) => Error | undefined
    readonly failOnUpdate?: (model: string) => Error | undefined
    readonly onBeforeReleaseCreate?: (
        row: Record<string, unknown>,
        insertDirect: (other: Record<string, unknown>) => void,
    ) => void
}

function comparableValue(value: unknown): number | string | boolean | null {
    if (value instanceof Date) return value.getTime()
    if (typeof value === 'number' || typeof value === 'string' || typeof value === 'boolean') return value
    if (value === null || value === undefined) return null
    return JSON.stringify(value)
}

function compareComparable(a: unknown, b: unknown): number {
    const left = comparableValue(a)
    const right = comparableValue(b)
    if (left === right) return 0
    if (left === null) return -1
    if (right === null) return 1
    if (typeof left === 'number' && typeof right === 'number') return left - right
    return String(left) < String(right) ? -1 : 1
}

function matchesWhereCondition(row: Record<string, unknown>, clause: Where): boolean {
    const actual = row[clause.field]
    const op = clause.operator ?? 'eq'
    switch (op) {
        case 'eq':
            return compareComparable(actual, clause.value) === 0
        case 'ne':
            return compareComparable(actual, clause.value) !== 0
        case 'gt':
            return compareComparable(actual, clause.value) > 0
        case 'gte':
            return compareComparable(actual, clause.value) >= 0
        case 'lt':
            return compareComparable(actual, clause.value) < 0
        case 'lte':
            return compareComparable(actual, clause.value) <= 0
        case 'in':
            return Array.isArray(clause.value) && clause.value.some((item) => compareComparable(actual, item) === 0)
        default:
            return true
    }
}

export function createMemoryDb(options: MemoryAdapterOptions = {}) {
    const tables = new Map<string, Record<string, unknown>[]>()
    let nextSeq = 1
    const mutations: { op: 'create' | 'update' | 'delete'; model: string; id?: string }[] = []

    const getTable = (model: string) => {
        let rows = tables.get(model)
        if (!rows) {
            rows = []
            tables.set(model, rows)
        }
        return rows
    }

    const nextId = (explicitId: unknown): string => {
        if (typeof explicitId === 'string' && explicitId.length > 0) return explicitId
        const seq = nextSeq++
        return options.serialIds ? String(seq) : `row_${String(seq).padStart(6, '0')}`
    }

    const insertRow = (model: string, data: Record<string, unknown>): Record<string, unknown> => {
        const rows = getTable(model)
        const docKey = data.document
        const verKey = data.version
        if (
            options.enforceReleaseUnique &&
            model === 'consentRelease' &&
            rows.some((r) => r.document === docKey && r.version === verKey)
        ) {
            const err = new Error('UNIQUE constraint failed: consentRelease.document, consentRelease.version')
            Object.defineProperty(err, 'code', { value: 'SQLITE_CONSTRAINT_UNIQUE', enumerable: true })
            throw err
        }
        const stored: Record<string, unknown> = {
            ...structuredClone(data),
            id: nextId(data.id),
        }
        rows.push(stored)
        return structuredClone(stored)
    }

    const filterRows = (model: string, where?: Where[]) => {
        const rows = getTable(model)
        if (!where || where.length === 0) return [...rows]
        return rows.filter((row) => where.every((clause) => matchesWhereCondition(row, clause)))
    }

    const adapter = {
        id: 'oracle-memory',
        async create(params: { model: string; data: Record<string, unknown> }) {
            if (modelNeedsRaceCheck(params.model) && options.onBeforeReleaseCreate) {
                options.onBeforeReleaseCreate(structuredClone(params.data), (other) => {
                    insertRow(params.model, other)
                })
            }
            const created = insertRow(params.model, params.data)
            mutations.push({ op: 'create', model: params.model, id: String(created.id) })
            return created
        },
        async findOne<T>(params: { model: string; where: Where[] }): Promise<T | null> {
            const matches = filterRows(params.model, params.where)
            return (matches[0] ? structuredClone(matches[0]) : null) as T | null
        },
        async findMany<T>(params: {
            model: string
            where?: Where[]
            limit?: number
            sortBy?: { field: string; direction: 'asc' | 'desc' }
            offset?: number
        }): Promise<T[]> {
            const err = options.failOnFindMany?.(params.model)
            if (err) throw err
            let matches = filterRows(params.model, params.where)
            if (params.sortBy) {
                const { field, direction } = params.sortBy
                matches = matches.toSorted((a, b) => {
                    const cmp = compareComparable(a[field], b[field])
                    return direction === 'asc' ? cmp : -cmp
                })
            }
            const offset = params.offset ?? 0
            const limit = params.limit ?? matches.length
            return matches.slice(offset, offset + limit).map((row) => structuredClone(row)) as T[]
        },
        async update<T>(params: { model: string; where: Where[]; update: Record<string, unknown> }): Promise<T | null> {
            const err = options.failOnUpdate?.(params.model)
            if (err) throw err
            const rows = getTable(params.model)
            const target = rows.find((row) => params.where.every((clause) => matchesWhereCondition(row, clause)))
            if (!target) return null
            Object.assign(target, structuredClone(params.update))
            mutations.push({ op: 'update', model: params.model, id: String(target.id) })
            return structuredClone(target) as T
        },
        async updateMany(params: { model: string; where: Where[]; update: Record<string, unknown> }): Promise<number> {
            const rows = getTable(params.model)
            let count = 0
            for (const row of rows) {
                if (params.where.every((clause) => matchesWhereCondition(row, clause))) {
                    Object.assign(row, structuredClone(params.update))
                    count++
                }
            }
            return count
        },
        async delete(params: { model: string; where: Where[] }): Promise<void> {
            const rows = getTable(params.model)
            const idx = rows.findIndex((row) => params.where.every((clause) => matchesWhereCondition(row, clause)))
            if (idx >= 0) {
                const [removed] = rows.splice(idx, 1)
                mutations.push({
                    op: 'delete',
                    model: params.model,
                    id: typeof removed?.id === 'string' ? removed.id : '',
                })
            }
        },
        async deleteMany(params: { model: string; where: Where[] }): Promise<number> {
            const rows = getTable(params.model)
            const kept: Record<string, unknown>[] = []
            let removed = 0
            for (const row of rows) {
                if (params.where.every((clause) => matchesWhereCondition(row, clause))) removed++
                else kept.push(row)
            }
            tables.set(params.model, kept)
            return removed
        },
        async count(params: { model: string; where?: Where[] }): Promise<number> {
            return filterRows(params.model, params.where).length
        },
        async transaction<R>(this: DBAdapter, callback: (trx: DBAdapter) => Promise<R>): Promise<R> {
            const tablesSnapshot = new Map<string, Record<string, unknown>[]>()
            for (const [model, rows] of tables) {
                tablesSnapshot.set(model, structuredClone(rows))
            }
            const seqSnapshot = nextSeq
            const mutationsLen = mutations.length
            try {
                return await callback(this)
            } catch (error) {
                tables.clear()
                for (const [model, rows] of tablesSnapshot) {
                    tables.set(model, rows)
                }
                nextSeq = seqSnapshot
                mutations.length = mutationsLen
                throw error
            }
        },
    }

    return {
        adapter: adapter as unknown as DBAdapter,
        snapshot: (model: string) => getTable(model).map((row) => structuredClone(row)),
        seedRow: (model: string, row: Record<string, unknown>) => insertRow(model, row),
        mutations: () => [...mutations],
        clearMutations: () => {
            mutations.length = 0
        },
    }
}

function modelNeedsRaceCheck(model: string): boolean {
    return model === 'consentRelease'
}

const noop = () => {}

export function createTestLogger(): {
    logger: InternalLogger
    errors: { message: string; args: unknown[] }[]
} {
    const errors: { message: string; args: unknown[] }[] = []
    const recordError = (message: string, ...args: unknown[]) => {
        errors.push({ message, args })
    }
    const logger = {
        error: recordError,
        warn: noop,
        info: noop,
        debug: noop,
    } as unknown as InternalLogger
    return { logger, errors }
}
