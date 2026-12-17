/* oxlint-disable no-await-in-loop -- Paginated adapter reads advance sequentially by cursor. */
import type { DBAdapter, Where } from '@better-auth/core/db/adapter'
import { APIError } from 'better-auth/api'
import * as z from 'zod'

import { isPlainObject, normalizeRevisionsMap, prepareFields, presentFields } from './fields'
import type {
    ConsentFields,
    ConsentNormalizedReleasesMap,
    ConsentReleaseRecord,
    StoredConsentReleaseRecord,
} from './types'

const uniqueCodes = new Set([
    'SQLITE_CONSTRAINT_UNIQUE',
    'SQLITE_CONSTRAINT',
    '23505',
    '1062',
    'ER_DUP_ENTRY',
    'P2002',
    '2067',
    '1555',
])

export function isUniqueConstraintError(error: unknown, depth = 0): boolean {
    if (!error || typeof error !== 'object' || depth > 4) return false
    const code = String(
        Reflect.get(error, 'code') ?? Reflect.get(error, 'errcode') ?? Reflect.get(error, 'errno') ?? '',
    )
    if (uniqueCodes.has(code)) return true
    if (error instanceof Error && /unique|duplicate/iu.test(error.message)) return true
    return isUniqueConstraintError(Reflect.get(error, 'cause'), depth + 1)
}

export function toDate(value: unknown, label = 'date'): Date {
    if (value instanceof Date) {
        if (Number.isFinite(value.getTime())) return value
        throw new Error(`Invalid ${label}`)
    }
    if (typeof value === 'string' || typeof value === 'number') {
        const parsed = new Date(value)
        if (Number.isFinite(parsed.getTime())) return parsed
    }
    throw new Error(`Invalid ${label}`)
}

export function parseStoredRevisions(value: unknown): Record<string, string> | null {
    return normalizeRevisionsMap(typeof value === 'string' ? JSON.parse(value) : value)
}

const encoder = new TextEncoder()
const decoder = new TextDecoder()
const cursorTuple = z.tuple([z.iso.datetime(), z.string().min(1).max(256)])

export function encodeCursor(date: Date, id: string): string {
    const json = JSON.stringify([date.toISOString(), id])
    let binary = ''
    for (const byte of encoder.encode(json)) binary += String.fromCharCode(byte)
    return btoa(binary).replace(/\+/gu, '-').replace(/\//gu, '_').replace(/=+$/u, '')
}

export function decodeCursor(cursor: string | undefined, code: string): { date: Date; id: string } | undefined {
    if (!cursor) return undefined
    try {
        if (!/^[A-Za-z0-9_-]+$/u.test(cursor)) throw new Error('Invalid base64url')
        const binary = atob(cursor.replace(/-/gu, '+').replace(/_/gu, '/'))
        const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0))
        const [iso, id] = cursorTuple.parse(JSON.parse(decoder.decode(bytes)))
        return { date: new Date(iso), id }
    } catch {
        throw new APIError('BAD_REQUEST', { code, message: 'Invalid cursor' })
    }
}

export function compareUtf8(a: string, b: string): number {
    const left = encoder.encode(a)
    const right = encoder.encode(b)
    const len = Math.min(left.length, right.length)
    for (let i = 0; i < len; i++) {
        if (left[i] !== right[i]) return left[i]! - right[i]!
    }
    return left.length - right.length
}

const unsignedInt = /^(?:0|[1-9]\d*)$/u

export function compareId(a: string, b: string, serial: boolean): number {
    if (!serial) return compareUtf8(a, b)
    const aNum = unsignedInt.test(a)
    const bNum = unsignedInt.test(b)
    if (aNum && bNum) return a.length !== b.length ? a.length - b.length : compareUtf8(a, b)
    if (aNum !== bNum) return aNum ? -1 : 1
    return compareUtf8(a, b)
}

export async function pageKeysetDesc<T extends { id: string }>(
    adapter: DBAdapter,
    model: string,
    where: Where[],
    dateField: 'createdAt' | 'effectiveAt',
    getDate: (row: T) => Date,
    limit: number,
    serial: boolean,
    cursor: string | undefined,
    cursorErrorCode: string,
): Promise<{ rows: T[]; hasMore: boolean; nextCursor: string | null }> {
    const anchor = decodeCursor(cursor, cursorErrorCode)
    const fetch = (conditions: Where[], sortField: 'createdAt' | 'effectiveAt' | 'id', size: number) =>
        adapter.findMany<T>({
            model,
            where: [...where, ...conditions],
            limit: size,
            sortBy: { field: sortField, direction: 'desc' },
        })

    const tied = anchor
        ? await fetch(
              [
                  { field: dateField, value: anchor.date },
                  { field: 'id', operator: 'lt', value: anchor.id },
              ],
              'id',
              limit + 1,
          )
        : []
    const sortedTied = tied.toSorted((a, b) => compareId(b.id, a.id, serial))
    if (sortedTied.length >= limit + 1) {
        const page = sortedTied.slice(0, limit)
        const last = page.at(-1)!
        return { rows: page, hasMore: true, nextCursor: encodeCursor(getDate(last), last.id) }
    }

    const remainingNeeded = limit + 1 - sortedTied.length
    const older = await fetch(
        anchor ? [{ field: dateField, operator: 'lt', value: anchor.date }] : [],
        dateField,
        remainingNeeded,
    )
    if (!older.length) {
        return { rows: sortedTied, hasMore: false, nextCursor: null }
    }

    const boundaryDate = getDate(older.at(-1)!)
    const strictlyNewerThanBoundary = older
        .filter((row) => getDate(row).getTime() > boundaryDate.getTime())
        .toSorted((a, b) => getDate(b).getTime() - getDate(a).getTime() || compareId(b.id, a.id, serial))

    const boundaryRows = await fetch(
        [{ field: dateField, value: boundaryDate }],
        'id',
        limit + 1 - sortedTied.length - strictlyNewerThanBoundary.length,
    )
    const sortedBoundary = boundaryRows.toSorted((a, b) => compareId(b.id, a.id, serial))
    const combined = [...sortedTied, ...strictlyNewerThanBoundary, ...sortedBoundary]
    const hasMore = combined.length > limit
    const page = combined.slice(0, limit)
    const last = page.at(-1)
    return {
        rows: page,
        hasMore,
        nextCursor: hasMore && last ? encodeCursor(getDate(last), last.id) : null,
    }
}

export async function resolveReleasesFromDb(
    adapter: DBAdapter,
    documentIds: readonly string[],
    now: Date,
    serial = false,
): Promise<Map<string, ConsentNormalizedReleasesMap>> {
    const rows: StoredConsentReleaseRecord[] = []
    const grouped = new Map<
        string,
        {
            version: string
            revision: string | null
            revisions: Record<string, string> | null
            effectiveAt: Date
            enforceAt: Date
            createdAt: Date
            id: string
        }[]
    >()
    try {
        let cursor: string | undefined
        for (let page = 0; page < 200; page++) {
            const batch = await adapter.findMany<StoredConsentReleaseRecord>({
                model: 'consentRelease',
                where: [
                    { field: 'document', operator: 'in', value: [...documentIds] },
                    ...(cursor === undefined ? [] : [{ field: 'id', operator: 'gt' as const, value: cursor }]),
                ],
                limit: 500,
                sortBy: { field: 'id', direction: 'asc' },
            })
            rows.push(...batch)
            const next = batch.at(-1)?.id
            if (batch.length < 500 || !next || next === cursor) break
            cursor = next
        }
        for (const row of rows) {
            if (typeof row.version !== 'string' || !row.version.length || row.version.length > 128) {
                throw new Error('Invalid release version')
            }
            let revision: string | null = null
            if (row.revision !== undefined && row.revision !== null) {
                if (typeof row.revision !== 'string' || !row.revision.length || row.revision.length > 512) {
                    throw new Error('Invalid release revision')
                }
                revision = row.revision
            }
            const revisions = parseStoredRevisions(row.revisions)
            if (revision !== null && revisions !== null) {
                throw new Error('Release row has both revision and revisions')
            }
            const { effectiveAt, enforceAt } = resolveReleaseDates(row)
            if (enforceAt.getTime() < effectiveAt.getTime()) {
                throw new Error('Release enforceAt precedes effectiveAt')
            }
            const createdAt = toDate(row.createdAt, 'release createdAt')
            const list = grouped.get(row.document)
            const normalized = {
                version: row.version,
                revision,
                revisions,
                effectiveAt,
                enforceAt,
                createdAt,
                id: row.id,
            }
            if (list) list.push(normalized)
            else grouped.set(row.document, [normalized])
        }
    } catch {
        throw new APIError('SERVICE_UNAVAILABLE', {
            code: 'CONSENT_SOURCE_UNAVAILABLE',
            message: 'Failed to load consent releases from database',
        })
    }

    const result = new Map<string, ConsentNormalizedReleasesMap>()
    const nowMs = now.getTime()

    for (const docId of documentIds) {
        const entries = grouped.get(docId) ?? []
        const activeList = entries
            .filter((entry) => entry.effectiveAt.getTime() <= nowMs)
            .toSorted((a, b) => compareReleaseOrder(b, a, serial))
        const upcomingList = entries
            .filter((entry) => entry.effectiveAt.getTime() > nowMs)
            .toSorted((a, b) => compareReleaseOrder(a, b, serial))

        const topActive = activeList[0]
        const nextUpcoming = upcomingList[0]
        result.set(docId, {
            totalRows: entries.length,
            active: topActive
                ? {
                      version: topActive.version,
                      revision: topActive.revision,
                      revisions: topActive.revisions,
                      effectiveAt: topActive.effectiveAt,
                      enforceAt: topActive.enforceAt,
                  }
                : null,
            upcoming: nextUpcoming
                ? {
                      version: nextUpcoming.version,
                      revision: nextUpcoming.revision,
                      revisions: nextUpcoming.revisions,
                      effectiveAt: nextUpcoming.effectiveAt,
                      enforceAt: nextUpcoming.enforceAt,
                  }
                : null,
        })
    }

    return result
}

function compareReleaseOrder(
    a: { effectiveAt: Date; createdAt: Date; id: string },
    b: { effectiveAt: Date; createdAt: Date; id: string },
    serial: boolean,
): number {
    return (
        a.effectiveAt.getTime() - b.effectiveAt.getTime() ||
        a.createdAt.getTime() - b.createdAt.getTime() ||
        compareId(a.id, b.id, serial)
    )
}

function resolveReleaseDates(row: { effectiveAt: unknown; enforceAt?: unknown }): {
    effectiveAt: Date
    enforceAt: Date
} {
    const effectiveAt = toDate(row.effectiveAt, 'release effectiveAt')
    const enforceAt =
        row.enforceAt !== null && row.enforceAt !== undefined ? toDate(row.enforceAt, 'release enforceAt') : effectiveAt
    return { effectiveAt, enforceAt }
}

function sameValue(a: unknown, b: unknown): boolean {
    if (a === b) return true
    if (a instanceof Date && b instanceof Date) return a.getTime() === b.getTime()
    if (Array.isArray(a) && Array.isArray(b)) {
        return a.length === b.length && a.every((v, i) => sameValue(v, b[i]))
    }
    return (
        isPlainObject(a) &&
        isPlainObject(b) &&
        Object.keys(a).length === Object.keys(b).length &&
        Object.entries(a).every(([k, v]) => Object.hasOwn(b, k) && sameValue(v, b[k]))
    )
}

async function presentRelease(
    releaseFields: ConsentFields,
    row: StoredConsentReleaseRecord,
): Promise<ConsentReleaseRecord> {
    const { effectiveAt, enforceAt } = resolveReleaseDates(row)
    const custom = await presentFields(releaseFields, row)
    return {
        ...custom,
        id: row.id,
        document: row.document,
        version: row.version,
        revision: row.revision ?? null,
        revisions: parseStoredRevisions(row.revisions),
        effectiveAt,
        enforceAt,
        createdAt: toDate(row.createdAt, 'release createdAt'),
    }
}

function canonicalReleaseFieldValue(field: ConsentFields[string], value: unknown): unknown {
    if (value === null || value === undefined) return undefined
    if (field.type === 'date') {
        try {
            return toDate(value, 'release field date')
        } catch {
            return value
        }
    }
    if (
        (field.type === 'json' || field.type === 'string[]' || field.type === 'number[]') &&
        typeof value === 'string'
    ) {
        try {
            return JSON.parse(value) as unknown
        } catch {
            return value
        }
    }
    return value
}

function releaseMatches(
    existing: StoredConsentReleaseRecord,
    proposed: {
        revision: string | null
        revisions: Record<string, string> | null
        effectiveAt: Date
        enforceAt: Date
        fields: Record<string, unknown>
    },
    releaseFields: ConsentFields,
): boolean {
    const { effectiveAt: existingEffectiveAt, enforceAt: existingEnforceAt } = resolveReleaseDates(existing)
    return (
        (existing.revision ?? null) === proposed.revision &&
        sameValue(parseStoredRevisions(existing.revisions), proposed.revisions) &&
        existingEffectiveAt.getTime() === proposed.effectiveAt.getTime() &&
        existingEnforceAt.getTime() === proposed.enforceAt.getTime() &&
        Object.entries(releaseFields).every(([key, field]) =>
            sameValue(
                canonicalReleaseFieldValue(field, existing[key]),
                canonicalReleaseFieldValue(field, proposed.fields[key]),
            ),
        )
    )
}

export interface PublishConsentReleaseInput {
    document: string
    version: string
    revision?: string | null | undefined
    revisions?: Readonly<Record<string, string>> | null | undefined
    effectiveAt: Date | string
    enforceAt?: Date | string | null | undefined
    fields?: Record<string, unknown> | undefined
}

export async function publishConsentRelease(
    adapter: DBAdapter,
    documentIds: ReadonlySet<string>,
    releaseFields: ConsentFields,
    input: PublishConsentReleaseInput,
    now = new Date(),
): Promise<{ release: ConsentReleaseRecord; created: boolean; updated: boolean }> {
    if (!documentIds.has(input.document)) {
        throw new APIError('BAD_REQUEST', {
            code: 'CONSENT_UNKNOWN_DOCUMENT',
            message: `Unknown consent document: ${input.document}`,
        })
    }
    if (typeof input.version !== 'string' || !input.version.length || input.version.length > 128) {
        throw new APIError('BAD_REQUEST', {
            code: 'CONSENT_INVALID_RELEASE',
            message: 'Consent release version must be a non-empty string',
        })
    }
    const revision = input.revision ?? null
    if (revision !== null && (typeof revision !== 'string' || !revision.length || revision.length > 512)) {
        throw new APIError('BAD_REQUEST', {
            code: 'CONSENT_INVALID_RELEASE',
            message: 'Invalid consent release revision',
        })
    }
    let revisions: Record<string, string> | null = null
    if (input.revisions !== undefined && input.revisions !== null) {
        if (!isPlainObject(input.revisions)) {
            throw new APIError('BAD_REQUEST', {
                code: 'CONSENT_INVALID_RELEASE',
                message: 'Invalid consent release revisions map',
            })
        }
        try {
            revisions = normalizeRevisionsMap(input.revisions)
        } catch (error) {
            throw new APIError('BAD_REQUEST', {
                code: 'CONSENT_INVALID_RELEASE',
                message: error instanceof Error ? error.message : 'Invalid consent release revisions map',
            })
        }
    }
    if (revision !== null && revisions !== null) {
        throw new APIError('BAD_REQUEST', {
            code: 'CONSENT_INVALID_RELEASE',
            message: 'Consent release cannot define both revision and revisions',
        })
    }
    let effectiveAt: Date
    let enforceAt: Date
    try {
        effectiveAt = toDate(input.effectiveAt, 'effectiveAt')
        enforceAt =
            input.enforceAt !== undefined && input.enforceAt !== null
                ? toDate(input.enforceAt, 'enforceAt')
                : effectiveAt
    } catch {
        throw new APIError('BAD_REQUEST', {
            code: 'CONSENT_INVALID_RELEASE',
            message: 'Invalid effectiveAt or enforceAt date',
        })
    }
    if (enforceAt.getTime() < effectiveAt.getTime()) {
        throw new APIError('BAD_REQUEST', {
            code: 'CONSENT_INVALID_RELEASE',
            message: 'enforceAt cannot precede effectiveAt',
        })
    }

    const customValues = await prepareFields(releaseFields, input.fields, undefined, { allowManaged: true })
    const where: Where[] = [
        { field: 'document', value: input.document },
        { field: 'version', value: input.version },
    ]
    const proposed = { revision, revisions, effectiveAt, enforceAt, fields: customValues }

    const handleExisting = async (existing: StoredConsentReleaseRecord) => {
        if (releaseMatches(existing, proposed, releaseFields)) {
            return {
                release: await presentRelease(releaseFields, existing),
                created: false,
                updated: false,
            }
        }
        const existingEffectiveAt = toDate(existing.effectiveAt, 'release effectiveAt')
        if (existingEffectiveAt.getTime() <= now.getTime()) {
            throw new APIError('CONFLICT', {
                code: 'CONSENT_RELEASE_IMMUTABLE',
                message: `Release (${input.document}, ${input.version}) is already effective and cannot be modified`,
            })
        }
        const updatedRow = await adapter.update<StoredConsentReleaseRecord>({
            model: 'consentRelease',
            where: [
                { field: 'id', value: existing.id },
                { field: 'effectiveAt', operator: 'gt', value: now },
            ],
            update: {
                revision,
                revisions,
                effectiveAt,
                enforceAt,
                ...customValues,
            },
        })
        if (!updatedRow) {
            const latest = await adapter.findOne<StoredConsentReleaseRecord>({ model: 'consentRelease', where })
            if (latest) {
                if (releaseMatches(latest, proposed, releaseFields)) {
                    return {
                        release: await presentRelease(releaseFields, latest),
                        created: false,
                        updated: true,
                    }
                }
                if (toDate(latest.effectiveAt, 'release effectiveAt').getTime() <= now.getTime()) {
                    throw new APIError('CONFLICT', {
                        code: 'CONSENT_RELEASE_IMMUTABLE',
                        message: `Release (${input.document}, ${input.version}) is already effective and cannot be modified`,
                    })
                }
            }
            throw new APIError('INTERNAL_SERVER_ERROR', {
                code: 'CONSENT_RELEASE_FAILED',
                message: 'Failed to update scheduled consent release',
            })
        }
        return {
            release: await presentRelease(releaseFields, updatedRow),
            created: false,
            updated: true,
        }
    }

    const existing = await adapter.findOne<StoredConsentReleaseRecord>({ model: 'consentRelease', where })
    if (existing) return handleExisting(existing)

    try {
        const createdRow = await adapter.create<Record<string, unknown>, StoredConsentReleaseRecord>({
            model: 'consentRelease',
            data: {
                document: input.document,
                version: input.version,
                revision,
                revisions,
                effectiveAt,
                enforceAt,
                createdAt: now,
                ...customValues,
            },
        })
        return {
            release: await presentRelease(releaseFields, createdRow),
            created: true,
            updated: false,
        }
    } catch (error) {
        if (!isUniqueConstraintError(error)) throw error
        const raced = await adapter.findOne<StoredConsentReleaseRecord>({ model: 'consentRelease', where })
        if (!raced) throw error
        return handleExisting(raced)
    }
}

export async function listConsentReleases(
    adapter: DBAdapter,
    releaseFields: ConsentFields,
    query: { document?: string | undefined; limit?: number | undefined; cursor?: string | undefined },
    serial: boolean,
): Promise<{
    releases: ConsentReleaseRecord[]
    hasMore: boolean
    nextCursor: string | null
}> {
    const limit = query.limit ?? 50
    const where: Where[] = query.document ? [{ field: 'document', value: query.document }] : []
    const page = await pageKeysetDesc<StoredConsentReleaseRecord>(
        adapter,
        'consentRelease',
        where,
        'effectiveAt',
        (row) => toDate(row.effectiveAt, 'release effectiveAt'),
        limit,
        serial,
        query.cursor,
        'CONSENT_INVALID_CURSOR',
    )
    return {
        releases: await Promise.all(page.rows.map((row) => presentRelease(releaseFields, row))),
        hasMore: page.hasMore,
        nextCursor: page.nextCursor,
    }
}
