/*
This oracle owns dynamic context resolution, `resolveCache` isolation, and DB release lifecycle
in `packages/better-consent/src/context.ts` and `packages/better-consent/src/releases.ts`.

```ts
const docs = await resolveDocuments({ adapter, context, headers, now })
const published = await publishConsentRelease(adapter, documentIds, releaseFields, input, now)
const page = await listConsentReleases(adapter, releaseFields, query, serial)
```

The laws.
1. `releases/lifecycle-and-resolution`: `publishConsentRelease` validates doc existence, version/revision/revisions
   constraints, and `enforceAt >= effectiveAt`, enforces immutability (`409 CONSENT_RELEASE_IMMUTABLE`) on
   already-effective releases unless identical (idempotent), updates non-effective scheduled releases (`updated: true`),
   recovers from concurrent unique-constraint races, and `listConsentReleases` paginates deterministically in
   descending `(effectiveAt, id)` order across serial numeric IDs and UTF-8 string IDs while rejecting invalid
   cursors (`400 CONSENT_INVALID_CURSOR`). DB read failures throw `503 CONSENT_SOURCE_UNAVAILABLE` (fail-closed).
2. `context/cache-isolation-and-overrides`: `resolveUserContext` converts resolver exceptions into
   `503 CONSENT_CONTEXT_UNAVAILABLE`. `createDocumentResolver` merges DB releases and dynamic `resolve` overrides
   correctly, shares a single in-flight promise per cache bucket key without leaking values across bucket keys,
   evicts least-recently-used buckets when exceeding `maxEntries`, serves `lastKnownGood` when `staleIfError: true`,
   and fails closed (`503 CONSENT_SOURCE_UNAVAILABLE` or `503 CONSENT_POLICY_UNCONFIGURED`) otherwise.

How the oracle knows.
An independent release store model and LRU bucket cache model predict publish/list/resolve outcomes and DB query
counts across concurrent invocations, injected DB errors, unique-constraint races, and LRU cache evictions.

Limits.
Real SQLite/D1 release persistence is covered in `test/integration/releases.test.ts` and `d1.test.ts`.
*/
import type { DBAdapter } from '@better-auth/core/db/adapter'
import { oracleProperty } from '@tanstack/oracles'
import { APIError } from 'better-auth/api'
import * as fc from 'fast-check'

import type {
    ConsentFields,
    EvaluatedDocumentState,
    NormalizedConsentDocument,
} from '../../packages/better-consent/src/types'
import { createMemoryDb, errorClass, replaceAt, SEEDS, traceCheck, weighted, type Entry, type Observe } from './support'

function failSource503(message: string) {
    return {
        threw: 'APIError',
        statusCode: 503,
        code: 'CONSENT_SOURCE_UNAVAILABLE',
        message,
    }
}

function baseContextDoc(
    overrides: Partial<NormalizedConsentDocument<unknown>> = {},
): NormalizedConsentDocument<unknown> {
    return {
        id: 'terms',
        version: '1.0',
        required: true,
        revocable: false,
        revision: null,
        revisions: null,
        effectiveAt: null,
        enforceAt: null,
        path: null,
        scopes: [],
        when: undefined,
        ...overrides,
    }
}

async function settledDetailed<T>(
    fn: () => T | Promise<T>,
): Promise<
    | { returned: T }
    | { threw: 'APIError'; statusCode: number; code: string | null; message: string }
    | { threw: string; message: string }
> {
    try {
        return { returned: await fn() }
    } catch (error) {
        if (error instanceof APIError) {
            const body = error.body as { code?: unknown; message?: unknown } | undefined
            return {
                threw: 'APIError',
                statusCode: error.statusCode,
                code: typeof body?.code === 'string' ? body.code : null,
                message: typeof body?.message === 'string' ? body.message : error.message,
            }
        }
        return {
            threw: errorClass(error),
            message: error instanceof Error ? error.message : String(error),
        }
    }
}

function serializeEvaluatedDoc(doc: EvaluatedDocumentState) {
    return {
        id: doc.id,
        version: doc.version,
        required: doc.required,
        revocable: doc.revocable,
        applicable: doc.applicable,
        revision: doc.revision,
        revisions: doc.revisions,
        effectiveAtMs: doc.effectiveAt ? doc.effectiveAt.getTime() : null,
        enforceAtMs: doc.enforceAt ? doc.enforceAt.getTime() : null,
        path: doc.path,
        scopes: [...doc.scopes],
        upcoming: doc.upcoming
            ? {
                  version: doc.upcoming.version,
                  revision: doc.upcoming.revision,
                  revisions: doc.upcoming.revisions,
                  effectiveAtMs: doc.upcoming.effectiveAt.getTime(),
                  enforceAtMs: doc.upcoming.enforceAt.getTime(),
              }
            : null,
    }
}

async function loadContextAndReleases(observe: Observe) {
    try {
        const [context, releases, fields] = await Promise.all([
            import('../../packages/better-consent/src/context'),
            import('../../packages/better-consent/src/releases'),
            import('../../packages/better-consent/src/fields'),
        ])
        return { context, releases, fields }
    } catch (error) {
        observe('module load', { threw: error instanceof Error ? error.constructor.name : typeof error })
        return undefined
    }
}

type ReleaseStep =
    | {
          readonly kind: 'publish'
          readonly doc: 'terms' | 'unknown'
          readonly version: 'v1' | 'v2' | 'v3'
          readonly effectiveAtMs: number
          readonly enforceAtMs: number | null
          readonly revision: string | null
          readonly useMap: boolean
          readonly injectRace: boolean
      }
    | { readonly kind: 'list'; readonly limit: number; readonly useCursor: boolean; readonly badCursor: boolean }
    | { readonly kind: 'resolveDb'; readonly failDb: boolean }

interface ReleaseHistory {
    readonly serialIds: boolean
    readonly enforceReleaseUnique: boolean
    readonly nowMs: number
    readonly steps: readonly ReleaseStep[]
}

const releaseStepArb: fc.Arbitrary<ReleaseStep> = weighted(
    [
        5,
        fc.record({
            kind: fc.constant<'publish'>('publish'),
            doc: weighted(
                [9, fc.constant<'terms' | 'unknown'>('terms')],
                [1, fc.constant<'terms' | 'unknown'>('unknown')],
            ),
            version: fc.constantFrom<'v1' | 'v2' | 'v3'>('v1', 'v2', 'v3'),
            effectiveAtMs: fc.constantFrom(1000, 3000, 5000, 8000, 9000),
            enforceAtMs: fc.constantFrom<number | null>(null, 1500, 5000, 9500, 500),
            revision: fc.constantFrom<string | null>(null, 'r1', 'r2'),
            useMap: fc.boolean(),
            injectRace: fc.boolean(),
        }),
    ],
    [
        3,
        fc.record({
            kind: fc.constant<'list'>('list'),
            limit: fc.constantFrom(1, 2, 10),
            useCursor: fc.boolean(),
            badCursor: fc.boolean(),
        }),
    ],
    [
        2,
        fc.record({
            kind: fc.constant<'resolveDb'>('resolveDb'),
            failDb: fc.boolean(),
        }),
    ],
)

const releaseHistoryArb: fc.Arbitrary<ReleaseHistory> = fc.record({
    serialIds: fc.boolean(),
    enforceReleaseUnique: fc.boolean(),
    nowMs: fc.constantFrom(5000),
    steps: fc.array(releaseStepArb, { minLength: 1, maxLength: 6 }),
})

interface StoredRelModel {
    readonly id: string
    readonly seq: number
    readonly document: string
    readonly version: string
    readonly revision: string | null
    readonly revisions: Record<string, string> | null
    readonly effectiveAtMs: number
    readonly enforceAtMs: number
}

function modelReleases(h: ReleaseHistory): readonly Entry[] {
    const store: StoredRelModel[] = []
    let seq = 1
    let lastCursorAvailable = false
    const out: Entry[] = []

    const compareRowId = (a: StoredRelModel, b: StoredRelModel) => {
        if (h.serialIds) return a.seq - b.seq
        return a.id < b.id ? -1 : a.id > b.id ? 1 : 0
    }

    for (let i = 0; i < h.steps.length; i++) {
        const step = h.steps[i]!
        if (step.kind === 'publish') {
            if (step.doc === 'unknown') {
                out.push([
                    `step[${i}]`,
                    {
                        threw: 'APIError',
                        statusCode: 400,
                        code: 'CONSENT_UNKNOWN_DOCUMENT',
                        message: `Unknown consent document: ${step.doc}`,
                    },
                ])
                continue
            }
            const rev = step.revision
            const revs = step.useMap ? { en: `en-${step.version}`, ja: `ja-${step.version}` } : null
            if (rev !== null && revs !== null) {
                out.push([
                    `step[${i}]`,
                    {
                        threw: 'APIError',
                        statusCode: 400,
                        code: 'CONSENT_INVALID_RELEASE',
                        message: 'Consent release cannot define both revision and revisions',
                    },
                ])
                continue
            }
            const enf = step.enforceAtMs ?? step.effectiveAtMs
            if (enf < step.effectiveAtMs) {
                out.push([
                    `step[${i}]`,
                    {
                        threw: 'APIError',
                        statusCode: 400,
                        code: 'CONSENT_INVALID_RELEASE',
                        message: 'enforceAt cannot precede effectiveAt',
                    },
                ])
                continue
            }
            const existingIdx = store.findIndex((r) => r.document === step.doc && r.version === step.version)
            if (existingIdx >= 0) {
                const existing = store[existingIdx]!
                const matches =
                    existing.revision === rev &&
                    JSON.stringify(existing.revisions) === JSON.stringify(revs) &&
                    existing.effectiveAtMs === step.effectiveAtMs &&
                    existing.enforceAtMs === enf
                if (matches) {
                    out.push([
                        `step[${i}]`,
                        {
                            returned: {
                                created: false,
                                updated: false,
                                id: existing.id,
                                document: existing.document,
                                version: existing.version,
                                revision: existing.revision,
                                revisions: existing.revisions,
                                effectiveAtMs: existing.effectiveAtMs,
                                enforceAtMs: existing.enforceAtMs,
                                createdAtMs: h.nowMs,
                            },
                        },
                    ])
                } else if (existing.effectiveAtMs <= h.nowMs) {
                    out.push([
                        `step[${i}]`,
                        {
                            threw: 'APIError',
                            statusCode: 409,
                            code: 'CONSENT_RELEASE_IMMUTABLE',
                            message: `Release (${step.doc}, ${step.version}) is already effective and cannot be modified`,
                        },
                    ])
                } else {
                    store[existingIdx] = {
                        ...existing,
                        revision: rev,
                        revisions: revs,
                        effectiveAtMs: step.effectiveAtMs,
                        enforceAtMs: enf,
                    }
                    out.push([
                        `step[${i}]`,
                        {
                            returned: {
                                created: false,
                                updated: true,
                                id: existing.id,
                                document: existing.document,
                                version: existing.version,
                                revision: rev,
                                revisions: revs,
                                effectiveAtMs: step.effectiveAtMs,
                                enforceAtMs: enf,
                                createdAtMs: h.nowMs,
                            },
                        },
                    ])
                }
            } else {
                const s = seq++
                const id = h.serialIds ? String(s) : `row_${String(s).padStart(6, '0')}`
                store.push({
                    id,
                    seq: s,
                    document: step.doc,
                    version: step.version,
                    revision: rev,
                    revisions: revs,
                    effectiveAtMs: step.effectiveAtMs,
                    enforceAtMs: enf,
                })
                const raced = h.enforceReleaseUnique && step.injectRace
                out.push([
                    `step[${i}]`,
                    {
                        returned: {
                            created: !raced,
                            updated: false,
                            id,
                            document: step.doc,
                            version: step.version,
                            revision: rev,
                            revisions: revs,
                            effectiveAtMs: step.effectiveAtMs,
                            enforceAtMs: enf,
                            createdAtMs: h.nowMs,
                        },
                    },
                ])
            }
        } else if (step.kind === 'list') {
            if (step.badCursor) {
                out.push([
                    `step[${i}]`,
                    {
                        threw: 'APIError',
                        statusCode: 400,
                        code: 'CONSENT_INVALID_CURSOR',
                        message: 'Invalid cursor',
                    },
                ])
                continue
            }
            const sorted = store.toSorted((a, b) => b.effectiveAtMs - a.effectiveAtMs || compareRowId(b, a))
            const start: number = step.useCursor && lastCursorAvailable ? Math.min(1, sorted.length) : 0
            const slice = sorted.slice(start, start + step.limit)
            const hasMore: boolean = start + step.limit < sorted.length
            lastCursorAvailable = hasMore
            out.push([
                `step[${i}]`,
                {
                    returned: {
                        releases: slice.map((r) => ({
                            id: r.id,
                            document: r.document,
                            version: r.version,
                            revision: r.revision,
                            revisions: r.revisions,
                            effectiveAtMs: r.effectiveAtMs,
                            enforceAtMs: r.enforceAtMs,
                            createdAtMs: h.nowMs,
                        })),
                        hasMore,
                        hasNextCursor: hasMore,
                    },
                },
            ])
        } else {
            if (step.failDb) {
                out.push([`step[${i}]`, failSource503('Failed to load consent releases from database')])
                continue
            }
            const active = store
                .filter((r) => r.effectiveAtMs <= h.nowMs)
                .toSorted(
                    (a, b) =>
                        b.effectiveAtMs - a.effectiveAtMs || b.seq - a.seq || (b.id < a.id ? -1 : b.id > a.id ? 1 : 0),
                )
            const upcoming = store
                .filter((r) => r.effectiveAtMs > h.nowMs)
                .toSorted(
                    (a, b) =>
                        a.effectiveAtMs - b.effectiveAtMs || a.seq - b.seq || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
                )
            out.push([
                `step[${i}]`,
                {
                    returned: {
                        totalRows: store.length,
                        activeVersion: active[0]?.version ?? null,
                        upcomingVersion: upcoming[0]?.version ?? null,
                    },
                },
            ])
        }
    }
    return out
}

const RELEASE_STATES = [
    'publish-effective',
    'republish-idempotent',
    'effective-immutable-rejected',
    'future-updated',
    'unique-race-recovered',
    'serial-id-cursor-paging',
    'invalid-cursor-rejected',
    'db-fail-closed',
] as const

oracleProperty<ReleaseHistory, readonly Entry[]>({
    id: 'releases/lifecycle-and-resolution',
    owns: ['packages/better-consent/src/releases.ts'],
    law: {
        statement:
            'For every sequence of publishConsentRelease, listConsentReleases, and resolveReleasesFromDb operations, effective releases are immutable (409) unless identical, future scheduled releases can be updated, unique-constraint insert races converge idempotently, serial/string cursors paginate stably without skipping ties, and DB failures fail closed with 503.',
        authority: 'Spec §3.2 consentRelease, §4.1 Fail-closed boundary and release immutability.',
        limits: 'Custom releaseFields validators are tested via fields.ts oracle.',
    },
    histories: {
        arbitrary: releaseHistoryArb,
        runs: 220,
        fixedSeeds: SEEDS,
        states: RELEASE_STATES,
        constructed: [
            {
                name: 'immutability-and-future-update',
                enters: ['publish-effective', 'republish-idempotent', 'effective-immutable-rejected', 'future-updated'],
                build: () => ({
                    serialIds: false,
                    enforceReleaseUnique: false,
                    nowMs: 5000,
                    steps: [
                        {
                            kind: 'publish',
                            doc: 'terms',
                            version: 'v1',
                            effectiveAtMs: 5000,
                            enforceAtMs: null,
                            revision: 'r1',
                            useMap: false,
                            injectRace: false,
                        },
                        {
                            kind: 'publish',
                            doc: 'terms',
                            version: 'v1',
                            effectiveAtMs: 5000,
                            enforceAtMs: null,
                            revision: 'r1',
                            useMap: false,
                            injectRace: false,
                        },
                        {
                            kind: 'publish',
                            doc: 'terms',
                            version: 'v1',
                            effectiveAtMs: 5000,
                            enforceAtMs: null,
                            revision: 'r2',
                            useMap: false,
                            injectRace: false,
                        },
                        {
                            kind: 'publish',
                            doc: 'terms',
                            version: 'v2',
                            effectiveAtMs: 8000,
                            enforceAtMs: 9500,
                            revision: 'r1',
                            useMap: false,
                            injectRace: false,
                        },
                        {
                            kind: 'publish',
                            doc: 'terms',
                            version: 'v2',
                            effectiveAtMs: 8000,
                            enforceAtMs: 9500,
                            revision: null,
                            useMap: true,
                            injectRace: false,
                        },
                    ],
                }),
            },
            {
                name: 'race-and-serial-paging',
                enters: [
                    'unique-race-recovered',
                    'serial-id-cursor-paging',
                    'invalid-cursor-rejected',
                    'db-fail-closed',
                ],
                build: () => ({
                    serialIds: true,
                    enforceReleaseUnique: true,
                    nowMs: 5000,
                    steps: [
                        {
                            kind: 'publish',
                            doc: 'terms',
                            version: 'v1',
                            effectiveAtMs: 3000,
                            enforceAtMs: null,
                            revision: 'r1',
                            useMap: false,
                            injectRace: true,
                        },
                        {
                            kind: 'publish',
                            doc: 'terms',
                            version: 'v2',
                            effectiveAtMs: 3000,
                            enforceAtMs: null,
                            revision: 'r2',
                            useMap: false,
                            injectRace: false,
                        },
                        { kind: 'list', limit: 1, useCursor: false, badCursor: false },
                        { kind: 'list', limit: 1, useCursor: true, badCursor: false },
                        { kind: 'list', limit: 1, useCursor: false, badCursor: true },
                        { kind: 'resolveDb', failDb: true },
                    ],
                }),
            },
        ],
    },
    reached: (h) => {
        const states = new Set<string>()
        const created = new Set<string>()
        let effCreated: string | undefined
        let futCreated: string | undefined
        for (const s of h.steps) {
            if (
                s.kind === 'publish' &&
                s.doc === 'terms' &&
                !(s.revision && s.useMap) &&
                (s.enforceAtMs ?? s.effectiveAtMs) >= s.effectiveAtMs
            ) {
                if (h.enforceReleaseUnique && s.injectRace && !created.has(s.version))
                    states.add('unique-race-recovered')
                if (created.has(s.version)) {
                    if (s.version === effCreated) {
                        states.add('republish-idempotent')
                        states.add('effective-immutable-rejected')
                    }
                    if (s.version === futCreated) states.add('future-updated')
                } else {
                    created.add(s.version)
                    if (s.effectiveAtMs <= h.nowMs) {
                        effCreated = s.version
                        states.add('publish-effective')
                    } else {
                        futCreated = s.version
                    }
                }
            }
            if (s.kind === 'list') {
                if (s.badCursor) states.add('invalid-cursor-rejected')
                else if (h.serialIds && s.limit === 1 && created.size >= 2) states.add('serial-id-cursor-paging')
            }
            if (s.kind === 'resolveDb' && s.failDb) states.add('db-fail-closed')
        }
        return [...states]
    },
    model: modelReleases,
    driver: async (h, observe) => {
        const mods = await loadContextAndReleases(observe)
        if (!mods) return

        let failDb = false
        let injectRaceNow = false
        let racedVersion: Record<string, unknown> | null = null
        const db = createMemoryDb({
            serialIds: h.serialIds,
            enforceReleaseUnique: h.enforceReleaseUnique,
            failOnFindMany: (model) => (failDb && model === 'consentRelease' ? new Error('db down') : undefined),
            onBeforeReleaseCreate: (row, insertDirect) => {
                if (!injectRaceNow) return
                injectRaceNow = false
                racedVersion = { ...row }
                insertDirect(racedVersion)
            },
        })

        const docSet = new Set(['terms'])
        let lastCursor: string | null = null

        for (let i = 0; i < h.steps.length; i++) {
            const step = h.steps[i]!
            if (step.kind === 'publish') {
                injectRaceNow =
                    h.enforceReleaseUnique &&
                    step.injectRace &&
                    !db.snapshot('consentRelease').some((r) => r.document === step.doc && r.version === step.version)
                const revs = step.useMap ? { en: `en-${step.version}`, ja: `ja-${step.version}` } : null
                const res = await settledDetailed(async () => {
                    const pub = await mods.releases.publishConsentRelease(
                        db.adapter,
                        docSet,
                        {},
                        {
                            document: step.doc,
                            version: step.version,
                            revision: step.revision,
                            revisions: revs,
                            effectiveAt: new Date(step.effectiveAtMs),
                            ...(step.enforceAtMs !== null ? { enforceAt: new Date(step.enforceAtMs) } : {}),
                        },
                        new Date(h.nowMs),
                    )
                    return {
                        created: pub.created,
                        updated: pub.updated,
                        id: pub.release.id,
                        document: pub.release.document,
                        version: pub.release.version,
                        revision: pub.release.revision,
                        revisions: pub.release.revisions,
                        effectiveAtMs: pub.release.effectiveAt.getTime(),
                        enforceAtMs: pub.release.enforceAt.getTime(),
                        createdAtMs: pub.release.createdAt.getTime(),
                    }
                })
                injectRaceNow = false
                observe(`step[${i}]`, res)
            } else if (step.kind === 'list') {
                const res = await settledDetailed(async () => {
                    const page = await mods.releases.listConsentReleases(
                        db.adapter,
                        {},
                        {
                            limit: step.limit,
                            ...(step.badCursor
                                ? { cursor: '!!!' }
                                : step.useCursor && lastCursor
                                  ? { cursor: lastCursor }
                                  : {}),
                        },
                        h.serialIds,
                    )
                    lastCursor = page.nextCursor
                    return {
                        releases: page.releases.map((r) => ({
                            id: r.id,
                            document: r.document,
                            version: r.version,
                            revision: r.revision,
                            revisions: r.revisions,
                            effectiveAtMs: r.effectiveAt.getTime(),
                            enforceAtMs: r.enforceAt.getTime(),
                            createdAtMs: r.createdAt.getTime(),
                        })),
                        hasMore: page.hasMore,
                        hasNextCursor: page.nextCursor !== null,
                    }
                })
                observe(`step[${i}]`, res)
            } else {
                failDb = step.failDb
                const res = await settledDetailed(async () => {
                    const map = await mods.releases.resolveReleasesFromDb(db.adapter, ['terms'], new Date(h.nowMs))
                    const entry = map.get('terms')
                    return {
                        totalRows: entry?.totalRows ?? 0,
                        activeVersion: entry?.active?.version ?? null,
                        upcomingVersion: entry?.upcoming?.version ?? null,
                    }
                })
                failDb = false
                observe(`step[${i}]`, res)
            }
        }
    },
    check: traceCheck('releases/lifecycle-and-resolution'),
    calibrations: [
        {
            name: 'effective release overwritten in place',
            law: 'releases/lifecycle-and-resolution',
            history: { constructed: 'immutability-and-future-update' },
            corrupt: (trace) =>
                replaceAt(trace, 'step[2]', () => ({ returned: { created: false, updated: true, version: 'v1' } })),
        },
        {
            name: 'DB failure silently ignored on resolve',
            law: 'releases/lifecycle-and-resolution',
            history: { constructed: 'race-and-serial-paging' },
            corrupt: (trace) =>
                replaceAt(trace, 'step[5]', () => ({
                    returned: { totalRows: 0, activeVersion: null, upcomingVersion: null },
                })),
        },
    ],
})

type ReleaseBoundaryScenario =
    | 'unique-errors-and-validation'
    | 'custom-fields-and-same-value'
    | 'pagination-and-db-batches'

interface ReleaseBoundaryHistory {
    readonly scenario: ReleaseBoundaryScenario
}

const RELEASE_BOUNDARY_STATES = [
    'unique-errors-and-validation',
    'custom-fields-and-same-value',
    'pagination-and-db-batches',
] as const

const RELEASE_BOUNDARY_MODEL: Record<ReleaseBoundaryScenario, Record<string, unknown>> = {
    'unique-errors-and-validation': {
        verNonString: {
            threw: 'APIError',
            statusCode: 400,
            code: 'CONSENT_INVALID_RELEASE',
            message: 'Consent release version must be a non-empty string',
        },
        verEmpty: {
            threw: 'APIError',
            statusCode: 400,
            code: 'CONSENT_INVALID_RELEASE',
            message: 'Consent release version must be a non-empty string',
        },
        verTooLong: {
            threw: 'APIError',
            statusCode: 400,
            code: 'CONSENT_INVALID_RELEASE',
            message: 'Consent release version must be a non-empty string',
        },
        verMax128Ok: { returned: { versionLen: 128 } },
        revNonString: {
            threw: 'APIError',
            statusCode: 400,
            code: 'CONSENT_INVALID_RELEASE',
            message: 'Invalid consent release revision',
        },
        revEmpty: {
            threw: 'APIError',
            statusCode: 400,
            code: 'CONSENT_INVALID_RELEASE',
            message: 'Invalid consent release revision',
        },
        revTooLong: {
            threw: 'APIError',
            statusCode: 400,
            code: 'CONSENT_INVALID_RELEASE',
            message: 'Invalid consent release revision',
        },
        revMax512Ok: { returned: { revisionLen: 512 } },
        revsNonPlain: {
            threw: 'APIError',
            statusCode: 400,
            code: 'CONSENT_INVALID_RELEASE',
            message: 'Invalid consent release revisions map',
        },
        revsEmptyMap: {
            threw: 'APIError',
            statusCode: 400,
            code: 'CONSENT_INVALID_RELEASE',
            message: 'Invalid revisions map: cannot be empty',
        },
        badEffStr: {
            threw: 'APIError',
            statusCode: 400,
            code: 'CONSENT_INVALID_RELEASE',
            message: 'Invalid effectiveAt or enforceAt date',
        },
        badEffNaN: {
            threw: 'APIError',
            statusCode: 400,
            code: 'CONSENT_INVALID_RELEASE',
            message: 'Invalid effectiveAt or enforceAt date',
        },
        badEffInvalidDate: {
            threw: 'APIError',
            statusCode: 400,
            code: 'CONSENT_INVALID_RELEASE',
            message: 'Invalid effectiveAt or enforceAt date',
        },
        badEffObj: {
            threw: 'APIError',
            statusCode: 400,
            code: 'CONSENT_INVALID_RELEASE',
            message: 'Invalid effectiveAt or enforceAt date',
        },
        badEffBool: {
            threw: 'APIError',
            statusCode: 400,
            code: 'CONSENT_INVALID_RELEASE',
            message: 'Invalid effectiveAt or enforceAt date',
        },
        badEnfStr: {
            threw: 'APIError',
            statusCode: 400,
            code: 'CONSENT_INVALID_RELEASE',
            message: 'Invalid effectiveAt or enforceAt date',
        },
        strAndEpochDatesOk: { returned: { effectiveAtMs: 1767225600000, enforceAtMs: 1767225600000 } },
        revMapCreate: { returned: { created: true, updated: false } },
        revMapSame: { returned: { created: false, updated: false } },
        revMapDiffKey: {
            threw: 'APIError',
            statusCode: 409,
            code: 'CONSENT_RELEASE_IMMUTABLE',
            message: 'Release (terms, v-revmap) is already effective and cannot be modified',
        },
        revMapExtraKey: {
            threw: 'APIError',
            statusCode: 409,
            code: 'CONSENT_RELEASE_IMMUTABLE',
            message: 'Release (terms, v-revmap) is already effective and cannot be modified',
        },
        revMapDiffVal: {
            threw: 'APIError',
            statusCode: 409,
            code: 'CONSENT_RELEASE_IMMUTABLE',
            message: 'Release (terms, v-revmap) is already effective and cannot be modified',
        },
        revMapToNull: {
            threw: 'APIError',
            statusCode: 409,
            code: 'CONSENT_RELEASE_IMMUTABLE',
            message: 'Release (terms, v-revmap) is already effective and cannot be modified',
        },
        nullRevsToMap: {
            threw: 'APIError',
            statusCode: 409,
            code: 'CONSENT_RELEASE_IMMUTABLE',
            message: 'Release (terms, v-nullrevs) is already effective and cannot be modified',
        },
        raceCodeNonError: { returned: { created: false, updated: false } },
        raceErrcode: { returned: { created: false, updated: false } },
        raceErrno: { returned: { created: false, updated: false } },
        raceMsgError: { returned: { created: false, updated: false } },
        raceDepth4Ok: { returned: { created: false, updated: false } },
        raceDepth5Rejected: { threw: 'Error', message: 'w0' },
        raceStringErrRejected: { threw: 'string', message: 'raw-str-err' },
        racePlainDupMsgRejected: { threw: 'object', message: '[object Object]' },
        raceNoRowRejected: { threw: 'object', message: '[object Object]' },
        futureUpdateNullRow: {
            threw: 'APIError',
            statusCode: 500,
            code: 'CONSENT_RELEASE_FAILED',
            message: 'Failed to update scheduled consent release',
        },
        directUniqueBool: {
            isNullFalse: { returned: false },
            isStrFalse: { returned: false },
            isDepth5False: { returned: false },
            isCodeTrue: { returned: true },
        },
    },
    'custom-fields-and-same-value': {
        createdFields: {
            returned: {
                managedBy: 'server-op',
                note: 'n1',
                count: 1,
                flag: true,
                publishedAtMs: 2000,
                tags: ['a', 'b'],
                meta: { k: 1, nil: null, nested: { arr: [1, 2] }, obj: { p: 1 } },
            },
        },
        republishIdempotent: { returned: { created: false, updated: false } },
        diffNote: {
            threw: 'APIError',
            statusCode: 409,
            code: 'CONSENT_RELEASE_IMMUTABLE',
            message: 'Release (terms, v-fields) is already effective and cannot be modified',
        },
        diffDate: {
            threw: 'APIError',
            statusCode: 409,
            code: 'CONSENT_RELEASE_IMMUTABLE',
            message: 'Release (terms, v-fields) is already effective and cannot be modified',
        },
        diffOmittedDate: {
            threw: 'APIError',
            statusCode: 409,
            code: 'CONSENT_RELEASE_IMMUTABLE',
            message: 'Release (terms, v-fields) is already effective and cannot be modified',
        },
        diffArrLen: {
            threw: 'APIError',
            statusCode: 409,
            code: 'CONSENT_RELEASE_IMMUTABLE',
            message: 'Release (terms, v-fields) is already effective and cannot be modified',
        },
        diffArrElem: {
            threw: 'APIError',
            statusCode: 409,
            code: 'CONSENT_RELEASE_IMMUTABLE',
            message: 'Release (terms, v-fields) is already effective and cannot be modified',
        },
        diffNullVsObj: {
            threw: 'APIError',
            statusCode: 409,
            code: 'CONSENT_RELEASE_IMMUTABLE',
            message: 'Release (terms, v-fields) is already effective and cannot be modified',
        },
        diffObjVsNull: {
            threw: 'APIError',
            statusCode: 409,
            code: 'CONSENT_RELEASE_IMMUTABLE',
            message: 'Release (terms, v-fields) is already effective and cannot be modified',
        },
        diffArrVsObj: {
            threw: 'APIError',
            statusCode: 409,
            code: 'CONSENT_RELEASE_IMMUTABLE',
            message: 'Release (terms, v-fields) is already effective and cannot be modified',
        },
        diffObjVsArr: {
            threw: 'APIError',
            statusCode: 409,
            code: 'CONSENT_RELEASE_IMMUTABLE',
            message: 'Release (terms, v-fields) is already effective and cannot be modified',
        },
        diffObjVsPrim: {
            threw: 'APIError',
            statusCode: 409,
            code: 'CONSENT_RELEASE_IMMUTABLE',
            message: 'Release (terms, v-fields) is already effective and cannot be modified',
        },
        diffKeyCount: {
            threw: 'APIError',
            statusCode: 409,
            code: 'CONSENT_RELEASE_IMMUTABLE',
            message: 'Release (terms, v-fields) is already effective and cannot be modified',
        },
        diffMissingOwnKey: {
            threw: 'APIError',
            statusCode: 409,
            code: 'CONSENT_RELEASE_IMMUTABLE',
            message: 'Release (terms, v-fields) is already effective and cannot be modified',
        },
        diffNestedVal: {
            threw: 'APIError',
            statusCode: 409,
            code: 'CONSENT_RELEASE_IMMUTABLE',
            message: 'Release (terms, v-fields) is already effective and cannot be modified',
        },
        futureUpdatedPersisted: {
            created: false,
            updated: true,
            revision: null,
            revisions: { en: 'up-en' },
            effectiveAtMs: 9000,
            enforceAtMs: 9500,
            note: 'final',
        },
        seededVariants: {
            listNullRevs: null,
            listNullEnforceMs: 1000,
            listUndefEnforceRevs: { en: 'obj-en' },
            listUndefEnforceMs: 1200,
            idempotentUndefEnforce: { created: false, updated: false },
            resolveNullRevs: null,
            resolveNullEnforceMs: 1000,
            resolveObjRevs: { en: 'obj-en' },
            resolveObjEnforceMs: 1200,
        },
    },
    'pagination-and-db-batches': {
        utf8DescIds: ['\u{1F601}', '\u{1F600}', '\uE000', 'ab', 'a', '2', '10'],
        pageATiedIds: ['t5', 't4'],
        pageAHasMore: true,
        pageBTiedExactIds: ['t3'],
        pageBHasMore: true,
        pageBHasCursor: true,
        pageCTiedLastId: ['t2'],
        pageDMixedNewerAndBoundaryIds: ['t1', 'n2', 'n1', 'm1', 'b3'],
        pageDHasMore: true,
        pageFinalIds: ['old'],
        pageFinalHasMore: false,
        pageFinalNextCursor: null,
        pageUnfilteredHasPrivacy: true,
        allPageFetchesSpecifiedLimit: true,
        serialDescIds: ['b', 'a', '12', '10', '2'],
        serialTiedCursorIds: ['12', '10'],
        serialTiedCursorHasMore: true,
        strictlyNewerUnsortedIds: ['a-4000', 'z-3000'],
        directCmp: {
            utf8PrefixLt: true,
            utf8PrefixGt: true,
            utf8Eq: true,
            idNonSerialDigits: true,
            idSerialDigitsLen: true,
            idSerialDigitsEqLen: true,
            idSerialNumVsNonNum: true,
            idSerialNonNumVsNum: true,
            idSerialNumVsPunct: true,
            idSerialPunctVsNum: true,
            idSerialBothNonNum: true,
        },
        badBase64WithEq: {
            threw: 'APIError',
            statusCode: 400,
            code: 'CONSENT_INVALID_CURSOR',
            message: 'Invalid cursor',
        },
        badNonJsonCursor: {
            threw: 'APIError',
            statusCode: 400,
            code: 'CONSENT_INVALID_CURSOR',
            message: 'Invalid cursor',
        },
        multiPage: {
            privacyExcluded: true,
            totalRows: 501,
            activeVersion: 'v-p2',
            calls: 2,
            usedCursorGt: true,
            sawSortAsc: true,
            sawLimit500: true,
        },
        tiedOnlyNoOlderIds: ['old'],
        tiedOnlyNoOlderHasMore: false,
        tiedOnlyNoOlderNextCursor: null,
        emptyTailStopCalls: 1,
        sameCursorStopCalls: 2,
        pageCapCalls: 200,
        tieOrderActiveId: 'v-id-b',
        tieOrderUpcomingId: 'v-id-a',
        effOrderActiveVersion: 'v-eff',
        crOrderActiveVersion: 'v-cr-new',
        effOrderUpcomingVersion: 'v-up-soon',
        crOrderUpcomingVersion: 'v-up-early',
    },
}

oracleProperty<ReleaseBoundaryHistory, readonly Entry[]>({
    id: 'releases/boundaries-and-pagination',
    owns: ['packages/better-consent/src/releases.ts'],
    law: {
        statement:
            'For every release validation boundary, unique-constraint cause chain up to depth 4, typed releaseField match, UTF-8/serial keyset pagination split, and paginated DB release resolution, publishConsentRelease, listConsentReleases, and resolveReleasesFromDb match specification without document leaks or unbounded paging.',
        authority: 'Spec §3.2 consentRelease, §4.1 Fail-closed and release immutability.',
        limits: 'Uses synthetic adapters for 500-row pagination and 200-page safety cap.',
    },
    histories: {
        arbitrary: fc.record({
            scenario: fc.constantFrom<ReleaseBoundaryScenario>(
                'unique-errors-and-validation',
                'custom-fields-and-same-value',
                'pagination-and-db-batches',
            ),
        }),
        runs: 8,
        fixedSeeds: SEEDS,
        states: RELEASE_BOUNDARY_STATES,
        constructed: RELEASE_BOUNDARY_STATES.map((scenario) => ({
            name: scenario,
            enters: [scenario],
            build: () => ({ scenario }),
        })),
    },
    reached: (h) => [h.scenario],
    model: (h) => [['boundary', RELEASE_BOUNDARY_MODEL[h.scenario]]],
    driver: async (h, observe) => {
        const mods = await loadContextAndReleases(observe)
        if (!mods) return

        const {
            compareId,
            compareUtf8,
            encodeCursor,
            isUniqueConstraintError,
            pageKeysetDesc,
            publishConsentRelease,
            listConsentReleases,
            resolveReleasesFromDb,
        } = mods.releases
        const docSet = new Set(['terms'])
        const now = new Date(5000)

        if (h.scenario === 'unique-errors-and-validation') {
            const db = createMemoryDb({ enforceReleaseUnique: true })
            const runPub = (input: Record<string, unknown>) =>
                settledDetailed(async () => {
                    const res = await publishConsentRelease(db.adapter, docSet, {}, input as never, now)
                    return { created: res.created, updated: res.updated }
                })

            const verMax128Raw = await settledDetailed(async () => {
                const res = await publishConsentRelease(
                    db.adapter,
                    docSet,
                    {},
                    { document: 'terms', version: 'v'.repeat(128), effectiveAt: new Date(1000) },
                    now,
                )
                return { versionLen: res.release.version.length }
            })
            const revMax512Raw = await settledDetailed(async () => {
                const res = await publishConsentRelease(
                    db.adapter,
                    docSet,
                    {},
                    {
                        document: 'terms',
                        version: 'v-rev512',
                        revision: 'r'.repeat(512),
                        effectiveAt: new Date(1000),
                    },
                    now,
                )
                return { revisionLen: res.release.revision?.length ?? -1 }
            })
            const strAndEpochDatesOk = await settledDetailed(async () => {
                const res = await publishConsentRelease(
                    db.adapter,
                    docSet,
                    {},
                    {
                        document: 'terms',
                        version: 'v-str-num',
                        effectiveAt: '2026-01-01T00:00:00.000Z',
                        enforceAt: 1767225600000 as unknown as string,
                    },
                    now,
                )
                return {
                    effectiveAtMs: res.release.effectiveAt.getTime(),
                    enforceAtMs: res.release.enforceAt.getTime(),
                }
            })

            const revMapCreate = await runPub({
                document: 'terms',
                version: 'v-revmap',
                revision: null,
                revisions: { en: 'a' },
                effectiveAt: new Date(1000),
            })
            const revMapSame = await runPub({
                document: 'terms',
                version: 'v-revmap',
                revision: null,
                revisions: { en: 'a' },
                effectiveAt: new Date(1000),
            })
            const revMapDiffKey = await runPub({
                document: 'terms',
                version: 'v-revmap',
                revision: null,
                revisions: { fr: 'a' },
                effectiveAt: new Date(1000),
            })
            const revMapExtraKey = await runPub({
                document: 'terms',
                version: 'v-revmap',
                revision: null,
                revisions: { en: 'a', fr: 'b' },
                effectiveAt: new Date(1000),
            })
            const revMapDiffVal = await runPub({
                document: 'terms',
                version: 'v-revmap',
                revision: null,
                revisions: { en: 'b' },
                effectiveAt: new Date(1000),
            })
            const revMapToNull = await runPub({
                document: 'terms',
                version: 'v-revmap',
                revision: null,
                revisions: null,
                effectiveAt: new Date(1000),
            })
            await runPub({
                document: 'terms',
                version: 'v-nullrevs',
                revision: null,
                revisions: null,
                effectiveAt: new Date(1000),
            })
            const nullRevsToMap = await runPub({
                document: 'terms',
                version: 'v-nullrevs',
                revision: null,
                revisions: { en: 'a' },
                effectiveAt: new Date(1000),
            })

            let nextRaceErr: unknown
            let preinsertRaced = true
            let returnNullUpdate = false
            const customDb: DBAdapter = {
                ...db.adapter,
                create: async (params) => {
                    if (nextRaceErr !== undefined) {
                        const err = nextRaceErr
                        nextRaceErr = undefined
                        if (preinsertRaced) {
                            db.seedRow('consentRelease', { ...params.data })
                        }
                        throw err
                    }
                    return db.adapter.create(params)
                },
                update: async (params) => {
                    if (returnNullUpdate) {
                        returnNullUpdate = false
                        return null
                    }
                    return db.adapter.update(params)
                },
            }

            const runRace = (ver: string, err: unknown, seedRace = true) =>
                settledDetailed(async () => {
                    nextRaceErr = err
                    preinsertRaced = seedRace
                    const res = await publishConsentRelease(
                        customDb,
                        docSet,
                        {},
                        { document: 'terms', version: ver, effectiveAt: new Date(1000) },
                        now,
                    )
                    return { created: res.created, updated: res.updated }
                })

            const raceCodeNonError = await runRace('r-code', {
                code: 'SQLITE_CONSTRAINT_UNIQUE',
                message: 'plain constraint fail',
            })
            const raceErrcode = await runRace('r-errcode', { errcode: '23505' })
            const raceErrno = await runRace('r-errno', { errno: 1062 })
            const raceMsgError = await runRace('r-msg', new Error('Duplicate key violation'))
            const raceDepth4Ok = await runRace(
                'r-d4',
                new Error('w0', {
                    cause: new Error('w1', {
                        cause: { cause: { cause: { code: 'P2002' } } },
                    }),
                }),
            )
            const raceDepth5Err = new Error('w0', {
                cause: { cause: { cause: { cause: { cause: { code: 'P2002' } } } } },
            })
            const raceDepth5Rejected = await runRace('r-d5', raceDepth5Err)
            const raceStringErrRejected = await runRace('r-str', 'raw-str-err')
            const racePlainDupMsgRejected = await runRace('r-plain-dup', { message: 'duplicate' })
            const raceNoRowRejected = await runRace('r-missing', { code: '23505' }, false)

            await publishConsentRelease(
                customDb,
                docSet,
                {},
                { document: 'terms', version: 'v-fut-null', revision: 'r1', effectiveAt: new Date(8000) },
                now,
            )
            returnNullUpdate = true
            const futureUpdateNullRow = await settledDetailed(() =>
                publishConsentRelease(
                    customDb,
                    docSet,
                    {},
                    { document: 'terms', version: 'v-fut-null', revision: 'r2', effectiveAt: new Date(8000) },
                    now,
                ),
            )

            observe('boundary', {
                verNonString: await runPub({ document: 'terms', version: 123, effectiveAt: new Date(1000) }),
                verEmpty: await runPub({ document: 'terms', version: '', effectiveAt: new Date(1000) }),
                verTooLong: await runPub({ document: 'terms', version: 'v'.repeat(129), effectiveAt: new Date(1000) }),
                verMax128Ok: verMax128Raw,
                revNonString: await runPub({
                    document: 'terms',
                    version: 'v-badrev',
                    revision: 123,
                    effectiveAt: new Date(1000),
                }),
                revEmpty: await runPub({
                    document: 'terms',
                    version: 'v-emptyrev',
                    revision: '',
                    effectiveAt: new Date(1000),
                }),
                revTooLong: await runPub({
                    document: 'terms',
                    version: 'v-longrev',
                    revision: 'r'.repeat(513),
                    effectiveAt: new Date(1000),
                }),
                revMax512Ok: revMax512Raw,
                revsNonPlain: await runPub({
                    document: 'terms',
                    version: 'v-arrrev',
                    revisions: ['bad'],
                    effectiveAt: new Date(1000),
                }),
                revsEmptyMap: await runPub({
                    document: 'terms',
                    version: 'v-emptyrevs',
                    revisions: {},
                    effectiveAt: new Date(1000),
                }),
                badEffStr: await runPub({ document: 'terms', version: 'v-d1', effectiveAt: 'bad-iso' }),
                badEffNaN: await runPub({ document: 'terms', version: 'v-d2', effectiveAt: Number.NaN }),
                badEffInvalidDate: await runPub({
                    document: 'terms',
                    version: 'v-d3',
                    effectiveAt: new Date(Number.NaN),
                }),
                badEffObj: await runPub({ document: 'terms', version: 'v-d4', effectiveAt: {} }),
                badEffBool: await runPub({ document: 'terms', version: 'v-d4b', effectiveAt: true }),
                badEnfStr: await runPub({
                    document: 'terms',
                    version: 'v-d5',
                    effectiveAt: new Date(1000),
                    enforceAt: 'bad-iso',
                }),
                strAndEpochDatesOk,
                revMapCreate,
                revMapSame,
                revMapDiffKey,
                revMapExtraKey,
                revMapDiffVal,
                revMapToNull,
                nullRevsToMap,
                raceCodeNonError,
                raceErrcode,
                raceErrno,
                raceMsgError,
                raceDepth4Ok,
                raceDepth5Rejected,
                raceStringErrRejected,
                racePlainDupMsgRejected,
                raceNoRowRejected,
                futureUpdateNullRow,
                directUniqueBool: {
                    isNullFalse: await settledDetailed(() => isUniqueConstraintError(null)),
                    isStrFalse: await settledDetailed(() => isUniqueConstraintError('str')),
                    isDepth5False: await settledDetailed(() => isUniqueConstraintError(raceDepth5Err)),
                    isCodeTrue: await settledDetailed(() =>
                        isUniqueConstraintError({ code: 'SQLITE_CONSTRAINT_UNIQUE' }),
                    ),
                },
            })
            return
        }

        if (h.scenario === 'custom-fields-and-same-value') {
            try {
                const db = createMemoryDb({ enforceReleaseUnique: false })
                const fieldsSpec: ConsentFields = {
                    note: { type: 'string', required: false },
                    count: { type: 'number', required: false },
                    flag: { type: 'boolean', required: false },
                    publishedAt: { type: 'date', required: false },
                    tags: { type: 'string[]', required: false },
                    meta: { type: 'json', required: false },
                    managedBy: { type: 'string', required: false, input: false },
                }
                const baseFields = {
                    note: 'n1',
                    count: 1,
                    flag: true,
                    publishedAt: new Date(2000),
                    tags: ['a', 'b'],
                    meta: { k: 1, nil: null, nested: { arr: [1, 2] }, obj: { p: 1 } },
                    managedBy: 'server-op',
                }
                const createdFields = await settledDetailed(async () => {
                    const res = await publishConsentRelease(
                        db.adapter,
                        docSet,
                        fieldsSpec,
                        { document: 'terms', version: 'v-fields', effectiveAt: new Date(1000), fields: baseFields },
                        now,
                    )
                    const pubAt = Reflect.get(res.release, 'publishedAt') as Date
                    return {
                        managedBy: Reflect.get(res.release, 'managedBy'),
                        note: Reflect.get(res.release, 'note'),
                        count: Reflect.get(res.release, 'count'),
                        flag: Reflect.get(res.release, 'flag'),
                        publishedAtMs: pubAt.getTime(),
                        tags: Reflect.get(res.release, 'tags'),
                        meta: Reflect.get(res.release, 'meta'),
                    }
                })

                const repub = (fields: Record<string, unknown>) =>
                    settledDetailed(async () => {
                        const res = await publishConsentRelease(
                            db.adapter,
                            docSet,
                            fieldsSpec,
                            { document: 'terms', version: 'v-fields', effectiveAt: new Date(1000), fields },
                            now,
                        )
                        return { created: res.created, updated: res.updated }
                    })

                const republishIdempotent = await repub({
                    note: 'n1',
                    count: 1,
                    flag: true,
                    publishedAt: new Date(2000),
                    tags: ['a', 'b'],
                    meta: { k: 1, nil: null, nested: { arr: [1, 2] }, obj: { p: 1 } },
                    managedBy: 'server-op',
                })
                const diffNote = await repub({ ...baseFields, note: 'n2' })
                const diffDate = await repub({ ...baseFields, publishedAt: new Date(3000) })
                const diffOmittedDate = await repub({
                    note: 'n1',
                    count: 1,
                    flag: true,
                    tags: ['a', 'b'],
                    meta: baseFields.meta,
                    managedBy: 'server-op',
                })
                const diffArrLen = await repub({ ...baseFields, tags: ['a'] })
                const diffArrElem = await repub({ ...baseFields, tags: ['a', 'c'] })
                const diffNullVsObj = await repub({
                    ...baseFields,
                    meta: { k: 1, nil: { x: 1 }, nested: { arr: [1, 2] }, obj: { p: 1 } },
                })
                const diffObjVsNull = await repub({
                    ...baseFields,
                    meta: { k: 1, nil: null, nested: { arr: [1, 2] }, obj: null },
                })
                const diffArrVsObj = await repub({
                    ...baseFields,
                    meta: { k: 1, nil: null, nested: { arr: { '0': 1, '1': 2, length: 2 } }, obj: { p: 1 } },
                })
                const diffObjVsArr = await repub({
                    ...baseFields,
                    meta: { k: 1, nil: null, nested: { arr: [1, 2] }, obj: [1] },
                })
                const diffObjVsPrim = await repub({
                    ...baseFields,
                    meta: { k: 1, nil: null, nested: { arr: [1, 2] }, obj: 5 },
                })
                const diffKeyCount = await repub({
                    ...baseFields,
                    meta: { k: 1, nil: null, nested: { arr: [1, 2] } },
                })
                const diffMissingOwnKey = await repub({
                    ...baseFields,
                    meta: { k: 1, nil: null, nested: { arr: [1, 2] }, other: { p: 1 } },
                })
                const diffNestedVal = await repub({
                    ...baseFields,
                    meta: { k: 1, nil: null, nested: { arr: [1, 2] }, obj: { p: 2 } },
                })

                await publishConsentRelease(
                    db.adapter,
                    docSet,
                    fieldsSpec,
                    {
                        document: 'terms',
                        version: 'v-fut-persisted',
                        revision: 'draft-rev',
                        effectiveAt: new Date(8000),
                        enforceAt: new Date(8500),
                        fields: { note: 'draft' },
                    },
                    now,
                )
                const futUpd = await publishConsentRelease(
                    db.adapter,
                    docSet,
                    fieldsSpec,
                    {
                        document: 'terms',
                        version: 'v-fut-persisted',
                        revision: null,
                        revisions: { en: 'up-en' },
                        effectiveAt: new Date(9000),
                        enforceAt: new Date(9500),
                        fields: { note: 'final' },
                    },
                    now,
                )
                const futListed = await listConsentReleases(
                    db.adapter,
                    fieldsSpec,
                    { document: 'terms', limit: 1 },
                    false,
                )
                const relRead = futListed.releases[0]!

                const dbSeeded = createMemoryDb()
                dbSeeded.seedRow('consentRelease', {
                    id: 's1',
                    document: 'terms',
                    version: 's-null-enforce',
                    revision: 'r1',
                    revisions: 'null',
                    effectiveAt: new Date(1000),
                    enforceAt: null,
                    createdAt: new Date(100),
                })
                dbSeeded.seedRow('consentRelease', {
                    id: 's2',
                    document: 'terms',
                    version: 's-undef-enforce',
                    revision: null,
                    revisions: { en: 'obj-en' },
                    effectiveAt: new Date(1200),
                    createdAt: new Date(200),
                })
                const seededListed = await listConsentReleases(dbSeeded.adapter, {}, { document: 'terms' }, false)
                const idemUndef = await publishConsentRelease(
                    dbSeeded.adapter,
                    docSet,
                    {},
                    {
                        document: 'terms',
                        version: 's-undef-enforce',
                        revision: null,
                        revisions: { en: 'obj-en' },
                        effectiveAt: new Date(1200),
                    },
                    now,
                )
                const resolvedSeeded = (await resolveReleasesFromDb(dbSeeded.adapter, ['terms'], now)).get('terms')!
                const resolvedNull = (await resolveReleasesFromDb(dbSeeded.adapter, ['terms'], new Date(1100))).get(
                    'terms',
                )!

                observe('boundary', {
                    createdFields,
                    republishIdempotent,
                    diffNote,
                    diffDate,
                    diffOmittedDate,
                    diffArrLen,
                    diffArrElem,
                    diffNullVsObj,
                    diffObjVsNull,
                    diffArrVsObj,
                    diffObjVsArr,
                    diffObjVsPrim,
                    diffKeyCount,
                    diffMissingOwnKey,
                    diffNestedVal,
                    futureUpdatedPersisted: {
                        created: futUpd.created,
                        updated: futUpd.updated,
                        revision: relRead.revision,
                        revisions: relRead.revisions,
                        effectiveAtMs: relRead.effectiveAt.getTime(),
                        enforceAtMs: relRead.enforceAt.getTime(),
                        note: Reflect.get(relRead, 'note'),
                    },
                    seededVariants: {
                        listNullRevs: seededListed.releases[1]!.revisions,
                        listNullEnforceMs: seededListed.releases[1]!.enforceAt.getTime(),
                        listUndefEnforceRevs: seededListed.releases[0]!.revisions,
                        listUndefEnforceMs: seededListed.releases[0]!.enforceAt.getTime(),
                        idempotentUndefEnforce: { created: idemUndef.created, updated: idemUndef.updated },
                        resolveNullRevs: resolvedNull.active!.revisions,
                        resolveNullEnforceMs: resolvedNull.active!.enforceAt.getTime(),
                        resolveObjRevs: resolvedSeeded.active!.revisions,
                        resolveObjEnforceMs: resolvedSeeded.active!.enforceAt.getTime(),
                    },
                })
            } catch (error) {
                observe('boundary', { unexpectedError: errorClass(error) })
            }
            return
        }

        // scenario === 'pagination-and-db-batches'
        try {
            const dbUtf8 = createMemoryDb()
            for (const id of ['10', 'a', '\uE000', '2', 'ab', '\u{1F600}', '\u{1F601}']) {
                dbUtf8.seedRow('consentRelease', {
                    id,
                    document: 'terms',
                    version: id,
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(6000),
                    enforceAt: new Date(6000),
                    createdAt: new Date(100),
                })
            }
            const utf8Page = await listConsentReleases(dbUtf8.adapter, {}, { document: 'terms', limit: 10 }, false)

            const dbPage = createMemoryDb()
            const seedTerm = (id: string, effMs: number, doc = 'terms') =>
                dbPage.seedRow('consentRelease', {
                    id,
                    document: doc,
                    version: id,
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(effMs),
                    enforceAt: new Date(effMs),
                    createdAt: new Date(100),
                })

            // Insert out of order + unrelated privacy doc to require DB-side filtering & sorting
            seedTerm('priv-top', 9999, 'privacy')
            seedTerm('t1', 6000)
            seedTerm('t3', 6000)
            seedTerm('t5', 6000)
            seedTerm('t2', 6000)
            seedTerm('t4', 6000)
            seedTerm('m1', 3000)
            seedTerm('n1', 4000)
            seedTerm('b1', 2000)
            seedTerm('n2', 4000)
            seedTerm('b3', 2000)
            seedTerm('b2', 2000)
            seedTerm('old', 1000)

            let allPageFetchesSpecifiedLimit = true
            const pageAuditDb: DBAdapter = {
                ...dbPage.adapter,
                findMany: (async (params) => {
                    if (params.limit === undefined) allPageFetchesSpecifiedLimit = false
                    const rows = await dbPage.adapter.findMany(params)
                    if (params.sortBy && params.sortBy.direction !== 'desc') {
                        return rows.toReversed()
                    }
                    return rows
                }) as DBAdapter['findMany'],
            }

            const pageA = await listConsentReleases(pageAuditDb, {}, { document: 'terms', limit: 2 }, false)
            const pageB = await listConsentReleases(
                pageAuditDb,
                {},
                { document: 'terms', limit: 1, cursor: pageA.nextCursor! },
                false,
            )
            const pageC = await listConsentReleases(
                pageAuditDb,
                {},
                { document: 'terms', limit: 1, cursor: pageB.nextCursor! },
                false,
            )
            const pageD = await listConsentReleases(
                pageAuditDb,
                {},
                { document: 'terms', limit: 5, cursor: pageC.nextCursor! },
                false,
            )
            const pagePreFinal = await listConsentReleases(
                pageAuditDb,
                {},
                { document: 'terms', limit: 2, cursor: pageD.nextCursor! },
                false,
            )
            const pageFinal = await listConsentReleases(
                pageAuditDb,
                {},
                { document: 'terms', limit: 2, cursor: pagePreFinal.nextCursor! },
                false,
            )
            const tiedOnlyNoOlder = await listConsentReleases(
                pageAuditDb,
                {},
                { document: 'terms', limit: 2, cursor: encodeCursor(new Date(1000), 'z') },
                false,
            )
            const pageUnfiltered = await listConsentReleases(pageAuditDb, {}, {}, false)

            const dbSerial = createMemoryDb()
            for (const id of ['2', '10', '12', 'a', 'b']) {
                dbSerial.seedRow('consentRelease', {
                    id,
                    document: 'terms',
                    version: id,
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(5000),
                    enforceAt: new Date(5000),
                    createdAt: new Date(100),
                })
            }
            const serialPage = await listConsentReleases(dbSerial.adapter, {}, { document: 'terms', limit: 10 }, true)
            const serialTiedCursor = await listConsentReleases(
                dbSerial.adapter,
                {},
                { document: 'terms', limit: 2, cursor: encodeCursor(new Date(5000), 'a') },
                true,
            )

            const unsortedOlderRows = [
                { id: 'z-3000', effectiveAt: new Date(3000) },
                { id: 'a-4000', effectiveAt: new Date(4000) },
                { id: 'b-2000', effectiveAt: new Date(2000) },
            ]
            const unsortedPage = await pageKeysetDesc<{ id: string; effectiveAt: Date }>(
                {
                    ...dbPage.adapter,
                    findMany: (async (params) => {
                        const isBoundaryLookup = params.where?.some(
                            (w) => w.field === 'effectiveAt' && w.operator === 'eq',
                        )
                        if (isBoundaryLookup) return [unsortedOlderRows[2]!]
                        return unsortedOlderRows
                    }) as DBAdapter['findMany'],
                },
                'consentRelease',
                [],
                'effectiveAt',
                (r) => r.effectiveAt,
                2,
                false,
                undefined,
                'CONSENT_INVALID_CURSOR',
            )

            const eqBase64Cursor = Buffer.from(JSON.stringify(['2026-01-01T00:00:00.000Z', 'x'])).toString('base64')
            const badBase64WithEq = await settledDetailed(async () => ({
                ids: (await listConsentReleases(dbPage.adapter, {}, { cursor: eqBase64Cursor }, false)).releases.map(
                    (r) => r.id,
                ),
            }))
            const badNonJsonCursor = await settledDetailed(async () => ({
                ids: (await listConsentReleases(dbPage.adapter, {}, { cursor: 'YWJjZA' }, false)).releases.map(
                    (r) => r.id,
                ),
            }))

            // Multi-page resolveReleasesFromDb checks
            let calls = 0
            let usedCursorGt = false
            let sawSortAsc = false
            let sawLimit500 = false
            const multiPageRows = [
                ...Array.from({ length: 500 }, (_, i) => ({
                    id: `a-${String(i).padStart(4, '0')}`,
                    document: 'privacy',
                    version: `priv-${i}`,
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(9000),
                    enforceAt: new Date(9000),
                    createdAt: new Date(100),
                })),
                ...Array.from({ length: 500 }, (_, i) => ({
                    id: `t-${String(i).padStart(4, '0')}`,
                    document: 'terms',
                    version: i === 0 ? 'v-p1' : `v-old-${i}`,
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(i === 0 ? 2000 : 1000),
                    enforceAt: new Date(i === 0 ? 2000 : 1000),
                    createdAt: new Date(100),
                })),
                {
                    id: 't-0500',
                    document: 'terms',
                    version: 'v-p2',
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(3000),
                    enforceAt: new Date(3000),
                    createdAt: new Date(100),
                },
            ]
            const multiDb: DBAdapter = {
                ...dbPage.adapter,
                findMany: (async (params) => {
                    calls++
                    const docIn = params.where?.find((w) => w.field === 'document' && w.operator === 'in')
                    const allowedDocs = Array.isArray(docIn?.value) ? new Set(docIn.value.map(String)) : null
                    const gtClause = params.where?.find((w) => w.field === 'id' && w.operator === 'gt')
                    if (gtClause && typeof gtClause.value === 'string') usedCursorGt = true
                    if (params.sortBy?.field === 'id' && params.sortBy.direction === 'asc') sawSortAsc = true
                    if (params.limit === 500) sawLimit500 = true
                    let filtered = allowedDocs
                        ? multiPageRows.filter((r) => allowedDocs.has(r.document))
                        : [...multiPageRows]
                    if (gtClause && typeof gtClause.value === 'string') {
                        const cursorVal = gtClause.value
                        filtered = filtered.filter((r) => r.id > cursorVal)
                    }
                    if (params.sortBy?.field === 'id' && params.sortBy.direction === 'asc') {
                        filtered.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
                    } else {
                        filtered.reverse()
                    }
                    return filtered.slice(0, params.limit ?? filtered.length)
                }) as DBAdapter['findMany'],
            }
            const multiMap = await resolveReleasesFromDb(multiDb, ['terms'], now)

            const dummyTailEmpty = Array.from({ length: 500 }, (_, i) => ({
                id: i === 499 ? '' : `d-${i}`,
                document: 'terms',
                version: 'v1',
                revision: null,
                revisions: null,
                effectiveAt: new Date(1000),
                enforceAt: new Date(1000),
                createdAt: new Date(100),
            }))
            let emptyTailCalls = 0
            await resolveReleasesFromDb(
                {
                    ...dbPage.adapter,
                    async findMany<T>(): Promise<T[]> {
                        emptyTailCalls++
                        return (emptyTailCalls === 1 ? dummyTailEmpty : []) as T[]
                    },
                },
                ['terms'],
                now,
            )

            const dummySameCursor = dummyTailEmpty.map((r, i) => (i === 499 ? { ...r, id: 'stuck' } : r))
            let sameCursorCalls = 0
            await resolveReleasesFromDb(
                {
                    ...dbPage.adapter,
                    async findMany<T>(): Promise<T[]> {
                        sameCursorCalls++
                        return dummySameCursor as T[]
                    },
                },
                ['terms'],
                now,
            )

            const capOtherRow = { ...dummyTailEmpty[0]!, document: 'other' }
            const sharedCapPrefix = Array.from({ length: 499 }, () => capOtherRow)
            let capCalls = 0
            await resolveReleasesFromDb(
                {
                    ...dbPage.adapter,
                    async findMany<T>(): Promise<T[]> {
                        const idx = capCalls++
                        return [
                            ...sharedCapPrefix,
                            { ...capOtherRow, id: `page-${String(idx).padStart(4, '0')}` },
                        ] as T[]
                    },
                },
                ['terms'],
                now,
            )

            // Active / Upcoming tie-breaking precedence: effectiveAt -> createdAt -> compareUtf8(id)
            const makeTieDb = (rows: Record<string, unknown>[]) => {
                const dbTie = createMemoryDb()
                for (const row of rows) dbTie.seedRow('consentRelease', row)
                return resolveReleasesFromDb(dbTie.adapter, ['terms'], now)
            }
            const tieIdMap = await makeTieDb([
                {
                    id: 'id-a',
                    document: 'terms',
                    version: 'v-id-a',
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(3000),
                    createdAt: new Date(200),
                },
                {
                    id: 'id-b',
                    document: 'terms',
                    version: 'v-id-b',
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(3000),
                    createdAt: new Date(200),
                },
                {
                    id: 'id-b',
                    document: 'terms',
                    version: 'v-id-b',
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(8000),
                    createdAt: new Date(200),
                },
                {
                    id: 'id-a',
                    document: 'terms',
                    version: 'v-id-a',
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(8000),
                    createdAt: new Date(200),
                },
            ])
            const effActMap = await makeTieDb([
                {
                    id: 'id-z',
                    document: 'terms',
                    version: 'v-old-eff',
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(1000),
                    createdAt: new Date(500),
                },
                {
                    id: 'id-a',
                    document: 'terms',
                    version: 'v-eff',
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(3000),
                    createdAt: new Date(100),
                },
                {
                    id: 'id-a',
                    document: 'terms',
                    version: 'v-up-late',
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(8000),
                    createdAt: new Date(100),
                },
                {
                    id: 'id-z',
                    document: 'terms',
                    version: 'v-up-soon',
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(7000),
                    createdAt: new Date(500),
                },
            ])
            const crActMap = await makeTieDb([
                {
                    id: 'id-z',
                    document: 'terms',
                    version: 'v-cr-old',
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(3000),
                    createdAt: new Date(100),
                },
                {
                    id: 'id-a',
                    document: 'terms',
                    version: 'v-cr-new',
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(3000),
                    createdAt: new Date(200),
                },
                {
                    id: 'id-a',
                    document: 'terms',
                    version: 'v-up-late',
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(8000),
                    createdAt: new Date(200),
                },
                {
                    id: 'id-z',
                    document: 'terms',
                    version: 'v-up-early',
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(8000),
                    createdAt: new Date(100),
                },
            ])

            observe('boundary', {
                utf8DescIds: utf8Page.releases.map((r) => r.id),
                pageATiedIds: pageA.releases.map((r) => r.id),
                pageAHasMore: pageA.hasMore,
                pageBTiedExactIds: pageB.releases.map((r) => r.id),
                pageBHasMore: pageB.hasMore,
                pageBHasCursor: pageB.nextCursor !== null,
                pageCTiedLastId: pageC.releases.map((r) => r.id),
                pageDMixedNewerAndBoundaryIds: pageD.releases.map((r) => r.id),
                pageDHasMore: pageD.hasMore,
                pageFinalIds: pageFinal.releases.map((r) => r.id),
                pageFinalHasMore: pageFinal.hasMore,
                pageFinalNextCursor: pageFinal.nextCursor,
                pageUnfilteredHasPrivacy: pageUnfiltered.releases.some((r) => r.document === 'privacy'),
                allPageFetchesSpecifiedLimit,
                serialDescIds: serialPage.releases.map((r) => r.id),
                serialTiedCursorIds: serialTiedCursor.releases.map((r) => r.id),
                serialTiedCursorHasMore: serialTiedCursor.hasMore,
                strictlyNewerUnsortedIds: unsortedPage.rows.map((r) => r.id),
                directCmp: {
                    utf8PrefixLt: compareUtf8('a', 'ab') < 0,
                    utf8PrefixGt: compareUtf8('ab', 'a') > 0,
                    utf8Eq: compareUtf8('a', 'a') === 0,
                    idNonSerialDigits: compareId('2', '10', false) > 0,
                    idSerialDigitsLen: compareId('2', '10', true) < 0,
                    idSerialDigitsEqLen: compareId('10', '12', true) < 0,
                    idSerialNumVsNonNum: compareId('2', 'a', true) < 0,
                    idSerialNonNumVsNum: compareId('a', '2', true) > 0,
                    idSerialNumVsPunct: compareId('2', '-a', true) < 0,
                    idSerialPunctVsNum: compareId('-a', '2', true) > 0,
                    idSerialBothNonNum: compareId('a', 'b', true) < 0,
                },
                badBase64WithEq,
                badNonJsonCursor,
                multiPage: {
                    privacyExcluded: !multiMap.has('privacy'),
                    totalRows: multiMap.get('terms')!.totalRows,
                    activeVersion: multiMap.get('terms')!.active!.version,
                    calls,
                    usedCursorGt,
                    sawSortAsc,
                    sawLimit500,
                },
                tiedOnlyNoOlderIds: tiedOnlyNoOlder.releases.map((r) => r.id),
                tiedOnlyNoOlderHasMore: tiedOnlyNoOlder.hasMore,
                tiedOnlyNoOlderNextCursor: tiedOnlyNoOlder.nextCursor,
                emptyTailStopCalls: emptyTailCalls,
                sameCursorStopCalls: sameCursorCalls,
                pageCapCalls: capCalls,
                tieOrderActiveId: tieIdMap.get('terms')!.active!.version,
                tieOrderUpcomingId: tieIdMap.get('terms')!.upcoming!.version,
                effOrderActiveVersion: effActMap.get('terms')!.active!.version,
                crOrderActiveVersion: crActMap.get('terms')!.active!.version,
                effOrderUpcomingVersion: effActMap.get('terms')!.upcoming!.version,
                crOrderUpcomingVersion: crActMap.get('terms')!.upcoming!.version,
            })
        } catch (error) {
            observe('boundary', { unexpectedError: errorClass(error) })
        }
    },
    check: traceCheck('releases/boundaries-and-pagination'),
    calibrations: [
        {
            name: 'depth-5 unique cause incorrectly accepted',
            law: 'releases/boundaries-and-pagination',
            history: { constructed: 'unique-errors-and-validation' },
            corrupt: (trace) =>
                replaceAt(trace, 'boundary', (v) => ({
                    ...(v as Record<string, unknown>),
                    raceDepth5Rejected: { returned: { created: false, updated: false } },
                })),
        },
        {
            name: 'serial ID 10 sorted lexicographically before 2',
            law: 'releases/boundaries-and-pagination',
            history: { constructed: 'pagination-and-db-batches' },
            corrupt: (trace) =>
                replaceAt(trace, 'boundary', (v) => ({
                    ...(v as Record<string, unknown>),
                    serialDescIds: ['b', 'a', '2', '12', '10'],
                })),
        },
    ],
})

interface CacheHistory {
    readonly contextThrows: boolean
    readonly staleIfError: boolean
    readonly ttlMs: number
    readonly maxEntries: number
    readonly calls: readonly {
        readonly bucket: 'EU' | 'US' | 'JP'
        readonly nowMs: number
        readonly resolveState: 'ok' | 'fail' | 'invalid-date' | 'both-rev'
    }[]
}

const cacheHistoryArb: fc.Arbitrary<CacheHistory> = fc.record({
    contextThrows: fc.boolean(),
    staleIfError: fc.boolean(),
    ttlMs: fc.constantFrom(100, 1000),
    maxEntries: fc.constantFrom(1, 2),
    calls: fc.array(
        fc.record({
            bucket: fc.constantFrom<'EU' | 'US' | 'JP'>('EU', 'US', 'JP'),
            nowMs: fc.constantFrom(1000, 1050, 1100, 2500),
            resolveState: weighted(
                [5, fc.constant<'ok' | 'fail' | 'invalid-date' | 'both-rev'>('ok')],
                [3, fc.constant<'ok' | 'fail' | 'invalid-date' | 'both-rev'>('fail')],
                [1, fc.constant<'ok' | 'fail' | 'invalid-date' | 'both-rev'>('invalid-date')],
                [1, fc.constant<'ok' | 'fail' | 'invalid-date' | 'both-rev'>('both-rev')],
            ),
        }),
        { minLength: 2, maxLength: 6 },
    ),
})

function modelCacheCallDocs(version: string, bucket: 'EU' | 'US' | 'JP') {
    return [
        {
            id: 'terms',
            version,
            required: true,
            revocable: false,
            applicable: true,
            revision: 'base-rev',
            revisions: null,
            effectiveAtMs: 100,
            enforceAtMs: 200,
            path: '/base',
            scopes: ['read'],
            upcoming: null,
        },
        {
            id: 'euNotice',
            version: 'eu-v1',
            required: true,
            revocable: false,
            applicable: bucket === 'EU',
            revision: null,
            revisions: null,
            effectiveAtMs: 100,
            enforceAtMs: 100,
            path: null,
            scopes: [],
            upcoming: null,
        },
    ]
}

function modelCacheErrorMessage(state: 'fail' | 'invalid-date' | 'both-rev'): string {
    if (state === 'invalid-date') return 'Consent resolve() returned invalid effectiveAt for "terms"'
    if (state === 'both-rev') return 'Consent resolve() returned both revision and revisions for "terms"'
    return 'Failed to resolve consent document definitions'
}

function modelCacheAndContext(h: CacheHistory): readonly Entry[] {
    const out: Entry[] = []
    out.push([
        'contextCheck',
        h.contextThrows
            ? {
                  threw: 'APIError',
                  statusCode: 503,
                  code: 'CONSENT_CONTEXT_UNAVAILABLE',
                  message: 'Failed to resolve consent context',
              }
            : { returned: { bucket: 'EU' } },
    ])

    const cache = new Map<string, { valueVer: string | null; lkgVer: string | null; expiresAt: number }>()
    let loaderCalls = 0

    for (let i = 0; i < h.calls.length; i++) {
        const call = h.calls[i]!
        let b = cache.get(call.bucket)
        if (b) {
            cache.delete(call.bucket)
            cache.set(call.bucket, b)
            if (b.valueVer !== null && call.nowMs < b.expiresAt) {
                out.push([`call[${i}]`, { returned: { docs: modelCacheCallDocs(b.valueVer, call.bucket) } }])
                continue
            }
        } else {
            if (cache.size >= h.maxEntries) {
                for (const oldest of cache.keys()) {
                    cache.delete(oldest)
                    break
                }
            }
            b = { valueVer: null, lkgVer: null, expiresAt: -1 }
            cache.set(call.bucket, b)
        }

        loaderCalls++
        if (call.resolveState === 'ok') {
            const ver = `v-${call.bucket}-${loaderCalls}`
            b.lkgVer = ver
            b.valueVer = ver
            b.expiresAt = call.nowMs + h.ttlMs
            out.push([`call[${i}]`, { returned: { docs: modelCacheCallDocs(ver, call.bucket) } }])
        } else if (h.staleIfError && b.lkgVer !== null) {
            out.push([`call[${i}]`, { returned: { docs: modelCacheCallDocs(b.lkgVer, call.bucket) } }])
        } else {
            out.push([
                `call[${i}]`,
                {
                    threw: 'APIError',
                    statusCode: 503,
                    code: 'CONSENT_SOURCE_UNAVAILABLE',
                    message: modelCacheErrorMessage(call.resolveState),
                },
            ])
        }
    }
    return out
}

const CONTEXT_STATES = [
    'context-unavailable',
    'cache-hit-same-bucket',
    'ttl-exact-expiry-miss',
    'bucket-isolation',
    'lru-eviction',
    'lru-recency-touch',
    'stale-if-error-hit',
    'fail-closed-503',
    'invalid-resolve-rejected',
] as const

oracleProperty<CacheHistory, readonly Entry[]>({
    id: 'context/cache-isolation-and-overrides',
    owns: ['packages/better-consent/src/context.ts'],
    law: {
        statement:
            'For every context resolver, cache key bucket, TTL (including exact expiresAt boundary), maxEntries LRU eviction and recency promotion, and resolve override response, resolveUserContext converts failures to 503, cache buckets isolate tenants/jurisdictions and evict only true LRU entries without leaking values, staleIfError serves only lastKnownGood for that bucket, and malformed/unavailable resolve responses fail closed with exact 503 codes and messages.',
        authority: 'Spec §4.1 resolveCache and Fail-closed rules, §4.3 jurisdiction context.',
        limits: 'Concurrent Promise single-flight deduplication and full override/DB merging are covered in context/validation-merging-and-singleflight.',
    },
    histories: {
        arbitrary: cacheHistoryArb,
        runs: 200,
        fixedSeeds: SEEDS,
        states: CONTEXT_STATES,
        constructed: [
            {
                name: 'context-error-and-stale-hit',
                enters: ['context-unavailable', 'cache-hit-same-bucket', 'ttl-exact-expiry-miss', 'stale-if-error-hit'],
                build: () => ({
                    contextThrows: true,
                    staleIfError: true,
                    ttlMs: 100,
                    maxEntries: 2,
                    calls: [
                        { bucket: 'EU', nowMs: 1000, resolveState: 'ok' },
                        { bucket: 'EU', nowMs: 1050, resolveState: 'fail' },
                        { bucket: 'EU', nowMs: 1100, resolveState: 'fail' },
                        { bucket: 'EU', nowMs: 2500, resolveState: 'invalid-date' },
                    ],
                }),
            },
            {
                name: 'bucket-isolation-lru-and-fail-closed',
                enters: ['bucket-isolation', 'lru-eviction', 'fail-closed-503', 'invalid-resolve-rejected'],
                build: () => ({
                    contextThrows: false,
                    staleIfError: false,
                    ttlMs: 1000,
                    maxEntries: 1,
                    calls: [
                        { bucket: 'EU', nowMs: 1000, resolveState: 'ok' },
                        { bucket: 'US', nowMs: 1000, resolveState: 'ok' },
                        { bucket: 'EU', nowMs: 1050, resolveState: 'both-rev' },
                    ],
                }),
            },
            {
                name: 'lru-recency-promotion',
                enters: ['lru-recency-touch'],
                build: () => ({
                    contextThrows: false,
                    staleIfError: false,
                    ttlMs: 1000,
                    maxEntries: 2,
                    calls: [
                        { bucket: 'EU', nowMs: 1000, resolveState: 'ok' },
                        { bucket: 'US', nowMs: 1000, resolveState: 'ok' },
                        { bucket: 'EU', nowMs: 1050, resolveState: 'fail' },
                        { bucket: 'JP', nowMs: 1050, resolveState: 'ok' },
                        { bucket: 'EU', nowMs: 1100, resolveState: 'fail' },
                        { bucket: 'US', nowMs: 1100, resolveState: 'ok' },
                    ],
                }),
            },
        ],
    },
    reached: (h) => {
        const states = new Set<string>()
        if (h.contextThrows) states.add('context-unavailable')
        const cache = new Map<string, { value: boolean; lkg: boolean; expiresAt: number }>()
        const seenBuckets = new Set<string>()
        for (const call of h.calls) {
            seenBuckets.add(call.bucket)
            if (call.resolveState === 'invalid-date' || call.resolveState === 'both-rev') {
                states.add('invalid-resolve-rejected')
            }
            let b = cache.get(call.bucket)
            if (b) {
                cache.delete(call.bucket)
                cache.set(call.bucket, b)
                if (b.value && call.nowMs === b.expiresAt) states.add('ttl-exact-expiry-miss')
                if (b.value && call.nowMs < b.expiresAt) {
                    states.add('cache-hit-same-bucket')
                    if (cache.size === h.maxEntries && h.maxEntries >= 2) states.add('lru-recency-touch')
                    continue
                }
            } else {
                if (cache.size >= h.maxEntries) {
                    states.add('lru-eviction')
                    for (const oldest of cache.keys()) {
                        cache.delete(oldest)
                        break
                    }
                }
                b = { value: false, lkg: false, expiresAt: -1 }
                cache.set(call.bucket, b)
            }
            if (call.resolveState === 'ok') {
                b.value = true
                b.lkg = true
                b.expiresAt = call.nowMs + h.ttlMs
            } else if (h.staleIfError && b.lkg) {
                states.add('stale-if-error-hit')
            } else {
                states.add('fail-closed-503')
            }
        }
        if (seenBuckets.size >= 2) states.add('bucket-isolation')
        return [...states]
    },
    model: modelCacheAndContext,
    driver: async (h, observe) => {
        const mods = await loadContextAndReleases(observe)
        if (!mods) return

        observe(
            'contextCheck',
            await settledDetailed(() =>
                mods.context.resolveUserContext(
                    () => {
                        if (h.contextThrows) throw new Error('ctx broken')
                        return { bucket: 'EU' }
                    },
                    { user: null, session: null, headers: new Headers() },
                ),
            ),
        )

        const docs: NormalizedConsentDocument<unknown>[] = [
            {
                id: 'terms',
                version: null,
                required: true,
                revocable: false,
                revision: 'base-rev',
                revisions: null,
                effectiveAt: new Date(100),
                enforceAt: new Date(200),
                path: '/base',
                scopes: ['read'],
                when: undefined,
            },
            {
                id: 'euNotice',
                version: 'eu-v1',
                required: true,
                revocable: false,
                revision: null,
                revisions: null,
                effectiveAt: new Date(100),
                enforceAt: null,
                path: null,
                scopes: [],
                when: (ctx) => (ctx as { bucket: string }).bucket === 'EU',
            },
        ]
        const docMap = new Map(docs.map((d) => [d.id, d]))
        let currentState: 'ok' | 'fail' | 'invalid-date' | 'both-rev' = 'ok'
        let loaderCalls = 0
        const db = createMemoryDb()

        const resolveDocuments = mods.context.createDocumentResolver(
            docs,
            docMap,
            false,
            ({ context }) => {
                const bucket = (context as { bucket: string }).bucket
                loaderCalls++
                if (currentState === 'fail') throw new Error('cms down')
                if (currentState === 'invalid-date') {
                    return { terms: { version: 'v1', effectiveAt: new Date(Number.NaN) } }
                }
                if (currentState === 'both-rev') {
                    return { terms: { version: 'v1', revision: 'r1', revisions: { en: 'r2' } } }
                }
                return { terms: { version: `v-${bucket}-${loaderCalls}` } }
            },
            {
                ttlMs: h.ttlMs,
                staleIfError: h.staleIfError,
                maxEntries: h.maxEntries,
                key: ({ context }) => (context as { bucket: string }).bucket,
            },
        )

        for (let i = 0; i < h.calls.length; i++) {
            const call = h.calls[i]!
            currentState = call.resolveState
            const res = await settledDetailed(async () => {
                const evaluated = await resolveDocuments({
                    adapter: db.adapter,
                    context: { bucket: call.bucket },
                    headers: new Headers(),
                    now: new Date(call.nowMs),
                })
                return {
                    docs: evaluated.map(serializeEvaluatedDoc),
                }
            })
            observe(`call[${i}]`, res)
        }
    },
    check: traceCheck('context/cache-isolation-and-overrides'),
    calibrations: [
        {
            name: 'EU bucket leaks into US bucket',
            law: 'context/cache-isolation-and-overrides',
            history: { constructed: 'bucket-isolation-lru-and-fail-closed' },
            corrupt: (trace) =>
                replaceAt(trace, 'call[1]', () => ({ returned: { docs: modelCacheCallDocs('v-EU-1', 'US') } })),
        },
        {
            name: 'error without staleIfError serves stale cache',
            law: 'context/cache-isolation-and-overrides',
            history: { constructed: 'bucket-isolation-lru-and-fail-closed' },
            corrupt: (trace) =>
                replaceAt(trace, 'call[2]', () => ({ returned: { docs: modelCacheCallDocs('v-EU-1', 'EU') } })),
        },
    ],
})

type ContextBoundaryScenario =
    | 'resolve-user-context-variants'
    | 'no-resolve-and-no-cache-variants'
    | 'ttl-zero-and-singleflight-clone'
    | 'raw-and-entry-validation-rejections'
    | 'upcoming-validation-and-clearing'
    | 'override-merging-db-and-when'

interface ContextBoundaryHistory {
    readonly scenario: ContextBoundaryScenario
}

const CONTEXT_BOUNDARY_STATES: readonly ContextBoundaryScenario[] = [
    'resolve-user-context-variants',
    'no-resolve-and-no-cache-variants',
    'ttl-zero-and-singleflight-clone',
    'raw-and-entry-validation-rejections',
    'upcoming-validation-and-clearing',
    'override-merging-db-and-when',
]

function expectedBoundaryOutcome(scenario: ContextBoundaryScenario): Record<string, unknown> {
    switch (scenario) {
        case 'resolve-user-context-variants':
            return {
                undefResolver: { returned: undefined },
                apiErrorPassthrough: {
                    threw: 'APIError',
                    statusCode: 403,
                    code: 'CTX_CUSTOM',
                    message: 'custom forbidden',
                },
                genericError: {
                    threw: 'APIError',
                    statusCode: 503,
                    code: 'CONSENT_CONTEXT_UNAVAILABLE',
                    message: 'Failed to resolve consent context',
                },
            }
        case 'no-resolve-and-no-cache-variants':
            return {
                noResolveFn: {
                    returned: {
                        docs: [
                            {
                                id: 'terms',
                                version: '1.0',
                                required: true,
                                revocable: false,
                                applicable: true,
                                revision: null,
                                revisions: null,
                                effectiveAtMs: null,
                                enforceAtMs: null,
                                path: null,
                                scopes: [],
                                upcoming: null,
                            },
                        ],
                    },
                },
                uncachedOk: { returned: '1.1' },
                uncachedSawDocs: ['terms'],
                uncachedCallerHeadersClean: true,
                uncachedApiErr: {
                    threw: 'APIError',
                    statusCode: 400,
                    code: 'CUSTOM_ERR',
                    message: 'custom resolve err',
                },
                uncachedGenericErr: {
                    threw: 'APIError',
                    statusCode: 503,
                    code: 'CONSENT_SOURCE_UNAVAILABLE',
                    message: 'Failed to resolve consent document definitions',
                },
                noKeyCacheFirst: 'v-default-1',
                noKeyCacheSecond: 'v-default-1',
                noKeyLoaderCalls: 1,
                keyHeaderA: 'v-bA-1',
                keyHeaderB: 'v-bB-2',
                keyCallerHeadersClean: true,
                keyApiErr: {
                    threw: 'APIError',
                    statusCode: 400,
                    code: 'KEY_API',
                    message: 'bad key api',
                },
                keyGenericErr: {
                    threw: 'APIError',
                    statusCode: 503,
                    code: 'CONSENT_CONTEXT_UNAVAILABLE',
                    message: 'Failed to compute consent resolveCache key',
                },
            }
        case 'ttl-zero-and-singleflight-clone':
            return {
                ttlZeroFirstVer: 'v1',
                ttlZeroBackdatedVer: 'v2',
                ttlZeroLoaderCalls: 3,
                ttlZeroLkgRevisionsIntact: { en: 'r2' },
                ttlZeroLkgScopesIntact: ['s2'],
                ttlZeroLkgUpcomingVerIntact: 'u2',
                sfSameVersion: true,
                sfLoaderCalls: 1,
                sfSecondWaiterRevisionsIntact: { en: 'sf-en' },
                sfSecondWaiterScopesIntact: ['sf-scope'],
                sfSecondWaiterUpcomingIntact: 'sf-up',
                sfCacheHitRevisionsIntact: { en: 'sf-en' },
                sfCacheHitScopesIntact: ['sf-scope'],
                sfCacheHitUpcomingIntact: 'sf-up',
            }
        case 'raw-and-entry-validation-rejections': {
            return {
                rawUndefined: { returned: '1.0' },
                rawNull: { returned: '1.0' },
                rawNonObject: failSource503('Consent resolve() returned a non-object value'),
                unknownIgnoredAndTermsApplied: { returned: '2.0' },
                entryNonObject: failSource503('Consent resolve() returned invalid entry for "terms"'),
                versionNonString: failSource503('Consent resolve() returned invalid version for "terms"'),
                versionEmpty: failSource503('Consent resolve() returned invalid version for "terms"'),
                versionMax128Ok: { returned: 128 },
                versionTooLong129: failSource503('Consent resolve() returned invalid version for "terms"'),
                bothRevAndRevs: failSource503('Consent resolve() returned both revision and revisions for "terms"'),
                nullRevWithRevsOk: { returned: { revision: null, revisions: { en: 'r1' } } },
                revWithNullRevsOk: { returned: { revision: 'r1', revisions: null } },
                revisionNonString: failSource503('Consent resolve() returned invalid revision for "terms"'),
                revisionEmpty: failSource503('Consent resolve() returned invalid revision for "terms"'),
                revisionMax512Ok: { returned: 512 },
                revisionTooLong513: failSource503('Consent resolve() returned invalid revision for "terms"'),
                revisionsBadMap: failSource503('Consent resolve() returned invalid revisions map for "terms"'),
                effectiveAtInvalid: failSource503('Consent resolve() returned invalid effectiveAt for "terms"'),
                enforceAtInvalid: failSource503('Consent resolve() returned invalid enforceAt for "terms"'),
                enforceBeforeEffective: failSource503(
                    'Consent resolve() returned enforceAt before effectiveAt for "terms"',
                ),
                enforceEqualEffectiveOk: { returned: { effectiveAtMs: 2000, enforceAtMs: 2000 } },
                nullEffectiveWithEnforceOk: { returned: { effectiveAtMs: null, enforceAtMs: 1000 } },
                effectiveWithNullEnforceOk: { returned: { effectiveAtMs: 1000, enforceAtMs: 1000 } },
                pathNonString: failSource503('Consent resolve() returned invalid path for "terms"'),
                pathMissingSlash: failSource503('Consent resolve() returned invalid path for "terms"'),
                scopesNonArray: failSource503('Consent resolve() returned invalid scopes for "terms"'),
                scopesNonStringItem: failSource503('Consent resolve() returned invalid scopes for "terms"'),
                scopesEmptyStringItem: failSource503('Consent resolve() returned invalid scopes for "terms"'),
            }
        }
        case 'upcoming-validation-and-clearing': {
            const badUp = {
                threw: 'APIError',
                statusCode: 503,
                code: 'CONSENT_SOURCE_UNAVAILABLE',
                message: 'Consent resolve() returned invalid upcoming release for "terms"',
            }
            return {
                clearedNull: { returned: null },
                fullValid: {
                    returned: {
                        version: '3.0',
                        revision: 'up-rev',
                        revisions: null,
                        effectiveAtMs: 5000,
                        enforceAtMs: 6000,
                    },
                },
                defaultEnforceAndMapValid: {
                    returned: {
                        version: '3.1',
                        revision: null,
                        revisions: { en: 'up-en' },
                        effectiveAtMs: 5000,
                        enforceAtMs: 5000,
                    },
                },
                badNonObj: badUp,
                badNonPlainWithStringVersion: badUp,
                badVersionArray: badUp,
                badVersionType: badUp,
                badVersionEmpty: badUp,
                badEffectiveAt: badUp,
                badEnforceAt: badUp,
                badRevisionType: badUp,
                badRevisionEmpty: badUp,
                badRevisions: badUp,
            }
        }
        case 'override-merging-db-and-when':
            return {
                preserveBaseOnMinimalOverride: {
                    returned: {
                        id: 'terms',
                        version: '1.5',
                        required: true,
                        revocable: false,
                        applicable: true,
                        revision: 'base-r',
                        revisions: null,
                        effectiveAtMs: 1000,
                        enforceAtMs: 2000,
                        path: '/base',
                        scopes: ['base'],
                        upcoming: null,
                    },
                },
                explicitNullClears: {
                    returned: {
                        id: 'terms',
                        version: '1.6',
                        required: true,
                        revocable: false,
                        applicable: true,
                        revision: null,
                        revisions: null,
                        effectiveAtMs: null,
                        enforceAtMs: null,
                        path: null,
                        scopes: ['base'],
                        upcoming: null,
                    },
                },
                switchRevisionToRevsClearsRev: { revision: null, revisions: { en: 'new-en' } },
                switchRevsToRevisionClearsRevs: { revision: 'new-r', revisions: null },
                effectiveOverrideSetsEnforce: { effectiveAtMs: 3000, enforceAtMs: 3000 },
                effectiveAndEnforceOverride: { effectiveAtMs: 3000, enforceAtMs: 4000 },
                requiredFalseFlipsRevocable: { required: false, revocable: true },
                requiredFalseExplicitRevocable: { required: false, revocable: false },
                revocableOnlyOverride: { required: true, revocable: true },
                scopesPathOverride: { path: '/override', scopes: ['s1', 's2'] },
                mergedEnforceBeforeBaseEffective: {
                    threw: 'APIError',
                    statusCode: 503,
                    code: 'CONSENT_SOURCE_UNAVAILABLE',
                    message: 'Resolved enforceAt precedes effectiveAt for document "terms"',
                },
                mergedEnforceEqualsBaseEffectiveOk: { returned: { effectiveAtMs: 5000, enforceAtMs: 5000 } },
                whenApiErrorPassthrough: {
                    threw: 'APIError',
                    statusCode: 403,
                    code: 'WHEN_FORBIDDEN',
                    message: 'blocked in when',
                },
                whenGenericError: {
                    threw: 'APIError',
                    statusCode: 503,
                    code: 'CONSENT_CONTEXT_UNAVAILABLE',
                    message: 'Failed to evaluate applicability for document "terms"',
                },
                dbActiveReleaseApplied: {
                    id: 'terms',
                    version: 'db-1.0',
                    required: true,
                    revocable: false,
                    applicable: true,
                    revision: 'db-r1',
                    revisions: null,
                    effectiveAtMs: 500,
                    enforceAtMs: 600,
                    path: '/base',
                    scopes: ['base'],
                    upcoming: {
                        version: 'db-2.0',
                        revision: null,
                        revisions: { en: 'db-u-en' },
                        effectiveAtMs: 9000,
                        enforceAtMs: 9500,
                    },
                },
                dbUpcomingOnlyWhenNoInitialVersion: {
                    id: 'terms',
                    version: 'db-future-1.0',
                    required: true,
                    revocable: false,
                    applicable: true,
                    revision: 'fut-r1',
                    revisions: null,
                    effectiveAtMs: 9000,
                    enforceAtMs: 9500,
                    path: null,
                    scopes: [],
                    upcoming: {
                        version: 'db-future-1.0',
                        revision: 'fut-r1',
                        revisions: null,
                        effectiveAtMs: 9000,
                        enforceAtMs: 9500,
                    },
                },
                preserveBaseRevsOnMinimalOverride: {
                    returned: { revision: null, revisions: { en: 'base-en' } },
                },
                nullRevisionsOnlyPreservesRevision: {
                    returned: { revision: 'base-r', revisions: null },
                },
                dbUpcomingPreservedWithOverride: {
                    version: 'ovr-1.0',
                    upcoming: {
                        version: 'db-2.0',
                        revision: null,
                        revisions: { en: 'db-u-en' },
                        effectiveAtMs: 9000,
                        enforceAtMs: 9500,
                    },
                },
                dbUpcomingClearedByNullOverride: {
                    version: 'ovr-clear',
                    upcoming: null,
                },
                unconfiguredPolicyError: {
                    threw: 'APIError',
                    statusCode: 503,
                    code: 'CONSENT_POLICY_UNCONFIGURED',
                    message: 'No active or initial consent policy configured for document "terms"',
                },
            }
        default: {
            const impossible: never = scenario
            throw new Error(`Unhandled scenario: ${String(impossible)}`)
        }
    }
}

oracleProperty<ContextBoundaryHistory, readonly Entry[]>({
    id: 'context/validation-merging-and-singleflight',
    owns: ['packages/better-consent/src/context.ts'],
    law: {
        statement:
            'For every resolver configuration, input validation rule, cache option (including uncached, keyless, and zero-TTL clock skew), concurrent in-flight request sharing, structuredClone isolation, applicability failure, and DB/override merge precedence, context evaluation preserves APIError passthroughs, validates every field invariant before committing, isolates mutable references across callers and buckets, and fails closed with exact 503 messages when unconfigured or invalid.',
        authority:
            'Spec §4.1 Fail-closed resolution & resolveCache, §4.3 Jurisdiction context, §3.3 Merge & precedence.',
        limits: 'Drives resolveUserContext and createDocumentResolver directly against the in-memory DB adapter.',
    },
    histories: {
        arbitrary: fc.record({
            scenario: fc.constantFrom<ContextBoundaryScenario>(...CONTEXT_BOUNDARY_STATES),
        }),
        runs: 8,
        fixedSeeds: SEEDS,
        states: CONTEXT_BOUNDARY_STATES,
        constructed: CONTEXT_BOUNDARY_STATES.map((scenario) => ({
            name: scenario,
            enters: [scenario],
            build: () => ({ scenario }),
        })),
    },
    reached: (h) => [h.scenario],
    model: (h) => [['boundary', expectedBoundaryOutcome(h.scenario)]],
    driver: async (h, observe) => {
        const mods = await loadContextAndReleases(observe)
        if (!mods) return

        try {
            if (h.scenario === 'resolve-user-context-variants') {
                const input = { user: null, session: null, headers: new Headers() }
                observe('boundary', {
                    undefResolver: await settledDetailed(() => mods.context.resolveUserContext(undefined, input)),
                    apiErrorPassthrough: await settledDetailed(() =>
                        mods.context.resolveUserContext(() => {
                            throw new APIError('FORBIDDEN', { code: 'CTX_CUSTOM', message: 'custom forbidden' })
                        }, input),
                    ),
                    genericError: await settledDetailed(() =>
                        mods.context.resolveUserContext(() => {
                            throw new Error('boom')
                        }, input),
                    ),
                })
                return
            }

            if (h.scenario === 'no-resolve-and-no-cache-variants') {
                const docs = [baseContextDoc()]
                const docMap = new Map(docs.map((d) => [d.id, d]))
                const db = createMemoryDb()
                const resolverNoFn = mods.context.createDocumentResolver(docs, docMap, false, undefined, undefined)
                const noResolveFn = await settledDetailed(async () => ({
                    docs: (
                        await resolverNoFn({
                            adapter: db.adapter,
                            context: undefined,
                            headers: new Headers(),
                            now: new Date(1000),
                        })
                    ).map(serializeEvaluatedDoc),
                }))

                let mode: 'ok' | 'api-err' | 'generic-err' = 'ok'
                let seenDocs: string[] = []
                const uncachedResolver = mods.context.createDocumentResolver(
                    docs,
                    docMap,
                    false,
                    ({ headers, documents }) => {
                        seenDocs = [...documents]
                        ;(documents as string[]).push('injected')
                        headers.set('x-resolve-mut', '1')
                        if (mode === 'api-err') {
                            throw new APIError('BAD_REQUEST', { code: 'CUSTOM_ERR', message: 'custom resolve err' })
                        }
                        if (mode === 'generic-err') throw new Error('uncached boom')
                        return { terms: { version: '1.1' } }
                    },
                    undefined,
                )
                const callerHeaders = new Headers({ 'x-orig': '1' })
                const uncachedOk = await settledDetailed(async () => {
                    const out = await uncachedResolver({
                        adapter: db.adapter,
                        context: undefined,
                        headers: callerHeaders,
                        now: new Date(1000),
                    })
                    return out[0]!.version
                })
                const uncachedCallerHeadersClean = !callerHeaders.has('x-resolve-mut')
                mode = 'api-err'
                const uncachedApiErr = await settledDetailed(() =>
                    uncachedResolver({
                        adapter: db.adapter,
                        context: undefined,
                        headers: new Headers(),
                        now: new Date(1000),
                    }),
                )
                mode = 'generic-err'
                const uncachedGenericErr = await settledDetailed(() =>
                    uncachedResolver({
                        adapter: db.adapter,
                        context: undefined,
                        headers: new Headers(),
                        now: new Date(1000),
                    }),
                )

                let noKeyCalls = 0
                const noKeyResolver = mods.context.createDocumentResolver(
                    docs,
                    docMap,
                    false,
                    () => {
                        noKeyCalls++
                        return { terms: { version: `v-default-${noKeyCalls}` } }
                    },
                    { ttlMs: 1000 },
                )
                const noKeyFirst = (
                    await noKeyResolver({
                        adapter: db.adapter,
                        context: { region: 'EU' },
                        headers: new Headers(),
                        now: new Date(1000),
                    })
                )[0]!.version
                const noKeySecond = (
                    await noKeyResolver({
                        adapter: db.adapter,
                        context: { region: 'US' },
                        headers: new Headers(),
                        now: new Date(1050),
                    })
                )[0]!.version

                let keyMode: 'ok' | 'api-err' | 'generic-err' = 'ok'
                let keyCalls = 0
                const keyedResolver = mods.context.createDocumentResolver(
                    docs,
                    docMap,
                    false,
                    ({ headers }) => {
                        keyCalls++
                        return { terms: { version: `v-${headers.get('x-bucket')}-${keyCalls}` } }
                    },
                    {
                        ttlMs: 1000,
                        key: ({ headers }) => {
                            headers.set('x-key-mut', '1')
                            if (keyMode === 'api-err') {
                                throw new APIError('BAD_REQUEST', { code: 'KEY_API', message: 'bad key api' })
                            }
                            if (keyMode === 'generic-err') throw new Error('key boom')
                            return headers.get('x-bucket') ?? 'missing'
                        },
                    },
                )
                const keyHeaders = new Headers({ 'x-bucket': 'bA' })
                const keyHeaderA = (
                    await keyedResolver({
                        adapter: db.adapter,
                        context: undefined,
                        headers: keyHeaders,
                        now: new Date(1000),
                    })
                )[0]!.version
                const keyCallerHeadersClean = !keyHeaders.has('x-key-mut')
                const keyHeaderB = (
                    await keyedResolver({
                        adapter: db.adapter,
                        context: undefined,
                        headers: new Headers({ 'x-bucket': 'bB' }),
                        now: new Date(1000),
                    })
                )[0]!.version
                keyMode = 'api-err'
                const keyApiErr = await settledDetailed(() =>
                    keyedResolver({
                        adapter: db.adapter,
                        context: undefined,
                        headers: new Headers(),
                        now: new Date(1000),
                    }),
                )
                keyMode = 'generic-err'
                const keyGenericErr = await settledDetailed(() =>
                    keyedResolver({
                        adapter: db.adapter,
                        context: undefined,
                        headers: new Headers(),
                        now: new Date(1000),
                    }),
                )

                observe('boundary', {
                    noResolveFn,
                    uncachedOk,
                    uncachedSawDocs: seenDocs,
                    uncachedCallerHeadersClean,
                    uncachedApiErr,
                    uncachedGenericErr,
                    noKeyCacheFirst: noKeyFirst,
                    noKeyCacheSecond: noKeySecond,
                    noKeyLoaderCalls: noKeyCalls,
                    keyHeaderA,
                    keyHeaderB,
                    keyCallerHeadersClean,
                    keyApiErr,
                    keyGenericErr,
                })
                return
            }

            if (h.scenario === 'ttl-zero-and-singleflight-clone') {
                const docs = [baseContextDoc()]
                const docMap = new Map(docs.map((d) => [d.id, d]))
                const db = createMemoryDb()

                let ttlCalls = 0
                let ttlFail = false
                const ttlZeroResolver = mods.context.createDocumentResolver(
                    docs,
                    docMap,
                    false,
                    () => {
                        ttlCalls++
                        if (ttlFail) throw new Error('down')
                        return {
                            terms: {
                                version: `v${ttlCalls}`,
                                revisions: { en: `r${ttlCalls}` },
                                scopes: [`s${ttlCalls}`],
                                upcoming: {
                                    version: `u${ttlCalls}`,
                                    revision: null,
                                    revisions: null,
                                    effectiveAt: new Date(9000),
                                    enforceAt: new Date(9000),
                                },
                            },
                        }
                    },
                    { ttlMs: 0, staleIfError: true },
                )
                const t1 = await ttlZeroResolver({
                    adapter: db.adapter,
                    context: undefined,
                    headers: new Headers(),
                    now: new Date(1000),
                })
                const t2 = await ttlZeroResolver({
                    adapter: db.adapter,
                    context: undefined,
                    headers: new Headers(),
                    now: new Date(500),
                })
                ;(t2[0]!.revisions as Record<string, string>).en = 'MUTATED'
                ;(t2[0]!.scopes as string[]).push('MUTATED')
                t2[0]!.upcoming!.version = 'MUTATED'
                ttlFail = true
                const t3 = await ttlZeroResolver({
                    adapter: db.adapter,
                    context: undefined,
                    headers: new Headers(),
                    now: new Date(1500),
                })

                let releaseFlight!: () => void
                const gate = new Promise<void>((resolve) => {
                    releaseFlight = resolve
                })
                let sfCalls = 0
                const sfResolver = mods.context.createDocumentResolver(
                    docs,
                    docMap,
                    false,
                    async () => {
                        sfCalls++
                        await gate
                        return {
                            terms: {
                                version: `sf-${sfCalls}`,
                                revisions: { en: 'sf-en' },
                                scopes: ['sf-scope'],
                                upcoming: {
                                    version: 'sf-up',
                                    revision: null,
                                    revisions: null,
                                    effectiveAt: new Date(9000),
                                    enforceAt: new Date(9000),
                                },
                            },
                        }
                    },
                    { ttlMs: 1000 },
                )
                const p1 = sfResolver({
                    adapter: db.adapter,
                    context: undefined,
                    headers: new Headers(),
                    now: new Date(1000),
                })
                const p2 = sfResolver({
                    adapter: db.adapter,
                    context: undefined,
                    headers: new Headers(),
                    now: new Date(1000),
                })
                await Promise.resolve()
                releaseFlight()
                const [r1, r2] = await Promise.all([p1, p2])
                ;(r1[0]!.revisions as Record<string, string>).en = 'MUTATED_1'
                ;(r1[0]!.scopes as string[]).push('MUTATED_1')
                r1[0]!.upcoming!.version = 'MUTATED_1'
                const r2RevsSnapshot = { ...r2[0]!.revisions }
                const r2ScopesSnapshot = [...r2[0]!.scopes]
                const r2UpcomingVer = r2[0]!.upcoming?.version ?? null
                ;(r2[0]!.revisions as Record<string, string>).en = 'MUTATED_2'
                ;(r2[0]!.scopes as string[]).push('MUTATED_2')
                r2[0]!.upcoming!.version = 'MUTATED_2'
                const r3 = await sfResolver({
                    adapter: db.adapter,
                    context: undefined,
                    headers: new Headers(),
                    now: new Date(1100),
                })

                observe('boundary', {
                    ttlZeroFirstVer: t1[0]!.version,
                    ttlZeroBackdatedVer: t2[0]!.version,
                    ttlZeroLoaderCalls: ttlCalls,
                    ttlZeroLkgRevisionsIntact: t3[0]!.revisions,
                    ttlZeroLkgScopesIntact: t3[0]!.scopes,
                    ttlZeroLkgUpcomingVerIntact: t3[0]!.upcoming?.version ?? null,
                    sfSameVersion: r1[0]!.version === r2[0]!.version && r1[0]!.version === 'sf-1',
                    sfLoaderCalls: sfCalls,
                    sfSecondWaiterRevisionsIntact: r2RevsSnapshot,
                    sfSecondWaiterScopesIntact: r2ScopesSnapshot,
                    sfSecondWaiterUpcomingIntact: r2UpcomingVer,
                    sfCacheHitRevisionsIntact: r3[0]!.revisions,
                    sfCacheHitScopesIntact: r3[0]!.scopes,
                    sfCacheHitUpcomingIntact: r3[0]!.upcoming?.version ?? null,
                })
                return
            }

            if (h.scenario === 'raw-and-entry-validation-rejections') {
                const docs = [baseContextDoc()]
                const docMap = new Map(docs.map((d) => [d.id, d]))
                const db = createMemoryDb()
                let nextRaw: unknown = {}
                const runPayload = async (raw: unknown) => {
                    nextRaw = raw
                    const resolver = mods.context.createDocumentResolver(
                        docs,
                        docMap,
                        false,
                        () => nextRaw as never,
                        undefined,
                    )
                    return settledDetailed(() =>
                        resolver({
                            adapter: db.adapter,
                            context: undefined,
                            headers: new Headers(),
                            now: new Date(1000),
                        }),
                    )
                }

                const rawUndefined = await settledDetailed(
                    async () =>
                        (
                            await mods.context.createDocumentResolver(
                                docs,
                                docMap,
                                false,
                                () => undefined as never,
                                undefined,
                            )({ adapter: db.adapter, context: undefined, headers: new Headers(), now: new Date(1000) })
                        )[0]!.version,
                )
                const rawNull = await settledDetailed(
                    async () =>
                        (
                            await mods.context.createDocumentResolver(
                                docs,
                                docMap,
                                false,
                                () => null as never,
                                undefined,
                            )({ adapter: db.adapter, context: undefined, headers: new Headers(), now: new Date(1000) })
                        )[0]!.version,
                )
                const rawNonObject = await runPayload('bad-raw')
                const unknownRes = await runPayload({ unknownDoc: 'bad-entry', terms: { version: '2.0' } })
                const maxVerRes = await runPayload({ terms: { version: 'v'.repeat(128) } })
                const nullRevWithRevs = await runPayload({
                    terms: { version: '2.0', revision: null, revisions: { en: 'r1' } },
                })
                const revWithNullRevs = await runPayload({ terms: { version: '2.0', revision: 'r1', revisions: null } })
                const maxRevRes = await runPayload({ terms: { version: '2.0', revision: 'r'.repeat(512) } })
                const enforceEqRes = await runPayload({
                    terms: { version: '2.0', effectiveAt: new Date(2000), enforceAt: new Date(2000) },
                })
                const nullEffRes = await runPayload({
                    terms: { version: '2.0', effectiveAt: null, enforceAt: new Date(1000) },
                })
                const effNullEnfRes = await runPayload({
                    terms: { version: '2.0', effectiveAt: new Date(1000), enforceAt: null },
                })

                observe('boundary', {
                    rawUndefined,
                    rawNull,
                    rawNonObject,
                    unknownIgnoredAndTermsApplied:
                        'returned' in unknownRes ? { returned: unknownRes.returned[0]!.version } : unknownRes,
                    entryNonObject: await runPayload({ terms: 'bad-entry' }),
                    versionNonString: await runPayload({ terms: { version: 123 } }),
                    versionEmpty: await runPayload({ terms: { version: '' } }),
                    versionMax128Ok:
                        'returned' in maxVerRes ? { returned: maxVerRes.returned[0]!.version.length } : maxVerRes,
                    versionTooLong129: await runPayload({ terms: { version: 'v'.repeat(129) } }),
                    bothRevAndRevs: await runPayload({
                        terms: { version: '2.0', revision: 'r1', revisions: { en: 'r1' } },
                    }),
                    nullRevWithRevsOk:
                        'returned' in nullRevWithRevs
                            ? {
                                  returned: {
                                      revision: nullRevWithRevs.returned[0]!.revision,
                                      revisions: nullRevWithRevs.returned[0]!.revisions,
                                  },
                              }
                            : nullRevWithRevs,
                    revWithNullRevsOk:
                        'returned' in revWithNullRevs
                            ? {
                                  returned: {
                                      revision: revWithNullRevs.returned[0]!.revision,
                                      revisions: revWithNullRevs.returned[0]!.revisions,
                                  },
                              }
                            : revWithNullRevs,
                    revisionNonString: await runPayload({ terms: { version: '2.0', revision: 123 } }),
                    revisionEmpty: await runPayload({ terms: { version: '2.0', revision: '' } }),
                    revisionMax512Ok:
                        'returned' in maxRevRes
                            ? { returned: maxRevRes.returned[0]!.revision?.length ?? -1 }
                            : maxRevRes,
                    revisionTooLong513: await runPayload({ terms: { version: '2.0', revision: 'r'.repeat(513) } }),
                    revisionsBadMap: await runPayload({ terms: { version: '2.0', revisions: {} } }),
                    effectiveAtInvalid: await runPayload({ terms: { version: '2.0', effectiveAt: 'bad-date' } }),
                    enforceAtInvalid: await runPayload({ terms: { version: '2.0', enforceAt: 'bad-date' } }),
                    enforceBeforeEffective: await runPayload({
                        terms: { version: '2.0', effectiveAt: new Date(2000), enforceAt: new Date(1999) },
                    }),
                    enforceEqualEffectiveOk:
                        'returned' in enforceEqRes
                            ? {
                                  returned: {
                                      effectiveAtMs: enforceEqRes.returned[0]!.effectiveAt?.getTime() ?? null,
                                      enforceAtMs: enforceEqRes.returned[0]!.enforceAt?.getTime() ?? null,
                                  },
                              }
                            : enforceEqRes,
                    nullEffectiveWithEnforceOk:
                        'returned' in nullEffRes
                            ? {
                                  returned: {
                                      effectiveAtMs: nullEffRes.returned[0]!.effectiveAt?.getTime() ?? null,
                                      enforceAtMs: nullEffRes.returned[0]!.enforceAt?.getTime() ?? null,
                                  },
                              }
                            : nullEffRes,
                    effectiveWithNullEnforceOk:
                        'returned' in effNullEnfRes
                            ? {
                                  returned: {
                                      effectiveAtMs: effNullEnfRes.returned[0]!.effectiveAt?.getTime() ?? null,
                                      enforceAtMs: effNullEnfRes.returned[0]!.enforceAt?.getTime() ?? null,
                                  },
                              }
                            : effNullEnfRes,
                    pathNonString: await runPayload({ terms: { version: '2.0', path: 123 } }),
                    pathMissingSlash: await runPayload({ terms: { version: '2.0', path: 'no-leading-slash' } }),
                    scopesNonArray: await runPayload({ terms: { version: '2.0', scopes: 'not-array' } }),
                    scopesNonStringItem: await runPayload({ terms: { version: '2.0', scopes: [123] } }),
                    scopesEmptyStringItem: await runPayload({ terms: { version: '2.0', scopes: [''] } }),
                })
                return
            }

            if (h.scenario === 'upcoming-validation-and-clearing') {
                const docs = [baseContextDoc()]
                const docMap = new Map(docs.map((d) => [d.id, d]))
                const db = createMemoryDb()
                const runUpcoming = async (upcoming: unknown) => {
                    const resolver = mods.context.createDocumentResolver(
                        docs,
                        docMap,
                        false,
                        () => ({ terms: { version: '2.0', upcoming } }) as never,
                        undefined,
                    )
                    const out = await settledDetailed(() =>
                        resolver({
                            adapter: db.adapter,
                            context: undefined,
                            headers: new Headers(),
                            now: new Date(1000),
                        }),
                    )
                    if ('returned' in out) {
                        const up = out.returned[0]!.upcoming
                        return {
                            returned:
                                up === undefined
                                    ? 'UNDEFINED'
                                    : up === null
                                      ? null
                                      : {
                                            version: up.version,
                                            revision: up.revision,
                                            revisions: up.revisions,
                                            effectiveAtMs: up.effectiveAt.getTime(),
                                            enforceAtMs: up.enforceAt.getTime(),
                                        },
                        }
                    }
                    return out
                }

                observe('boundary', {
                    clearedNull: await runUpcoming(null),
                    fullValid: await runUpcoming({
                        version: '3.0',
                        revision: 'up-rev',
                        revisions: null,
                        effectiveAt: new Date(5000),
                        enforceAt: new Date(6000),
                    }),
                    defaultEnforceAndMapValid: await runUpcoming({
                        version: '3.1',
                        revision: null,
                        revisions: { en: 'up-en' },
                        effectiveAt: new Date(5000),
                    }),
                    badNonObj: await runUpcoming(123),
                    badNonPlainWithStringVersion: await runUpcoming(
                        Object.assign(new Date(), { version: '3.0', effectiveAt: new Date(5000) }),
                    ),
                    badVersionArray: await runUpcoming({ version: ['3.0'], effectiveAt: new Date(5000) }),
                    badVersionType: await runUpcoming({ version: 123, effectiveAt: new Date(5000) }),
                    badVersionEmpty: await runUpcoming({ version: '', effectiveAt: new Date(5000) }),
                    badEffectiveAt: await runUpcoming({ version: '3.0', effectiveAt: 'bad' }),
                    badEnforceAt: await runUpcoming({ version: '3.0', effectiveAt: new Date(5000), enforceAt: 'bad' }),
                    badRevisionType: await runUpcoming({ version: '3.0', effectiveAt: new Date(5000), revision: 123 }),
                    badRevisionEmpty: await runUpcoming({ version: '3.0', effectiveAt: new Date(5000), revision: '' }),
                    badRevisions: await runUpcoming({ version: '3.0', effectiveAt: new Date(5000), revisions: {} }),
                })
                return
            }

            // scenario === 'override-merging-db-and-when'
            const richDocs = [
                baseContextDoc({
                    revision: 'base-r',
                    effectiveAt: new Date(1000),
                    enforceAt: new Date(2000),
                    path: '/base',
                    scopes: ['base'],
                }),
            ]
            const richMap = new Map(richDocs.map((d) => [d.id, d]))
            const dbEmpty = createMemoryDb()
            const runRichOverride = async (
                override: Record<string, unknown>,
                docOverride?: Partial<NormalizedConsentDocument<unknown>>,
            ) => {
                const docs = docOverride ? [baseContextDoc(docOverride)] : richDocs
                const map = new Map(docs.map((d) => [d.id, d]))
                const resolver = mods.context.createDocumentResolver(
                    docs,
                    map,
                    false,
                    () => ({ terms: override }) as never,
                    undefined,
                )
                const out = await settledDetailed(() =>
                    resolver({
                        adapter: dbEmpty.adapter,
                        context: undefined,
                        headers: new Headers(),
                        now: new Date(1000),
                    }),
                )
                if ('returned' in out) {
                    return { returned: serializeEvaluatedDoc(out.returned[0]!) }
                }
                return out
            }

            const preserveBaseOnMinimalOverride = await runRichOverride({ version: '1.5' })
            const explicitNullClears = await runRichOverride({
                version: '1.6',
                revision: null,
                revisions: null,
                effectiveAt: null,
                enforceAt: null,
                path: null,
                upcoming: null,
            })
            const sw1 = await runRichOverride({ version: '1.7', revisions: { en: 'new-en' } })
            const sw2 = await runRichOverride(
                { version: '1.7', revision: 'new-r' },
                { revisions: { en: 'base-en' }, revision: null },
            )
            const effOnly = await runRichOverride({ version: '1.8', effectiveAt: new Date(3000) })
            const effAndEnf = await runRichOverride({
                version: '1.8',
                effectiveAt: new Date(3000),
                enforceAt: new Date(4000),
            })
            const reqFalseAutoRev = await runRichOverride({ version: '1.9', required: false })
            const reqFalseExplicit = await runRichOverride({ version: '1.9', required: false, revocable: false })
            const revOnly = await runRichOverride({ version: '1.9', revocable: true })
            const scopesPath = await runRichOverride({ version: '1.9', path: '/override', scopes: ['s1', 's2'] })
            const mergedEnforceBeforeBaseEffective = await runRichOverride(
                { version: '2.0', enforceAt: new Date(4999) },
                { effectiveAt: new Date(5000), enforceAt: null },
            )
            const mergedEqBase = await runRichOverride(
                { version: '2.0', enforceAt: new Date(5000) },
                { effectiveAt: new Date(5000), enforceAt: null },
            )

            const runWhenError = (whenFn: () => never) => {
                const docs = [baseContextDoc({ when: whenFn })]
                const map = new Map(docs.map((d) => [d.id, d]))
                const resolver = mods.context.createDocumentResolver(docs, map, false, undefined, undefined)
                return settledDetailed(() =>
                    resolver({
                        adapter: dbEmpty.adapter,
                        context: undefined,
                        headers: new Headers(),
                        now: new Date(1000),
                    }),
                )
            }
            const whenApiErrorPassthrough = await runWhenError(() => {
                throw new APIError('FORBIDDEN', { code: 'WHEN_FORBIDDEN', message: 'blocked in when' })
            })
            const whenGenericError = await runWhenError(() => {
                throw new Error('when boom')
            })

            const dbWithActive = createMemoryDb()
            await dbWithActive.adapter.create({
                model: 'consentRelease',
                data: {
                    id: 'rel-act',
                    document: 'terms',
                    version: 'db-1.0',
                    revision: 'db-r1',
                    revisions: null,
                    effectiveAt: new Date(500),
                    enforceAt: new Date(600),
                    createdAt: new Date(100),
                },
            })
            await dbWithActive.adapter.create({
                model: 'consentRelease',
                data: {
                    id: 'rel-fut',
                    document: 'terms',
                    version: 'db-2.0',
                    revision: null,
                    revisions: JSON.stringify({ en: 'db-u-en' }),
                    effectiveAt: new Date(9000),
                    enforceAt: new Date(9500),
                    createdAt: new Date(200),
                },
            })
            const dbActiveResolver = mods.context.createDocumentResolver(richDocs, richMap, true, undefined, undefined)
            const dbActiveEval = await dbActiveResolver({
                adapter: dbWithActive.adapter,
                context: undefined,
                headers: new Headers(),
                now: new Date(1000),
            })

            const dbFutureOnly = createMemoryDb()
            await dbFutureOnly.adapter.create({
                model: 'consentRelease',
                data: {
                    id: 'rel-only-fut',
                    document: 'terms',
                    version: 'db-future-1.0',
                    revision: 'fut-r1',
                    revisions: null,
                    effectiveAt: new Date(9000),
                    enforceAt: new Date(9500),
                    createdAt: new Date(200),
                },
            })
            const nullVerDocs = [baseContextDoc({ version: null })]
            const nullVerMap = new Map(nullVerDocs.map((d) => [d.id, d]))
            const dbFutureResolver = mods.context.createDocumentResolver(
                nullVerDocs,
                nullVerMap,
                true,
                undefined,
                undefined,
            )
            const dbFutureEval = await dbFutureResolver({
                adapter: dbFutureOnly.adapter,
                context: undefined,
                headers: new Headers(),
                now: new Date(1000),
            })

            const preserveRevsRes = await runRichOverride(
                { version: '1.5' },
                { revisions: { en: 'base-en' }, revision: null },
            )
            const nullRevsPreservesRevRes = await runRichOverride({ version: '1.6', revisions: null })
            const dbPlusOverrideResolver = mods.context.createDocumentResolver(
                richDocs,
                richMap,
                true,
                () => ({ terms: { version: 'ovr-1.0' } }),
                undefined,
            )
            const dbPlusOverrideEval = await dbPlusOverrideResolver({
                adapter: dbWithActive.adapter,
                context: undefined,
                headers: new Headers(),
                now: new Date(1000),
            })
            const dbClearUpcomingResolver = mods.context.createDocumentResolver(
                richDocs,
                richMap,
                true,
                () => ({ terms: { version: 'ovr-clear', upcoming: null } }),
                undefined,
            )
            const dbClearUpcomingEval = await dbClearUpcomingResolver({
                adapter: dbWithActive.adapter,
                context: undefined,
                headers: new Headers(),
                now: new Date(1000),
            })

            const unconfiguredResolver = mods.context.createDocumentResolver(
                nullVerDocs,
                nullVerMap,
                true,
                undefined,
                undefined,
            )
            const unconfiguredPolicyError = await settledDetailed(() =>
                unconfiguredResolver({
                    adapter: dbEmpty.adapter,
                    context: undefined,
                    headers: new Headers(),
                    now: new Date(1000),
                }),
            )

            observe('boundary', {
                preserveBaseOnMinimalOverride,
                explicitNullClears,
                switchRevisionToRevsClearsRev:
                    'returned' in sw1 ? { revision: sw1.returned.revision, revisions: sw1.returned.revisions } : sw1,
                switchRevsToRevisionClearsRevs:
                    'returned' in sw2 ? { revision: sw2.returned.revision, revisions: sw2.returned.revisions } : sw2,
                effectiveOverrideSetsEnforce:
                    'returned' in effOnly
                        ? { effectiveAtMs: effOnly.returned.effectiveAtMs, enforceAtMs: effOnly.returned.enforceAtMs }
                        : effOnly,
                effectiveAndEnforceOverride:
                    'returned' in effAndEnf
                        ? {
                              effectiveAtMs: effAndEnf.returned.effectiveAtMs,
                              enforceAtMs: effAndEnf.returned.enforceAtMs,
                          }
                        : effAndEnf,
                requiredFalseFlipsRevocable:
                    'returned' in reqFalseAutoRev
                        ? { required: reqFalseAutoRev.returned.required, revocable: reqFalseAutoRev.returned.revocable }
                        : reqFalseAutoRev,
                requiredFalseExplicitRevocable:
                    'returned' in reqFalseExplicit
                        ? {
                              required: reqFalseExplicit.returned.required,
                              revocable: reqFalseExplicit.returned.revocable,
                          }
                        : reqFalseExplicit,
                revocableOnlyOverride:
                    'returned' in revOnly
                        ? { required: revOnly.returned.required, revocable: revOnly.returned.revocable }
                        : revOnly,
                scopesPathOverride:
                    'returned' in scopesPath
                        ? { path: scopesPath.returned.path, scopes: scopesPath.returned.scopes }
                        : scopesPath,
                mergedEnforceBeforeBaseEffective,
                mergedEnforceEqualsBaseEffectiveOk:
                    'returned' in mergedEqBase
                        ? {
                              returned: {
                                  effectiveAtMs: mergedEqBase.returned.effectiveAtMs,
                                  enforceAtMs: mergedEqBase.returned.enforceAtMs,
                              },
                          }
                        : mergedEqBase,
                whenApiErrorPassthrough,
                whenGenericError,
                dbActiveReleaseApplied: serializeEvaluatedDoc(dbActiveEval[0]!),
                dbUpcomingOnlyWhenNoInitialVersion: serializeEvaluatedDoc(dbFutureEval[0]!),
                preserveBaseRevsOnMinimalOverride:
                    'returned' in preserveRevsRes
                        ? {
                              returned: {
                                  revision: preserveRevsRes.returned.revision,
                                  revisions: preserveRevsRes.returned.revisions,
                              },
                          }
                        : preserveRevsRes,
                nullRevisionsOnlyPreservesRevision:
                    'returned' in nullRevsPreservesRevRes
                        ? {
                              returned: {
                                  revision: nullRevsPreservesRevRes.returned.revision,
                                  revisions: nullRevsPreservesRevRes.returned.revisions,
                              },
                          }
                        : nullRevsPreservesRevRes,
                dbUpcomingPreservedWithOverride: {
                    version: dbPlusOverrideEval[0]!.version,
                    upcoming: serializeEvaluatedDoc(dbPlusOverrideEval[0]!).upcoming,
                },
                dbUpcomingClearedByNullOverride: {
                    version: dbClearUpcomingEval[0]!.version,
                    upcoming: serializeEvaluatedDoc(dbClearUpcomingEval[0]!).upcoming,
                },
                unconfiguredPolicyError,
            })
        } catch (error) {
            observe('boundary', { unexpectedError: errorClass(error) })
        }
    },
    check: traceCheck('context/validation-merging-and-singleflight'),
    calibrations: [
        {
            name: 'singleflight invokes resolveFn twice concurrently',
            law: 'context/validation-merging-and-singleflight',
            history: { constructed: 'ttl-zero-and-singleflight-clone' },
            corrupt: (trace) =>
                replaceAt(trace, 'boundary', (v) => ({ ...(v as Record<string, unknown>), sfLoaderCalls: 2 })),
        },
        {
            name: 'unconfigured policy falls back silently instead of 503',
            law: 'context/validation-merging-and-singleflight',
            history: { constructed: 'override-merging-db-and-when' },
            corrupt: (trace) =>
                replaceAt(trace, 'boundary', (v) => ({
                    ...(v as Record<string, unknown>),
                    unconfiguredPolicyError: { returned: 'fallback' },
                })),
        },
    ],
})
