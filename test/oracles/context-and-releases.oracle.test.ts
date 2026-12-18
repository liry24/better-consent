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
import { vi } from 'vitest'

import type {
    ConsentFields,
    EvaluatedDocumentState,
    NormalizedConsentDocument,
} from '../../packages/better-consent/src/types'
import {
    createMemoryDb,
    errorClass,
    fc,
    replaceAt,
    SEEDS,
    traceCheck,
    weighted,
    type Arbitrary,
    type Entry,
    type Observe,
} from './support'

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
        allowLegacy: false,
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
        allowLegacy: Boolean(doc.allowLegacy),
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

const releaseStepArb: Arbitrary<ReleaseStep> = weighted(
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

const releaseHistoryArb: Arbitrary<ReleaseHistory> = fc.record({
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
                        findOneCalls: 0,
                        updateCalls: 0,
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
                        findOneCalls: 0,
                        updateCalls: 0,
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
                        findOneCalls: 0,
                        updateCalls: 0,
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
                            findOneCalls: 1,
                            updateCalls: 0,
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
                            findOneCalls: 1,
                            updateCalls: 0,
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
                            findOneCalls: 1,
                            updateCalls: 1,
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
                        findOneCalls: raced ? 2 : 1,
                        updateCalls: 0,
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
                let findOneCalls = 0
                let updateCalls = 0
                const stepAdapter: DBAdapter = {
                    ...db.adapter,
                    findOne: async (params) => {
                        findOneCalls++
                        return db.adapter.findOne(params)
                    },
                    update: async (params) => {
                        updateCalls++
                        return db.adapter.update(params)
                    },
                }
                const res = await settledDetailed(async () => {
                    const pub = await mods.releases.publishConsentRelease(
                        stepAdapter,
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
                observe(`step[${i}]`, { ...res, findOneCalls, updateCalls })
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

type PublishTarget = 'version' | 'revision' | 'revisions-map' | 'dates'
type UniqueRaceKind =
    | 'code-non-error'
    | 'errcode'
    | 'errno'
    | 'msg-error'
    | 'depth4'
    | 'depth5'
    | 'raw-string'
    | 'plain-dup-msg'
    | 'missing-race-row'
    | 'future-update-null'
    | 'future-update-toctou-lt'
    | 'future-update-toctou-eq'
    | 'future-update-null-matched'
    | 'future-update-null-deleted'
type FieldMatchKind =
    | 'create-and-idempotent'
    | 'canonical-serialized-match'
    | 'diff-note'
    | 'diff-date'
    | 'diff-omitted-date'
    | 'diff-arr-len'
    | 'diff-arr-elem'
    | 'diff-null-vs-obj'
    | 'diff-obj-vs-null'
    | 'diff-arr-vs-obj'
    | 'diff-obj-vs-arr'
    | 'diff-obj-vs-prim'
    | 'diff-key-count'
    | 'diff-missing-own-key'
    | 'diff-nested-val'
    | 'future-update-persisted'
    | 'seeded-null-undef'
type PaginationCheckKind =
    | 'utf8-serial-cmp'
    | 'keyset-pages'
    | 'bad-cursors'
    | 'multi-page-500-and-stops'
    | 'corrupt-db-rows'
    | 'tiebreak-order'

type ReleaseBoundaryHistory =
    | {
          readonly op: 'publish-validation'
          readonly target: PublishTarget
          readonly subCase: number
      }
    | {
          readonly op: 'unique-race'
          readonly raceKind: UniqueRaceKind
      }
    | {
          readonly op: 'custom-field-match'
          readonly kind: FieldMatchKind
      }
    | {
          readonly op: 'pagination-and-batches'
          readonly checkKind: PaginationCheckKind
          readonly serial: boolean
      }

const RELEASE_BOUNDARY_STATES = [
    'publish-validation-error',
    'publish-validation-ok',
    'unique-race-recovered',
    'unique-race-rejected',
    'field-match-idempotent',
    'field-match-conflict',
    'future-update-persisted',
    'pagination-utf8',
    'pagination-serial',
    'pagination-bad-cursor',
    'multi-page-batches',
] as const

type ReleaseBoundaryState = (typeof RELEASE_BOUNDARY_STATES)[number]

const releaseBoundaryArb: Arbitrary<ReleaseBoundaryHistory> = weighted(
    [
        4,
        fc.record({
            op: fc.constant('publish-validation' as const),
            target: fc.constantFrom<PublishTarget>('version', 'revision', 'revisions-map', 'dates'),
            subCase: fc.integer({ min: 0, max: 7 }),
        }),
    ],
    [
        3,
        fc.record({
            op: fc.constant('unique-race' as const),
            raceKind: fc.constantFrom<UniqueRaceKind>(
                'code-non-error',
                'errcode',
                'errno',
                'msg-error',
                'depth4',
                'depth5',
                'raw-string',
                'plain-dup-msg',
                'missing-race-row',
                'future-update-null',
                'future-update-toctou-lt',
                'future-update-toctou-eq',
                'future-update-null-matched',
                'future-update-null-deleted',
            ),
        }),
    ],
    [
        4,
        fc.record({
            op: fc.constant('custom-field-match' as const),
            kind: fc.constantFrom<FieldMatchKind>(
                'create-and-idempotent',
                'diff-note',
                'diff-date',
                'diff-omitted-date',
                'diff-arr-len',
                'diff-arr-elem',
                'diff-null-vs-obj',
                'diff-obj-vs-null',
                'diff-arr-vs-obj',
                'diff-obj-vs-arr',
                'diff-obj-vs-prim',
                'diff-key-count',
                'diff-missing-own-key',
                'diff-nested-val',
                'future-update-persisted',
                'canonical-serialized-match',
                'seeded-null-undef',
            ),
        }),
    ],
    [
        3,
        fc.record({
            op: fc.constant('pagination-and-batches' as const),
            checkKind: fc.constantFrom<PaginationCheckKind>(
                'utf8-serial-cmp',
                'keyset-pages',
                'bad-cursors',
                'multi-page-500-and-stops',
                'corrupt-db-rows',
                'tiebreak-order',
            ),
            serial: fc.boolean(),
        }),
    ],
)

function invalidRelease400(message: string) {
    return {
        threw: 'APIError' as const,
        statusCode: 400,
        code: 'CONSENT_INVALID_RELEASE',
        message,
    }
}

function immutableRelease409(version: string) {
    return {
        threw: 'APIError' as const,
        statusCode: 409,
        code: 'CONSENT_RELEASE_IMMUTABLE',
        message: `Release (terms, ${version}) is already effective and cannot be modified`,
    }
}

function modelPublishValidation(target: PublishTarget, subCase: number): Record<string, unknown> {
    if (target === 'version') {
        const idx = subCase % 4
        if (idx === 3) return { result: { returned: { versionLen: 128 } } }
        return { result: invalidRelease400('Consent release version must be a non-empty string') }
    }
    if (target === 'revision') {
        const idx = subCase % 4
        if (idx === 3) return { result: { returned: { revisionLen: 512 } } }
        return { result: invalidRelease400('Invalid consent release revision') }
    }
    if (target === 'revisions-map') {
        const idx = subCase % 8
        if (idx === 0) return { result: invalidRelease400('Invalid consent release revisions map') }
        if (idx === 1) return { result: invalidRelease400('Invalid revisions map: cannot be empty') }
        if (idx === 2) return { result: { returned: { created: false, updated: false } } }
        if (idx === 7) return { result: immutableRelease409('v-nullrevs') }
        return { result: immutableRelease409('v-revmap') }
    }
    const idx = subCase % 7
    if (idx === 6) return { result: { returned: { effectiveAtMs: 1767225600000, enforceAtMs: 1767225600000 } } }
    return { result: invalidRelease400('Invalid effectiveAt or enforceAt date') }
}

function modelUniqueRace(kind: UniqueRaceKind): Record<string, unknown> {
    const recovered =
        kind === 'code-non-error' || kind === 'errcode' || kind === 'errno' || kind === 'msg-error' || kind === 'depth4'
    const res = recovered
        ? { returned: { created: false, updated: false } }
        : kind === 'depth5'
          ? { threw: 'Error', message: 'w0' }
          : kind === 'raw-string'
            ? { threw: 'string', message: 'raw-str-err' }
            : kind === 'future-update-null' || kind === 'future-update-null-deleted'
              ? {
                    threw: 'APIError',
                    statusCode: 500,
                    code: 'CONSENT_RELEASE_FAILED',
                    message: 'Failed to update scheduled consent release',
                }
              : kind === 'future-update-null-matched'
                ? { returned: { created: false, updated: true, revision: 'r2' } }
                : kind === 'future-update-toctou-lt' || kind === 'future-update-toctou-eq'
                  ? { ...immutableRelease409('v-fut-toctou'), preservedRevision: 'r1' }
                  : { threw: 'object', message: '[object Object]' }
    return {
        res,
        isNullFalse: { returned: false },
        isStrFalse: { returned: false },
        isDepth5False: { returned: false },
        isCodeTrue: { returned: true },
    }
}

function modelCustomFieldMatch(kind: FieldMatchKind): Record<string, unknown> {
    if (kind === 'create-and-idempotent') {
        return {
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
        }
    }
    if (kind === 'future-update-persisted') {
        return {
            created: false,
            updated: true,
            revision: null,
            revisions: { en: 'up-en' },
            effectiveAtMs: 9000,
            enforceAtMs: 9500,
            note: 'final',
        }
    }
    if (kind === 'canonical-serialized-match') {
        return {
            matched: { created: false, updated: false },
            badDateOutcome: immutableRelease409('v-canonical-bad-date'),
            badJsonOutcome: immutableRelease409('v-canonical-json'),
            badStrNumOutcome: immutableRelease409('v-canonical-str-num'),
        }
    }
    if (kind === 'seeded-null-undef') {
        return {
            listNullRevs: null,
            listNullEnforceMs: 1000,
            listUndefEnforceRevs: { en: 'obj-en' },
            listUndefEnforceMs: 1200,
            idempotentUndefEnforce: { created: false, updated: false },
            resolveNullRevs: null,
            resolveNullEnforceMs: 1000,
            resolveObjRevs: { en: 'obj-en' },
            resolveObjEnforceMs: 1200,
        }
    }
    return { republishOutcome: immutableRelease409('v-fields') }
}

function modelPaginationBatch(kind: PaginationCheckKind, serial: boolean): Record<string, unknown> {
    if (kind === 'utf8-serial-cmp') {
        return {
            orderedIds: serial
                ? ['b', 'a', '12', '10', '2']
                : ['\u{1F601}', '\u{1F600}', '\uE000', 'ab', 'a', '2', '10'],
            tiedCursorIds: serial ? ['12', '10'] : ['a', '2'],
            tiedCursorHasMore: true,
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
        }
    }
    if (kind === 'keyset-pages') {
        return {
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
            tiedOnlyNoOlderIds: ['old'],
            tiedOnlyNoOlderHasMore: false,
            tiedOnlyNoOlderNextCursor: null,
            strictlyNewerUnsortedIds: ['a-4000', 'z-3000'],
        }
    }
    if (kind === 'bad-cursors') {
        const err = {
            threw: 'APIError',
            statusCode: 400,
            code: 'CONSENT_INVALID_CURSOR',
            message: 'Invalid cursor',
        }
        return { badBase64WithEq: err, badNonJsonCursor: err }
    }
    if (kind === 'multi-page-500-and-stops') {
        return {
            privacyExcluded: true,
            totalRows: 501,
            activeVersion: 'v-p2',
            calls: 2,
            usedCursorGt: true,
            sawSortAsc: true,
            sawLimit500: true,
            emptyTailStopCalls: 1,
            sameCursorStopCalls: 2,
            pageCapCalls: 200,
        }
    }
    if (kind === 'corrupt-db-rows') {
        const err = failSource503('Failed to load consent releases from database')
        return {
            emptyVersion: err,
            version129: err,
            nonStrVersion: err,
            emptyRevision: err,
            revision513: err,
            nonStrRevision: err,
            bothRevRevs: err,
            badRevsJson: err,
            enfBeforeEff: err,
            badEffDate: err,
            badCreatedAt: err,
            okBoundaries: {
                returned: {
                    verLen: 128,
                    revLen: 512,
                    enfEqEff: true,
                    undefRevisionIsNull: true,
                },
            },
        }
    }
    return {
        tieOrderActiveId: 'v-id-b',
        tieOrderUpcomingId: 'v-id-a',
        effOrderActiveVersion: 'v-eff',
        crOrderActiveVersion: 'v-cr-new',
        effOrderUpcomingVersion: 'v-up-soon',
        crOrderUpcomingVersion: 'v-up-early',
        serialActiveIdVersion: 'v10',
        utf8ActiveIdVersion: 'v9',
        serialUpcomingIdVersion: 'u9',
        utf8UpcomingIdVersion: 'u10',
    }
}

function modelReleaseBoundary(h: ReleaseBoundaryHistory): readonly Entry[] {
    if (h.op === 'publish-validation') return [['boundary', modelPublishValidation(h.target, h.subCase)]]
    if (h.op === 'unique-race') return [['boundary', modelUniqueRace(h.raceKind)]]
    if (h.op === 'custom-field-match') return [['boundary', modelCustomFieldMatch(h.kind)]]
    return [['boundary', modelPaginationBatch(h.checkKind, h.serial)]]
}

function reachReleaseBoundary(h: ReleaseBoundaryHistory): readonly ReleaseBoundaryState[] {
    if (h.op === 'publish-validation') {
        const res = modelPublishValidation(h.target, h.subCase).result as { threw?: string }
        return [res.threw ? 'publish-validation-error' : 'publish-validation-ok']
    }
    if (h.op === 'unique-race') {
        if (h.raceKind === 'future-update-null-matched') return ['future-update-persisted']
        const res = modelUniqueRace(h.raceKind).res as { threw?: string }
        return [res.threw ? 'unique-race-rejected' : 'unique-race-recovered']
    }
    if (h.op === 'custom-field-match') {
        if (
            h.kind === 'create-and-idempotent' ||
            h.kind === 'seeded-null-undef' ||
            h.kind === 'canonical-serialized-match'
        ) {
            return ['field-match-idempotent']
        }
        if (h.kind === 'future-update-persisted') return ['future-update-persisted']
        return ['field-match-conflict']
    }
    if (h.checkKind === 'utf8-serial-cmp') return [h.serial ? 'pagination-serial' : 'pagination-utf8']
    if (h.checkKind === 'bad-cursors') return ['pagination-bad-cursor']
    return ['multi-page-batches']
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
        arbitrary: releaseBoundaryArb,
        runs: 140,
        fixedSeeds: SEEDS,
        states: RELEASE_BOUNDARY_STATES,
        constructed: [
            {
                name: 'publish-validation-error',
                enters: ['publish-validation-error'],
                build: (): ReleaseBoundaryHistory => ({ op: 'publish-validation', target: 'version', subCase: 0 }),
            },
            {
                name: 'publish-validation-ok',
                enters: ['publish-validation-ok'],
                build: (): ReleaseBoundaryHistory => ({ op: 'publish-validation', target: 'version', subCase: 3 }),
            },
            {
                name: 'publish-dates-str-epoch',
                enters: ['publish-validation-ok'],
                build: (): ReleaseBoundaryHistory => ({ op: 'publish-validation', target: 'dates', subCase: 6 }),
            },
            {
                name: 'unique-race-depth4',
                enters: ['unique-race-recovered'],
                build: (): ReleaseBoundaryHistory => ({ op: 'unique-race', raceKind: 'depth4' }),
            },
            {
                name: 'unique-race-depth5',
                enters: ['unique-race-rejected'],
                build: (): ReleaseBoundaryHistory => ({ op: 'unique-race', raceKind: 'depth5' }),
            },
            {
                name: 'field-match-idempotent',
                enters: ['field-match-idempotent'],
                build: (): ReleaseBoundaryHistory => ({ op: 'custom-field-match', kind: 'create-and-idempotent' }),
            },
            {
                name: 'field-match-canonical-serialized',
                enters: ['field-match-idempotent'],
                build: (): ReleaseBoundaryHistory => ({
                    op: 'custom-field-match',
                    kind: 'canonical-serialized-match',
                }),
            },
            {
                name: 'future-update-toctou-lt',
                enters: ['unique-race-rejected'],
                build: (): ReleaseBoundaryHistory => ({ op: 'unique-race', raceKind: 'future-update-toctou-lt' }),
            },
            {
                name: 'future-update-toctou-eq',
                enters: ['unique-race-rejected'],
                build: (): ReleaseBoundaryHistory => ({ op: 'unique-race', raceKind: 'future-update-toctou-eq' }),
            },
            {
                name: 'future-update-null-matched',
                enters: ['future-update-persisted'],
                build: (): ReleaseBoundaryHistory => ({ op: 'unique-race', raceKind: 'future-update-null-matched' }),
            },
            {
                name: 'future-update-null-deleted',
                enters: ['unique-race-rejected'],
                build: (): ReleaseBoundaryHistory => ({ op: 'unique-race', raceKind: 'future-update-null-deleted' }),
            },
            {
                name: 'field-match-conflict',
                enters: ['field-match-conflict'],
                build: (): ReleaseBoundaryHistory => ({ op: 'custom-field-match', kind: 'diff-note' }),
            },
            {
                name: 'future-update-persisted',
                enters: ['future-update-persisted'],
                build: (): ReleaseBoundaryHistory => ({ op: 'custom-field-match', kind: 'future-update-persisted' }),
            },
            {
                name: 'pagination-utf8',
                enters: ['pagination-utf8'],
                build: (): ReleaseBoundaryHistory => ({
                    op: 'pagination-and-batches',
                    checkKind: 'utf8-serial-cmp',
                    serial: false,
                }),
            },
            {
                name: 'pagination-serial-desc',
                enters: ['pagination-serial'],
                build: (): ReleaseBoundaryHistory => ({
                    op: 'pagination-and-batches',
                    checkKind: 'utf8-serial-cmp',
                    serial: true,
                }),
            },
            {
                name: 'pagination-bad-cursor',
                enters: ['pagination-bad-cursor'],
                build: (): ReleaseBoundaryHistory => ({
                    op: 'pagination-and-batches',
                    checkKind: 'bad-cursors',
                    serial: false,
                }),
            },
            {
                name: 'multi-page-batches',
                enters: ['multi-page-batches'],
                build: (): ReleaseBoundaryHistory => ({
                    op: 'pagination-and-batches',
                    checkKind: 'multi-page-500-and-stops',
                    serial: false,
                }),
            },
            {
                name: 'corrupt-db-rows',
                enters: ['multi-page-batches'],
                build: (): ReleaseBoundaryHistory => ({
                    op: 'pagination-and-batches',
                    checkKind: 'corrupt-db-rows',
                    serial: false,
                }),
            },
        ],
    },
    reached: reachReleaseBoundary,
    model: modelReleaseBoundary,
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

        if (h.op === 'publish-validation') {
            const db = createMemoryDb({ enforceReleaseUnique: true })
            const runPub = (input: Record<string, unknown>) =>
                settledDetailed(async () => {
                    const res = await publishConsentRelease(db.adapter, docSet, {}, input as never, now)
                    return { created: res.created, updated: res.updated }
                })

            if (h.target === 'version') {
                const idx = h.subCase % 4
                const inputs: Record<string, unknown>[] = [
                    { document: 'terms', version: 123, effectiveAt: new Date(1000) },
                    { document: 'terms', version: '', effectiveAt: new Date(1000) },
                    { document: 'terms', version: 'v'.repeat(129), effectiveAt: new Date(1000) },
                    { document: 'terms', version: 'v'.repeat(128), effectiveAt: new Date(1000) },
                ]
                const res = await settledDetailed(async () => {
                    const pub = await publishConsentRelease(db.adapter, docSet, {}, inputs[idx]! as never, now)
                    return idx === 3 ? { versionLen: pub.release.version.length } : { created: pub.created }
                })
                observe('boundary', { result: res })
                return
            }
            if (h.target === 'revision') {
                const idx = h.subCase % 4
                const inputs: Record<string, unknown>[] = [
                    { document: 'terms', version: 'v-badrev', revision: 123, effectiveAt: new Date(1000) },
                    { document: 'terms', version: 'v-emptyrev', revision: '', effectiveAt: new Date(1000) },
                    { document: 'terms', version: 'v-longrev', revision: 'r'.repeat(513), effectiveAt: new Date(1000) },
                    { document: 'terms', version: 'v-rev512', revision: 'r'.repeat(512), effectiveAt: new Date(1000) },
                ]
                const res = await settledDetailed(async () => {
                    const pub = await publishConsentRelease(db.adapter, docSet, {}, inputs[idx]! as never, now)
                    return idx === 3 ? { revisionLen: pub.release.revision?.length ?? -1 } : { created: pub.created }
                })
                observe('boundary', { result: res })
                return
            }
            if (h.target === 'revisions-map') {
                const idx = h.subCase % 8
                if (idx === 0) {
                    observe('boundary', {
                        result: await runPub({
                            document: 'terms',
                            version: 'v-arrrev',
                            revisions: ['bad'],
                            effectiveAt: new Date(1000),
                        }),
                    })
                    return
                }
                if (idx === 1) {
                    observe('boundary', {
                        result: await runPub({
                            document: 'terms',
                            version: 'v-emptyrevs',
                            revisions: {},
                            effectiveAt: new Date(1000),
                        }),
                    })
                    return
                }
                if (idx === 7) {
                    await runPub({
                        document: 'terms',
                        version: 'v-nullrevs',
                        revision: null,
                        revisions: null,
                        effectiveAt: new Date(1000),
                    })
                    observe('boundary', {
                        result: await runPub({
                            document: 'terms',
                            version: 'v-nullrevs',
                            revision: null,
                            revisions: { en: 'a' },
                            effectiveAt: new Date(1000),
                        }),
                    })
                    return
                }
                await runPub({
                    document: 'terms',
                    version: 'v-revmap',
                    revision: null,
                    revisions: { en: 'a' },
                    effectiveAt: new Date(1000),
                })
                const secondRevs = [
                    undefined,
                    undefined,
                    { en: 'a' },
                    { fr: 'a' },
                    { en: 'a', fr: 'b' },
                    { en: 'b' },
                    null,
                ] as const
                observe('boundary', {
                    result: await runPub({
                        document: 'terms',
                        version: 'v-revmap',
                        revision: null,
                        revisions: secondRevs[idx],
                        effectiveAt: new Date(1000),
                    }),
                })
                return
            }
            const idx = h.subCase % 7
            if (idx === 6) {
                observe('boundary', {
                    result: await settledDetailed(async () => {
                        const pub = await publishConsentRelease(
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
                            effectiveAtMs: pub.release.effectiveAt.getTime(),
                            enforceAtMs: pub.release.enforceAt.getTime(),
                        }
                    }),
                })
                return
            }
            const badDateInputs: Record<string, unknown>[] = [
                { document: 'terms', version: 'v-d1', effectiveAt: 'bad-iso' },
                { document: 'terms', version: 'v-d2', effectiveAt: Number.NaN },
                { document: 'terms', version: 'v-d3', effectiveAt: new Date(Number.NaN) },
                { document: 'terms', version: 'v-d4', effectiveAt: {} },
                { document: 'terms', version: 'v-d4b', effectiveAt: true },
                { document: 'terms', version: 'v-d5', effectiveAt: new Date(1000), enforceAt: 'bad-iso' },
            ]
            observe('boundary', { result: await runPub(badDateInputs[idx]!) })
            return
        }

        if (h.op === 'unique-race') {
            const db = createMemoryDb({ enforceReleaseUnique: true })
            let nextRaceErr: unknown
            let preinsertRaced = true
            let updateMode: 'normal' | 'null' | 'matched' | 'deleted' | 'toctou-lt' | 'toctou-eq' = 'normal'
            const customDb: DBAdapter = {
                ...db.adapter,
                create: async (params) => {
                    if (nextRaceErr !== undefined) {
                        const err = nextRaceErr
                        nextRaceErr = undefined
                        if (preinsertRaced) db.seedRow('consentRelease', { ...params.data })
                        throw err
                    }
                    return db.adapter.create(params)
                },
                update: async (params) => {
                    if (updateMode === 'null') {
                        updateMode = 'normal'
                        return null
                    }
                    if (updateMode === 'matched') {
                        updateMode = 'normal'
                        await db.adapter.update(params)
                        return null
                    }
                    if (updateMode === 'deleted') {
                        updateMode = 'normal'
                        await db.adapter.deleteMany({
                            model: 'consentRelease',
                            where: [{ field: 'document', value: 'terms' }],
                        })
                        return null
                    }
                    if (updateMode === 'toctou-lt' || updateMode === 'toctou-eq') {
                        const targetMs = updateMode === 'toctou-lt' ? 4999 : 5000
                        updateMode = 'normal'
                        await db.adapter.update({
                            model: 'consentRelease',
                            where: [{ field: 'document', value: 'terms' }],
                            update: { effectiveAt: new Date(targetMs) },
                        })
                        return db.adapter.update(params)
                    }
                    return db.adapter.update(params)
                },
            }
            const raceDepth5Err = new Error('w0', {
                cause: { cause: { cause: { cause: { cause: { code: 'P2002' } } } } },
            })
            let res: Awaited<ReturnType<typeof settledDetailed>>
            if (
                h.raceKind === 'future-update-null' ||
                h.raceKind === 'future-update-null-matched' ||
                h.raceKind === 'future-update-null-deleted' ||
                h.raceKind === 'future-update-toctou-lt' ||
                h.raceKind === 'future-update-toctou-eq'
            ) {
                db.seedRow('consentRelease', {
                    id: 'seed-0',
                    document: 'privacy',
                    version: 'v0',
                    revision: 'other',
                    revisions: null,
                    effectiveAt: new Date(1000),
                    enforceAt: new Date(1000),
                    createdAt: new Date(100),
                })
                const version =
                    h.raceKind === 'future-update-toctou-lt' || h.raceKind === 'future-update-toctou-eq'
                        ? 'v-fut-toctou'
                        : 'v-fut-null'
                await publishConsentRelease(
                    customDb,
                    docSet,
                    {},
                    { document: 'terms', version, revision: 'r1', effectiveAt: new Date(8000) },
                    now,
                )
                updateMode =
                    h.raceKind === 'future-update-null'
                        ? 'null'
                        : h.raceKind === 'future-update-null-matched'
                          ? 'matched'
                          : h.raceKind === 'future-update-null-deleted'
                            ? 'deleted'
                            : h.raceKind === 'future-update-toctou-lt'
                              ? 'toctou-lt'
                              : 'toctou-eq'
                res = await settledDetailed(async () => {
                    const out = await publishConsentRelease(
                        customDb,
                        docSet,
                        {},
                        { document: 'terms', version, revision: 'r2', effectiveAt: new Date(8000) },
                        now,
                    )
                    return { created: out.created, updated: out.updated, revision: out.release.revision }
                })
                let outRes: Record<string, unknown> = { ...res }
                if (h.raceKind === 'future-update-toctou-lt' || h.raceKind === 'future-update-toctou-eq') {
                    const stored = db.snapshot('consentRelease').find((r) => r.version === version) as
                        | { revision?: unknown }
                        | undefined
                    outRes = { ...outRes, preservedRevision: stored?.revision ?? null }
                }
                res = outRes as typeof res
            } else {
                const errMap: Record<
                    Exclude<
                        UniqueRaceKind,
                        | 'future-update-null'
                        | 'future-update-null-matched'
                        | 'future-update-null-deleted'
                        | 'future-update-toctou-lt'
                        | 'future-update-toctou-eq'
                    >,
                    { err: unknown; seed: boolean }
                > = {
                    'code-non-error': {
                        err: { code: 'SQLITE_CONSTRAINT_UNIQUE', message: 'plain constraint fail' },
                        seed: true,
                    },
                    errcode: { err: { errcode: '23505' }, seed: true },
                    errno: { err: { errno: 1062 }, seed: true },
                    'msg-error': { err: new Error('Duplicate key violation'), seed: true },
                    depth4: {
                        err: new Error('w0', {
                            cause: new Error('w1', { cause: { cause: { cause: { code: 'P2002' } } } }),
                        }),
                        seed: true,
                    },
                    depth5: { err: raceDepth5Err, seed: true },
                    'raw-string': { err: 'raw-str-err', seed: true },
                    'plain-dup-msg': { err: { message: 'duplicate' }, seed: true },
                    'missing-race-row': { err: { code: '23505' }, seed: false },
                }
                const spec = errMap[h.raceKind]
                res = await settledDetailed(async () => {
                    nextRaceErr = spec.err
                    preinsertRaced = spec.seed
                    const pub = await publishConsentRelease(
                        customDb,
                        docSet,
                        {},
                        { document: 'terms', version: `v-${h.raceKind}`, effectiveAt: new Date(1000) },
                        now,
                    )
                    return { created: pub.created, updated: pub.updated }
                })
            }
            observe('boundary', {
                res,
                isNullFalse: await settledDetailed(() => isUniqueConstraintError(null)),
                isStrFalse: await settledDetailed(() => isUniqueConstraintError('str')),
                isDepth5False: await settledDetailed(() => isUniqueConstraintError(raceDepth5Err)),
                isCodeTrue: await settledDetailed(() => isUniqueConstraintError({ code: 'SQLITE_CONSTRAINT_UNIQUE' })),
            })
            return
        }

        if (h.op === 'custom-field-match') {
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
                if (h.kind === 'future-update-persisted') {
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
                    observe('boundary', {
                        created: futUpd.created,
                        updated: futUpd.updated,
                        revision: relRead.revision,
                        revisions: relRead.revisions,
                        effectiveAtMs: relRead.effectiveAt.getTime(),
                        enforceAtMs: relRead.enforceAt.getTime(),
                        note: Reflect.get(relRead, 'note'),
                    })
                    return
                }
                if (h.kind === 'canonical-serialized-match') {
                    const canonFields: ConsentFields = {
                        publishedAt: { type: 'date', required: false },
                        tags: { type: 'string[]', required: false },
                        scores: { type: 'number[]', required: false },
                        meta: { type: 'json', required: false },
                        note: {
                            type: 'string',
                            required: false,
                            transform: {
                                input: (v) => `enc:${typeof v === 'string' ? v : ''}`,
                                output: (v) => (typeof v === 'string' && v.startsWith('enc:') ? v.slice(4) : v),
                            },
                        },
                        optNull: { type: 'string', required: false },
                    }
                    const canonDb = createMemoryDb({ enforceReleaseUnique: true })
                    canonDb.seedRow('consentRelease', {
                        id: 'can-1',
                        document: 'terms',
                        version: 'v-canonical',
                        revision: null,
                        revisions: null,
                        effectiveAt: new Date(1000),
                        enforceAt: new Date(1000),
                        createdAt: new Date(100),
                        publishedAt: '2026-01-01T00:00:00.000Z',
                        tags: '["a","b"]',
                        scores: '[1,2]',
                        meta: '{"k":1}',
                        note: 'enc:secret',
                        optNull: undefined,
                    })
                    canonDb.seedRow('consentRelease', {
                        id: 'can-2',
                        document: 'terms',
                        version: 'v-canonical-json',
                        revision: null,
                        revisions: null,
                        effectiveAt: new Date(1000),
                        enforceAt: new Date(1000),
                        createdAt: new Date(100),
                        meta: '{not-valid-json',
                    })
                    const matched = await publishConsentRelease(
                        canonDb.adapter,
                        docSet,
                        canonFields,
                        {
                            document: 'terms',
                            version: 'v-canonical',
                            effectiveAt: new Date(1000),
                            fields: {
                                publishedAt: new Date('2026-01-01T00:00:00.000Z'),
                                tags: ['a', 'b'],
                                scores: [1, 2],
                                meta: { k: 1 },
                                note: 'secret',
                                optNull: null,
                            },
                        },
                        now,
                    )
                    canonDb.seedRow('consentRelease', {
                        id: 'can-3',
                        document: 'terms',
                        version: 'v-canonical-bad-date',
                        revision: null,
                        revisions: null,
                        effectiveAt: new Date(1000),
                        enforceAt: new Date(1000),
                        createdAt: new Date(100),
                        publishedAt: 'not-a-date',
                    })
                    canonDb.seedRow('consentRelease', {
                        id: 'can-4',
                        document: 'terms',
                        version: 'v-canonical-str-num',
                        revision: null,
                        revisions: null,
                        effectiveAt: new Date(1000),
                        enforceAt: new Date(1000),
                        createdAt: new Date(100),
                        numStr: 123,
                    })
                    const badDateOutcome = await settledDetailed(async () => {
                        const out = await publishConsentRelease(
                            canonDb.adapter,
                            docSet,
                            { publishedAt: { type: 'date', required: false } },
                            {
                                document: 'terms',
                                version: 'v-canonical-bad-date',
                                effectiveAt: new Date(1000),
                            },
                            now,
                        )
                        return { created: out.created, updated: out.updated }
                    })
                    const badJsonOutcome = await settledDetailed(async () => {
                        const out = await publishConsentRelease(
                            canonDb.adapter,
                            docSet,
                            { meta: { type: 'json', required: false } },
                            {
                                document: 'terms',
                                version: 'v-canonical-json',
                                effectiveAt: new Date(1000),
                            },
                            now,
                        )
                        return { created: out.created, updated: out.updated }
                    })
                    const badStrNumOutcome = await settledDetailed(async () => {
                        const out = await publishConsentRelease(
                            canonDb.adapter,
                            docSet,
                            { numStr: { type: 'string', required: false } },
                            {
                                document: 'terms',
                                version: 'v-canonical-str-num',
                                effectiveAt: new Date(1000),
                                fields: { numStr: '123' },
                            },
                            now,
                        )
                        return { created: out.created, updated: out.updated }
                    })
                    observe('boundary', {
                        matched: { created: matched.created, updated: matched.updated },
                        badDateOutcome,
                        badJsonOutcome,
                        badStrNumOutcome,
                    })
                    return
                }
                if (h.kind === 'seeded-null-undef') {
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
                        listNullRevs: seededListed.releases[1]!.revisions,
                        listNullEnforceMs: seededListed.releases[1]!.enforceAt.getTime(),
                        listUndefEnforceRevs: seededListed.releases[0]!.revisions,
                        listUndefEnforceMs: seededListed.releases[0]!.enforceAt.getTime(),
                        idempotentUndefEnforce: { created: idemUndef.created, updated: idemUndef.updated },
                        resolveNullRevs: resolvedNull.active!.revisions,
                        resolveNullEnforceMs: resolvedNull.active!.enforceAt.getTime(),
                        resolveObjRevs: resolvedSeeded.active!.revisions,
                        resolveObjEnforceMs: resolvedSeeded.active!.enforceAt.getTime(),
                    })
                    return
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
                if (h.kind === 'create-and-idempotent') {
                    observe('boundary', {
                        createdFields,
                        republishIdempotent: await repub({
                            note: 'n1',
                            count: 1,
                            flag: true,
                            publishedAt: new Date(2000),
                            tags: ['a', 'b'],
                            meta: { k: 1, nil: null, nested: { arr: [1, 2] }, obj: { p: 1 } },
                            managedBy: 'server-op',
                        }),
                    })
                    return
                }
                const mutFieldsMap: Record<
                    Exclude<
                        FieldMatchKind,
                        | 'create-and-idempotent'
                        | 'future-update-persisted'
                        | 'canonical-serialized-match'
                        | 'seeded-null-undef'
                    >,
                    Record<string, unknown>
                > = {
                    'diff-note': { ...baseFields, note: 'n2' },
                    'diff-date': { ...baseFields, publishedAt: new Date(3000) },
                    'diff-omitted-date': {
                        note: 'n1',
                        count: 1,
                        flag: true,
                        tags: ['a', 'b'],
                        meta: baseFields.meta,
                        managedBy: 'server-op',
                    },
                    'diff-arr-len': { ...baseFields, tags: ['a'] },
                    'diff-arr-elem': { ...baseFields, tags: ['a', 'c'] },
                    'diff-null-vs-obj': {
                        ...baseFields,
                        meta: { k: 1, nil: { x: 1 }, nested: { arr: [1, 2] }, obj: { p: 1 } },
                    },
                    'diff-obj-vs-null': {
                        ...baseFields,
                        meta: { k: 1, nil: null, nested: { arr: [1, 2] }, obj: null },
                    },
                    'diff-arr-vs-obj': {
                        ...baseFields,
                        meta: { k: 1, nil: null, nested: { arr: { '0': 1, '1': 2, length: 2 } }, obj: { p: 1 } },
                    },
                    'diff-obj-vs-arr': {
                        ...baseFields,
                        meta: { k: 1, nil: null, nested: { arr: [1, 2] }, obj: [1] },
                    },
                    'diff-obj-vs-prim': {
                        ...baseFields,
                        meta: { k: 1, nil: null, nested: { arr: [1, 2] }, obj: 5 },
                    },
                    'diff-key-count': {
                        ...baseFields,
                        meta: { k: 1, nil: null, nested: { arr: [1, 2] } },
                    },
                    'diff-missing-own-key': {
                        ...baseFields,
                        meta: { k: 1, nil: null, nested: { arr: [1, 2] }, other: { p: 1 } },
                    },
                    'diff-nested-val': {
                        ...baseFields,
                        meta: { k: 1, nil: null, nested: { arr: [1, 2] }, obj: { p: 2 } },
                    },
                }
                observe('boundary', { republishOutcome: await repub(mutFieldsMap[h.kind]) })
            } catch (error) {
                observe('boundary', { unexpectedError: errorClass(error) })
            }
            return
        }

        // op === 'pagination-and-batches'
        try {
            const dbPage = createMemoryDb()
            const seedTerm = (targetDb: typeof dbPage, id: string, effMs: number, doc = 'terms') =>
                targetDb.seedRow('consentRelease', {
                    id,
                    document: doc,
                    version: id,
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(effMs),
                    enforceAt: new Date(effMs),
                    createdAt: new Date(100),
                })

            if (h.checkKind === 'utf8-serial-cmp') {
                const dbCmp = createMemoryDb()
                const ids = h.serial
                    ? ['2', '10', '12', 'a', 'b']
                    : ['10', 'a', '\uE000', '2', 'ab', '\u{1F600}', '\u{1F601}']
                for (const id of ids) seedTerm(dbCmp, id, 6000)
                const allPage = await listConsentReleases(dbCmp.adapter, {}, { document: 'terms', limit: 10 }, h.serial)
                const tiedCursor = await listConsentReleases(
                    dbCmp.adapter,
                    {},
                    { document: 'terms', limit: 2, cursor: encodeCursor(new Date(6000), h.serial ? 'a' : 'ab') },
                    h.serial,
                )
                observe('boundary', {
                    orderedIds: allPage.releases.map((r) => r.id),
                    tiedCursorIds: tiedCursor.releases.map((r) => r.id),
                    tiedCursorHasMore: tiedCursor.hasMore,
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
                })
                return
            }

            if (h.checkKind === 'keyset-pages') {
                seedTerm(dbPage, 'priv-top', 9999, 'privacy')
                for (const [id, ms] of [
                    ['t1', 6000],
                    ['t3', 6000],
                    ['t5', 6000],
                    ['t2', 6000],
                    ['t4', 6000],
                    ['m1', 3000],
                    ['n1', 4000],
                    ['b1', 2000],
                    ['n2', 4000],
                    ['b3', 2000],
                    ['b2', 2000],
                    ['old', 1000],
                ] as const) {
                    seedTerm(dbPage, id, ms)
                }
                let allPageFetchesSpecifiedLimit = true
                const pageAuditDb: DBAdapter = {
                    ...dbPage.adapter,
                    findMany: (async (params) => {
                        if (params.limit === undefined) allPageFetchesSpecifiedLimit = false
                        const rows = await dbPage.adapter.findMany(params)
                        if (params.sortBy && params.sortBy.direction !== 'desc') return rows.toReversed()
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
                observe('boundary', {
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
                    tiedOnlyNoOlderIds: tiedOnlyNoOlder.releases.map((r) => r.id),
                    tiedOnlyNoOlderHasMore: tiedOnlyNoOlder.hasMore,
                    tiedOnlyNoOlderNextCursor: tiedOnlyNoOlder.nextCursor,
                    strictlyNewerUnsortedIds: unsortedPage.rows.map((r) => r.id),
                })
                return
            }

            if (h.checkKind === 'bad-cursors') {
                const eqBase64Cursor = Buffer.from(JSON.stringify(['2026-01-01T00:00:00.000Z', 'x'])).toString('base64')
                const badBase64WithEq = await settledDetailed(async () => ({
                    ids: (
                        await listConsentReleases(dbPage.adapter, {}, { cursor: eqBase64Cursor }, false)
                    ).releases.map((r) => r.id),
                }))
                const badNonJsonCursor = await settledDetailed(async () => ({
                    ids: (await listConsentReleases(dbPage.adapter, {}, { cursor: 'YWJjZA' }, false)).releases.map(
                        (r) => r.id,
                    ),
                }))
                observe('boundary', { badBase64WithEq, badNonJsonCursor })
                return
            }

            if (h.checkKind === 'multi-page-500-and-stops') {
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

                observe('boundary', {
                    privacyExcluded: !multiMap.has('privacy'),
                    totalRows: multiMap.get('terms')!.totalRows,
                    activeVersion: multiMap.get('terms')!.active!.version,
                    calls,
                    usedCursorGt,
                    sawSortAsc,
                    sawLimit500,
                    emptyTailStopCalls: emptyTailCalls,
                    sameCursorStopCalls: sameCursorCalls,
                    pageCapCalls: capCalls,
                })
                return
            }

            if (h.checkKind === 'corrupt-db-rows') {
                const probeRow = (row: Record<string, unknown>) =>
                    settledDetailed(async () => {
                        const badDb = createMemoryDb()
                        badDb.seedRow('consentRelease', row)
                        const res = await resolveReleasesFromDb(badDb.adapter, ['terms'], now)
                        const active = res.get('terms')?.active
                        return { version: active?.version ?? null, revision: active?.revision ?? null }
                    })
                const baseValidRow = {
                    id: 'bad-1',
                    document: 'terms',
                    version: 'v1',
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(3000),
                    enforceAt: new Date(3000),
                    createdAt: new Date(100),
                }
                const okBoundaries = await settledDetailed(async () => {
                    const okDb = createMemoryDb()
                    okDb.seedRow('consentRelease', {
                        id: 'ok-1',
                        document: 'terms',
                        version: 'v'.repeat(128),
                        revision: 'r'.repeat(512),
                        revisions: null,
                        effectiveAt: new Date(3000),
                        enforceAt: new Date(3000),
                        createdAt: new Date(100),
                    })
                    okDb.seedRow('consentRelease', {
                        id: 'ok-2',
                        document: 'terms',
                        version: 'v-undef-rev',
                        revisions: null,
                        effectiveAt: new Date(8000),
                        enforceAt: new Date(8000),
                        createdAt: new Date(100),
                    })
                    const map = await resolveReleasesFromDb(okDb.adapter, ['terms'], now)
                    const entry = map.get('terms')!
                    return {
                        verLen: entry.active!.version.length,
                        revLen: entry.active!.revision!.length,
                        enfEqEff: entry.active!.enforceAt.getTime() === entry.active!.effectiveAt.getTime(),
                        undefRevisionIsNull: entry.upcoming!.revision === null,
                    }
                })
                observe('boundary', {
                    emptyVersion: await probeRow({ ...baseValidRow, version: '' }),
                    version129: await probeRow({ ...baseValidRow, version: 'v'.repeat(129) }),
                    nonStrVersion: await probeRow({ ...baseValidRow, version: 123 }),
                    emptyRevision: await probeRow({ ...baseValidRow, revision: '' }),
                    revision513: await probeRow({ ...baseValidRow, revision: 'r'.repeat(513) }),
                    nonStrRevision: await probeRow({ ...baseValidRow, revision: 123 }),
                    bothRevRevs: await probeRow({ ...baseValidRow, revision: 'r1', revisions: { en: 'r1' } }),
                    badRevsJson: await probeRow({ ...baseValidRow, revisions: '{not-json' }),
                    enfBeforeEff: await probeRow({
                        ...baseValidRow,
                        effectiveAt: new Date(5000),
                        enforceAt: new Date(4999),
                    }),
                    badEffDate: await probeRow({ ...baseValidRow, effectiveAt: 'not-a-date' }),
                    badCreatedAt: await probeRow({ ...baseValidRow, createdAt: 'not-a-date' }),
                    okBoundaries,
                })
                return
            }

            const makeTieDb = (rows: Record<string, unknown>[], serial?: boolean) => {
                const dbTie = createMemoryDb()
                for (const row of rows) dbTie.seedRow('consentRelease', row)
                return serial === undefined
                    ? resolveReleasesFromDb(dbTie.adapter, ['terms'], now)
                    : resolveReleasesFromDb(dbTie.adapter, ['terms'], now, serial)
            }
            const serialTieRows = [
                {
                    id: '10',
                    document: 'terms',
                    version: 'v10',
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(3000),
                    createdAt: new Date(200),
                },
                {
                    id: '9',
                    document: 'terms',
                    version: 'v9',
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(3000),
                    createdAt: new Date(200),
                },
                {
                    id: '9',
                    document: 'terms',
                    version: 'u9',
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(8000),
                    createdAt: new Date(200),
                },
                {
                    id: '10',
                    document: 'terms',
                    version: 'u10',
                    revision: null,
                    revisions: null,
                    effectiveAt: new Date(8000),
                    createdAt: new Date(200),
                },
            ]
            const serialTieMap = await makeTieDb(serialTieRows, true)
            const utf8TieMap = await makeTieDb(serialTieRows)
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
                tieOrderActiveId: tieIdMap.get('terms')!.active!.version,
                tieOrderUpcomingId: tieIdMap.get('terms')!.upcoming!.version,
                effOrderActiveVersion: effActMap.get('terms')!.active!.version,
                crOrderActiveVersion: crActMap.get('terms')!.active!.version,
                effOrderUpcomingVersion: effActMap.get('terms')!.upcoming!.version,
                crOrderUpcomingVersion: crActMap.get('terms')!.upcoming!.version,
                serialActiveIdVersion: serialTieMap.get('terms')!.active!.version,
                utf8ActiveIdVersion: utf8TieMap.get('terms')!.active!.version,
                serialUpcomingIdVersion: serialTieMap.get('terms')!.upcoming!.version,
                utf8UpcomingIdVersion: utf8TieMap.get('terms')!.upcoming!.version,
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
            history: { constructed: 'unique-race-depth5' },
            corrupt: (trace) =>
                replaceAt(trace, 'boundary', (v) => ({
                    ...(v as Record<string, unknown>),
                    res: { returned: { created: false, updated: false } },
                })),
        },
        {
            name: 'serial ID 10 sorted lexicographically before 2',
            law: 'releases/boundaries-and-pagination',
            history: { constructed: 'pagination-serial-desc' },
            corrupt: (trace) =>
                replaceAt(trace, 'boundary', (v) => ({
                    ...(v as Record<string, unknown>),
                    orderedIds: ['b', 'a', '2', '12', '10'],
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

const cacheHistoryArb: Arbitrary<CacheHistory> = fc.record({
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
            allowLegacy: false,
            applicable: true,
            revision: null,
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
            allowLegacy: true,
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

    const cache = new Map<string, { valueVer: string; lkgVer: string; expiresAt: number }>()
    let loaderCalls = 0

    for (let i = 0; i < h.calls.length; i++) {
        const call = h.calls[i]!
        const existing = cache.get(call.bucket)
        if (existing && call.nowMs < existing.expiresAt) {
            cache.delete(call.bucket)
            cache.set(call.bucket, existing)
            out.push([`call[${i}]`, { returned: { docs: modelCacheCallDocs(existing.valueVer, call.bucket) } }])
            continue
        }

        loaderCalls++
        if (call.resolveState === 'ok') {
            const ver = `v-${call.bucket}-${loaderCalls}`
            if (cache.has(call.bucket)) {
                cache.delete(call.bucket)
            } else if (cache.size >= h.maxEntries) {
                for (const oldest of cache.keys()) {
                    cache.delete(oldest)
                    break
                }
            }
            cache.set(call.bucket, {
                lkgVer: ver,
                valueVer: ver,
                expiresAt: call.nowMs + h.ttlMs,
            })
            out.push([`call[${i}]`, { returned: { docs: modelCacheCallDocs(ver, call.bucket) } }])
        } else if (h.staleIfError && existing) {
            out.push([`call[${i}]`, { returned: { docs: modelCacheCallDocs(existing.lkgVer, call.bucket) } }])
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
            {
                name: 'failed-unknown-key-no-evict',
                enters: [
                    'bucket-isolation',
                    'ttl-exact-expiry-miss',
                    'stale-if-error-hit',
                    'lru-eviction',
                    'fail-closed-503',
                ],
                build: () => ({
                    contextThrows: false,
                    staleIfError: true,
                    ttlMs: 100,
                    maxEntries: 1,
                    calls: [
                        { bucket: 'EU', nowMs: 1000, resolveState: 'ok' },
                        { bucket: 'JP', nowMs: 1050, resolveState: 'fail' },
                        { bucket: 'EU', nowMs: 1100, resolveState: 'fail' },
                        { bucket: 'US', nowMs: 1100, resolveState: 'ok' },
                        { bucket: 'EU', nowMs: 2500, resolveState: 'fail' },
                    ],
                }),
            },
            {
                name: 'refresh-existing-at-capacity-no-evict',
                enters: [
                    'bucket-isolation',
                    'ttl-exact-expiry-miss',
                    'cache-hit-same-bucket',
                    'lru-recency-touch',
                    'lru-eviction',
                ],
                build: () => ({
                    contextThrows: false,
                    staleIfError: false,
                    ttlMs: 100,
                    maxEntries: 2,
                    calls: [
                        { bucket: 'EU', nowMs: 1000, resolveState: 'ok' },
                        { bucket: 'US', nowMs: 1050, resolveState: 'ok' },
                        { bucket: 'EU', nowMs: 1100, resolveState: 'ok' },
                        { bucket: 'US', nowMs: 1100, resolveState: 'fail' },
                        { bucket: 'JP', nowMs: 1100, resolveState: 'ok' },
                        { bucket: 'US', nowMs: 1100, resolveState: 'fail' },
                    ],
                }),
            },
            {
                name: 'refresh-existing-promotes-mru',
                enters: [
                    'bucket-isolation',
                    'ttl-exact-expiry-miss',
                    'cache-hit-same-bucket',
                    'lru-recency-touch',
                    'lru-eviction',
                    'fail-closed-503',
                ],
                build: () => ({
                    contextThrows: false,
                    staleIfError: false,
                    ttlMs: 100,
                    maxEntries: 2,
                    calls: [
                        { bucket: 'EU', nowMs: 1000, resolveState: 'ok' },
                        { bucket: 'US', nowMs: 1050, resolveState: 'ok' },
                        { bucket: 'EU', nowMs: 1100, resolveState: 'ok' },
                        { bucket: 'JP', nowMs: 1100, resolveState: 'ok' },
                        { bucket: 'EU', nowMs: 1100, resolveState: 'fail' },
                        { bucket: 'US', nowMs: 1100, resolveState: 'fail' },
                    ],
                }),
            },
            {
                name: 'refresh-newest-at-capacity-keeps-oldest-lkg',
                enters: ['bucket-isolation', 'stale-if-error-hit'],
                build: () => ({
                    contextThrows: false,
                    staleIfError: true,
                    ttlMs: 100,
                    maxEntries: 2,
                    calls: [
                        { bucket: 'US', nowMs: 1000, resolveState: 'ok' },
                        { bucket: 'EU', nowMs: 1050, resolveState: 'ok' },
                        { bucket: 'EU', nowMs: 2500, resolveState: 'ok' },
                        { bucket: 'US', nowMs: 2500, resolveState: 'fail' },
                    ],
                }),
            },
        ],
    },
    reached: (h) => {
        const states = new Set<string>()
        if (h.contextThrows) states.add('context-unavailable')
        const cache = new Map<string, { lkg: boolean; expiresAt: number }>()
        const seenBuckets = new Set<string>()
        for (const call of h.calls) {
            seenBuckets.add(call.bucket)
            if (call.resolveState === 'invalid-date' || call.resolveState === 'both-rev') {
                states.add('invalid-resolve-rejected')
            }
            const existing = cache.get(call.bucket)
            if (existing) {
                if (call.nowMs === existing.expiresAt) states.add('ttl-exact-expiry-miss')
                if (call.nowMs < existing.expiresAt) {
                    cache.delete(call.bucket)
                    cache.set(call.bucket, existing)
                    states.add('cache-hit-same-bucket')
                    if (cache.size === h.maxEntries && h.maxEntries >= 2) states.add('lru-recency-touch')
                    continue
                }
            }
            if (call.resolveState === 'ok') {
                if (cache.has(call.bucket)) {
                    cache.delete(call.bucket)
                } else if (cache.size >= h.maxEntries) {
                    states.add('lru-eviction')
                    for (const oldest of cache.keys()) {
                        cache.delete(oldest)
                        break
                    }
                }
                cache.set(call.bucket, { lkg: true, expiresAt: call.nowMs + h.ttlMs })
            } else if (h.staleIfError && existing?.lkg) {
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
                allowLegacy: false,
                revision: null,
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
                allowLegacy: true,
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

        vi.useFakeTimers({ toFake: ['Date'] })
        try {
            for (let i = 0; i < h.calls.length; i++) {
                const call = h.calls[i]!
                currentState = call.resolveState
                vi.setSystemTime(new Date(call.nowMs))
                const res = await settledDetailed(async () => {
                    const evaluated = await resolveDocuments({
                        adapter: db.adapter,
                        context: { bucket: call.bucket },
                        headers: new Headers(),
                        now: new Date('2099-01-01T00:00:00.000Z'),
                    })
                    return {
                        docs: evaluated.map(serializeEvaluatedDoc),
                    }
                })
                observe(`call[${i}]`, res)
            }
        } finally {
            vi.useRealTimers()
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

type UserContextMode = 'undefined' | 'api-error' | 'generic-error'
type CacheBoundaryMode =
    | 'no-resolve'
    | 'uncached'
    | 'keyed-and-nokey'
    | 'ttl-zero'
    | 'singleflight'
    | 'post-merge-no-poison'
type RawEntryCase =
    | 'raw-undef'
    | 'raw-null'
    | 'raw-non-obj'
    | 'unknown-plus-terms'
    | 'entry-non-obj'
    | 'ver-non-str'
    | 'ver-empty'
    | 'ver-128-ok'
    | 'ver-129-fail'
    | 'both-rev-revs'
    | 'null-rev-with-revs'
    | 'rev-with-null-revs'
    | 'rev-non-str'
    | 'rev-empty'
    | 'rev-512-ok'
    | 'rev-513-fail'
    | 'revs-bad-map'
    | 'eff-invalid'
    | 'enf-invalid'
    | 'enf-before-eff'
    | 'enf-eq-eff'
    | 'null-eff-with-enf'
    | 'eff-with-null-enf'
    | 'path-non-str'
    | 'path-no-slash'
    | 'path-protocol-relative'
    | 'scopes-non-arr'
    | 'scopes-non-str'
    | 'scopes-empty-str'
type UpcomingCase =
    | 'null-clear'
    | 'full-valid'
    | 'default-enforce-map'
    | 'non-obj'
    | 'non-plain-date'
    | 'ver-array'
    | 'ver-num'
    | 'ver-empty'
    | 'ver-128-ok'
    | 'ver-129-fail'
    | 'bad-eff'
    | 'bad-enf'
    | 'enf-before-eff'
    | 'enf-eq-eff'
    | 'rev-num'
    | 'rev-empty'
    | 'rev-512-ok'
    | 'rev-513-fail'
    | 'both-rev-revs'
    | 'empty-revs'
type MergeOverrideVariant =
    | 'minimal-override'
    | 'clear-nulls'
    | 'switch-rev-to-revs'
    | 'switch-revs-to-rev'
    | 'version-change-clears-revs'
    | 'null-rev-keeps-revs'
    | 'eff-only'
    | 'eff-and-enf'
    | 'req-false-auto-rev'
    | 'req-false-explicit-rev'
    | 'req-true-explicit-revocable'
    | 'req-false-explicit-non-revocable'
    | 'req-true-explicit-revocable-overridden'
    | 'rev-only'
    | 'scopes-path'
    | 'enf-before-base-eff'
    | 'enf-eq-base-eff'
    | 'preserve-base-revs'
    | 'null-revs-keeps-rev'

type ContextBoundaryHistory =
    | {
          readonly op: 'user-context'
          readonly mode: UserContextMode
      }
    | {
          readonly op: 'cache-mode'
          readonly mode: CacheBoundaryMode
      }
    | {
          readonly op: 'raw-entry'
          readonly rawCase: RawEntryCase
      }
    | {
          readonly op: 'upcoming'
          readonly upCase: UpcomingCase
      }
    | {
          readonly op: 'override-merge'
          readonly variant: MergeOverrideVariant
      }
    | {
          readonly op: 'db-and-when'
          readonly mode:
              | 'when-api-err'
              | 'when-generic-err'
              | 'db-active-fut'
              | 'db-fut-only'
              | 'db-with-override'
              | 'db-clear-upcoming'
              | 'db-serial-tie'
              | 'unconfigured-503'
      }

const CONTEXT_BOUNDARY_STATES = [
    'user-context-boundary',
    'cache-uncached',
    'cache-keyed',
    'ttl-zero-clone',
    'singleflight-clone',
    'cache-post-merge',
    'raw-entry-valid',
    'raw-entry-rejected',
    'upcoming-valid',
    'upcoming-rejected',
    'override-merged',
    'when-error',
    'db-merged',
    'unconfigured-503',
] as const

type ContextBoundaryState = (typeof CONTEXT_BOUNDARY_STATES)[number]

const RAW_ENTRY_CASES: readonly RawEntryCase[] = [
    'raw-undef',
    'raw-null',
    'raw-non-obj',
    'unknown-plus-terms',
    'entry-non-obj',
    'ver-non-str',
    'ver-empty',
    'ver-128-ok',
    'ver-129-fail',
    'both-rev-revs',
    'null-rev-with-revs',
    'rev-with-null-revs',
    'rev-non-str',
    'rev-empty',
    'rev-512-ok',
    'rev-513-fail',
    'revs-bad-map',
    'eff-invalid',
    'enf-invalid',
    'enf-before-eff',
    'enf-eq-eff',
    'null-eff-with-enf',
    'eff-with-null-enf',
    'path-non-str',
    'path-no-slash',
    'path-protocol-relative',
    'scopes-non-arr',
    'scopes-non-str',
    'scopes-empty-str',
]

const UPCOMING_CASES: readonly UpcomingCase[] = [
    'null-clear',
    'full-valid',
    'default-enforce-map',
    'non-obj',
    'non-plain-date',
    'ver-array',
    'ver-num',
    'ver-empty',
    'ver-128-ok',
    'ver-129-fail',
    'bad-eff',
    'bad-enf',
    'enf-before-eff',
    'enf-eq-eff',
    'rev-num',
    'rev-empty',
    'rev-512-ok',
    'rev-513-fail',
    'both-rev-revs',
    'empty-revs',
]

const MERGE_VARIANTS: readonly MergeOverrideVariant[] = [
    'minimal-override',
    'clear-nulls',
    'switch-rev-to-revs',
    'switch-revs-to-rev',
    'version-change-clears-revs',
    'null-rev-keeps-revs',
    'eff-only',
    'eff-and-enf',
    'req-false-auto-rev',
    'req-false-explicit-rev',
    'req-true-explicit-revocable',
    'req-false-explicit-non-revocable',
    'req-true-explicit-revocable-overridden',
    'rev-only',
    'scopes-path',
    'enf-before-base-eff',
    'enf-eq-base-eff',
    'preserve-base-revs',
    'null-revs-keeps-rev',
]

const contextBoundaryArb: Arbitrary<ContextBoundaryHistory> = weighted(
    [
        2,
        fc.record({
            op: fc.constant('user-context' as const),
            mode: fc.constantFrom<UserContextMode>('undefined', 'api-error', 'generic-error'),
        }),
    ],
    [
        3,
        fc.record({
            op: fc.constant('cache-mode' as const),
            mode: fc.constantFrom<CacheBoundaryMode>(
                'no-resolve',
                'uncached',
                'keyed-and-nokey',
                'ttl-zero',
                'singleflight',
                'post-merge-no-poison',
            ),
        }),
    ],
    [
        4,
        fc.record({
            op: fc.constant('raw-entry' as const),
            rawCase: fc.constantFrom<RawEntryCase>(...RAW_ENTRY_CASES),
        }),
    ],
    [
        3,
        fc.record({
            op: fc.constant('upcoming' as const),
            upCase: fc.constantFrom<UpcomingCase>(...UPCOMING_CASES),
        }),
    ],
    [
        4,
        fc.record({
            op: fc.constant('override-merge' as const),
            variant: fc.constantFrom<MergeOverrideVariant>(...MERGE_VARIANTS),
        }),
    ],
    [
        3,
        fc.record({
            op: fc.constant('db-and-when' as const),
            mode: fc.constantFrom<Extract<ContextBoundaryHistory, { op: 'db-and-when' }>['mode']>(
                'when-api-err',
                'when-generic-err',
                'db-active-fut',
                'db-fut-only',
                'db-with-override',
                'db-clear-upcoming',
                'db-serial-tie',
                'unconfigured-503',
            ),
        }),
    ],
)

function modelUserContextBoundary(mode: UserContextMode): unknown {
    if (mode === 'undefined') return { returned: undefined }
    if (mode === 'api-error') {
        return { threw: 'APIError', statusCode: 403, code: 'CTX_CUSTOM', message: 'custom forbidden' }
    }
    return {
        threw: 'APIError',
        statusCode: 503,
        code: 'CONSENT_CONTEXT_UNAVAILABLE',
        message: 'Failed to resolve consent context',
    }
}

function modelCacheMode(mode: CacheBoundaryMode): Record<string, unknown> {
    if (mode === 'no-resolve') {
        return {
            noResolveFn: {
                returned: {
                    docs: [
                        {
                            id: 'terms',
                            version: '1.0',
                            required: true,
                            revocable: false,
                            allowLegacy: false,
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
        }
    }
    if (mode === 'uncached') {
        return {
            uncachedOk: { returned: '1.1' },
            uncachedSawDocs: ['terms'],
            uncachedCallerHeadersClean: true,
            uncachedApiErr: { threw: 'APIError', statusCode: 400, code: 'CUSTOM_ERR', message: 'custom resolve err' },
            uncachedGenericErr: failSource503('Failed to resolve consent document definitions'),
        }
    }
    if (mode === 'keyed-and-nokey') {
        return {
            noKeyCacheFirst: 'v-default-1',
            noKeyCacheSecond: 'v-default-1',
            noKeyLoaderCalls: 1,
            keyHeaderA: 'v-bA-1',
            keyHeaderB: 'v-bB-2',
            keyCallerHeadersClean: true,
            keyApiErr: { threw: 'APIError', statusCode: 400, code: 'KEY_API', message: 'bad key api' },
            keyGenericErr: {
                threw: 'APIError',
                statusCode: 503,
                code: 'CONSENT_CONTEXT_UNAVAILABLE',
                message: 'Failed to compute consent resolveCache key',
            },
        }
    }
    if (mode === 'ttl-zero') {
        return {
            ttlZeroFirstVer: 'v1',
            ttlZeroBackdatedVer: 'v2',
            ttlZeroLoaderCalls: 3,
            ttlZeroLkgRevisionsIntact: { en: 'r2' },
            ttlZeroLkgScopesIntact: ['s2'],
            ttlZeroLkgUpcomingVerIntact: 'u2',
        }
    }
    if (mode === 'post-merge-no-poison') {
        const mergeErr = failSource503('Resolved enforceAt precedes effectiveAt for document "terms"')
        return {
            staleLkgFirst: { returned: 'v1-ok' },
            staleLkgAfterBadMerge: { returned: 'v1-ok' },
            staleLkgAfterErr: { returned: 'v1-ok' },
            noStaleBadMerge: mergeErr,
            noStaleRetryGood: { returned: 'v2-ok' },
            dbReleaseBadMerge: mergeErr,
            dbReleaseRetryGood: { returned: 'v3-ok' },
        }
    }
    return {
        sfSameVersion: true,
        sfLoaderCalls: 1,
        sfSecondWaiterRevisionsIntact: { en: 'sf-en' },
        sfSecondWaiterScopesIntact: ['sf-scope'],
        sfSecondWaiterUpcomingIntact: 'sf-up',
        sfCacheHitRevisionsIntact: { en: 'sf-en' },
        sfCacheHitScopesIntact: ['sf-scope'],
        sfCacheHitUpcomingIntact: 'sf-up',
        sfFailedRetryOk: 'sf-retry-2',
    }
}

function modelRawEntry(rawCase: RawEntryCase): unknown {
    if (rawCase === 'raw-undef' || rawCase === 'raw-null') return { returned: '1.0' }
    if (rawCase === 'raw-non-obj') return failSource503('Consent resolve() returned a non-object value')
    if (rawCase === 'unknown-plus-terms') return { returned: '2.0' }
    if (rawCase === 'entry-non-obj') return failSource503('Consent resolve() returned invalid entry for "terms"')
    if (rawCase === 'ver-128-ok') return { returned: { versionLen: 128 } }
    if (rawCase === 'ver-non-str' || rawCase === 'ver-empty' || rawCase === 'ver-129-fail') {
        return failSource503('Consent resolve() returned invalid version for "terms"')
    }
    if (rawCase === 'both-rev-revs') {
        return failSource503('Consent resolve() returned both revision and revisions for "terms"')
    }
    if (rawCase === 'null-rev-with-revs') return { returned: { revision: null, revisions: { en: 'r1' } } }
    if (rawCase === 'rev-with-null-revs') return { returned: { revision: 'r1', revisions: null } }
    if (rawCase === 'rev-512-ok') return { returned: { revisionLen: 512 } }
    if (rawCase === 'rev-non-str' || rawCase === 'rev-empty' || rawCase === 'rev-513-fail') {
        return failSource503('Consent resolve() returned invalid revision for "terms"')
    }
    if (rawCase === 'revs-bad-map') return failSource503('Consent resolve() returned invalid revisions map for "terms"')
    if (rawCase === 'eff-invalid') return failSource503('Consent resolve() returned invalid effectiveAt for "terms"')
    if (rawCase === 'enf-invalid') return failSource503('Consent resolve() returned invalid enforceAt for "terms"')
    if (rawCase === 'enf-before-eff') {
        return failSource503('Consent resolve() returned enforceAt before effectiveAt for "terms"')
    }
    if (rawCase === 'enf-eq-eff') return { returned: { effectiveAtMs: 2000, enforceAtMs: 2000 } }
    if (rawCase === 'null-eff-with-enf') return { returned: { effectiveAtMs: null, enforceAtMs: 1000 } }
    if (rawCase === 'eff-with-null-enf') return { returned: { effectiveAtMs: 1000, enforceAtMs: 1000 } }
    if (rawCase === 'path-non-str' || rawCase === 'path-no-slash' || rawCase === 'path-protocol-relative') {
        return failSource503('Consent resolve() returned invalid path for "terms"')
    }
    return failSource503('Consent resolve() returned invalid scopes for "terms"')
}

function modelUpcomingCase(upCase: UpcomingCase): unknown {
    if (upCase === 'null-clear') return { returned: null }
    if (upCase === 'full-valid') {
        return {
            returned: {
                version: '3.0',
                revision: 'up-rev',
                revisions: null,
                effectiveAtMs: 5000,
                enforceAtMs: 6000,
            },
        }
    }
    if (upCase === 'default-enforce-map') {
        return {
            returned: {
                version: '3.1',
                revision: null,
                revisions: { en: 'up-en' },
                effectiveAtMs: 5000,
                enforceAtMs: 5000,
            },
        }
    }
    if (upCase === 'ver-128-ok') {
        return {
            returned: {
                versionLen: 128,
                revisionLen: null,
                revisions: null,
                effectiveAtMs: 5000,
                enforceAtMs: 5000,
            },
        }
    }
    if (upCase === 'rev-512-ok') {
        return {
            returned: {
                versionLen: 3,
                revisionLen: 512,
                revisions: null,
                effectiveAtMs: 5000,
                enforceAtMs: 5000,
            },
        }
    }
    if (upCase === 'enf-eq-eff') {
        return {
            returned: {
                version: '3.2',
                revision: 'r1',
                revisions: null,
                effectiveAtMs: 5000,
                enforceAtMs: 5000,
            },
        }
    }
    return failSource503('Consent resolve() returned invalid upcoming release for "terms"')
}

function modelOverrideMerge(variant: MergeOverrideVariant): unknown {
    const richBase = {
        id: 'terms',
        version: '1.0',
        required: true,
        revocable: false,
        allowLegacy: false,
        applicable: true,
        revision: 'base-r' as string | null,
        revisions: null as Record<string, string> | null,
        effectiveAtMs: 1000 as number | null,
        enforceAtMs: 2000 as number | null,
        path: '/base' as string | null,
        scopes: ['base'] as string[],
        upcoming: null,
    }
    if (variant === 'minimal-override') return { returned: { ...richBase, version: '1.5', revision: null } }
    if (variant === 'clear-nulls') {
        return {
            returned: {
                ...richBase,
                version: '1.6',
                revision: null,
                revisions: null,
                effectiveAtMs: null,
                enforceAtMs: null,
                path: null,
            },
        }
    }
    if (variant === 'switch-rev-to-revs')
        return { returned: { ...richBase, version: '1.0', revision: null, revisions: { en: 'new-en' } } }
    if (variant === 'switch-revs-to-rev')
        return { returned: { ...richBase, version: '1.0', revision: 'new-r', revisions: null } }
    if (variant === 'version-change-clears-revs')
        return { returned: { ...richBase, version: '1.5', revision: null, revisions: null } }
    if (variant === 'null-rev-keeps-revs')
        return { returned: { ...richBase, version: '1.0', revision: null, revisions: { en: 'base-en' } } }
    if (variant === 'eff-only')
        return { returned: { ...richBase, version: '1.8', revision: null, effectiveAtMs: 3000, enforceAtMs: 3000 } }
    if (variant === 'eff-and-enf')
        return { returned: { ...richBase, version: '1.8', revision: null, effectiveAtMs: 3000, enforceAtMs: 4000 } }
    if (variant === 'req-false-auto-rev')
        return { returned: { ...richBase, version: '1.9', revision: null, required: false, revocable: true } }
    if (variant === 'req-false-explicit-rev')
        return { returned: { ...richBase, version: '1.9', revision: null, required: false, revocable: false } }
    if (variant === 'req-true-explicit-revocable')
        return { returned: { ...richBase, version: '1.0', required: true, revocable: true } }
    if (variant === 'req-false-explicit-non-revocable')
        return { returned: { ...richBase, version: '1.0', required: false, revocable: false } }
    if (variant === 'req-true-explicit-revocable-overridden')
        return { returned: { ...richBase, version: '1.0', required: true, revocable: false } }
    if (variant === 'rev-only')
        return { returned: { ...richBase, version: '1.9', revision: null, required: true, revocable: true } }
    if (variant === 'scopes-path')
        return {
            returned: { ...richBase, version: '1.9', revision: null, path: '/override', scopes: ['s1', 's2'] },
        }
    if (variant === 'enf-before-base-eff') {
        return failSource503('Resolved enforceAt precedes effectiveAt for document "terms"')
    }
    if (variant === 'enf-eq-base-eff') {
        return {
            returned: { ...richBase, version: '2.0', revision: null, effectiveAtMs: 5000, enforceAtMs: 5000 },
        }
    }
    if (variant === 'preserve-base-revs')
        return { returned: { ...richBase, version: '1.0', revision: null, revisions: { en: 'base-en' } } }
    return { returned: { ...richBase, version: '1.0', revision: 'base-r', revisions: null } }
}

function modelDbAndWhen(mode: Extract<ContextBoundaryHistory, { op: 'db-and-when' }>['mode']): unknown {
    if (mode === 'when-api-err')
        return { threw: 'APIError', statusCode: 403, code: 'WHEN_FORBIDDEN', message: 'blocked in when' }
    if (mode === 'when-generic-err') {
        return {
            threw: 'APIError',
            statusCode: 503,
            code: 'CONSENT_CONTEXT_UNAVAILABLE',
            message: 'Failed to evaluate applicability for document "terms"',
        }
    }
    if (mode === 'unconfigured-503') {
        return {
            threw: 'APIError',
            statusCode: 503,
            code: 'CONSENT_POLICY_UNCONFIGURED',
            message: 'No active or initial consent policy configured for document "terms"',
        }
    }
    const dbUpcoming = {
        version: 'db-2.0',
        revision: null,
        revisions: { en: 'db-u-en' },
        effectiveAtMs: 9000,
        enforceAtMs: 9500,
    }
    if (mode === 'db-active-fut') {
        return {
            returned: {
                id: 'terms',
                version: 'db-1.0',
                required: true,
                revocable: false,
                allowLegacy: false,
                applicable: true,
                revision: 'db-r1',
                revisions: null,
                effectiveAtMs: 500,
                enforceAtMs: 600,
                path: '/base',
                scopes: ['base'],
                upcoming: dbUpcoming,
            },
        }
    }
    if (mode === 'db-serial-tie') {
        return {
            returned: 'db-10',
        }
    }
    if (mode === 'db-fut-only') {
        return {
            returned: {
                id: 'terms',
                version: 'db-future-1.0',
                required: true,
                revocable: false,
                allowLegacy: false,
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
        }
    }
    if (mode === 'db-with-override') return { returned: { version: 'ovr-1.0', upcoming: dbUpcoming } }
    return { returned: { version: 'ovr-clear', upcoming: null } }
}

function modelContextBoundary(h: ContextBoundaryHistory): readonly Entry[] {
    if (h.op === 'user-context') return [['boundary', modelUserContextBoundary(h.mode)]]
    if (h.op === 'cache-mode') return [['boundary', modelCacheMode(h.mode)]]
    if (h.op === 'raw-entry') return [['boundary', modelRawEntry(h.rawCase)]]
    if (h.op === 'upcoming') return [['boundary', modelUpcomingCase(h.upCase)]]
    if (h.op === 'override-merge') return [['boundary', modelOverrideMerge(h.variant)]]
    return [['boundary', modelDbAndWhen(h.mode)]]
}

function reachContextBoundary(h: ContextBoundaryHistory): readonly ContextBoundaryState[] {
    if (h.op === 'user-context') return ['user-context-boundary']
    if (h.op === 'cache-mode') {
        if (h.mode === 'no-resolve' || h.mode === 'uncached') return ['cache-uncached']
        if (h.mode === 'keyed-and-nokey') return ['cache-keyed']
        if (h.mode === 'ttl-zero') return ['ttl-zero-clone']
        if (h.mode === 'post-merge-no-poison') return ['cache-post-merge']
        return ['singleflight-clone']
    }
    if (h.op === 'raw-entry') {
        const res = modelRawEntry(h.rawCase) as { threw?: string }
        return [res.threw ? 'raw-entry-rejected' : 'raw-entry-valid']
    }
    if (h.op === 'upcoming') {
        const res = modelUpcomingCase(h.upCase) as { threw?: string }
        return [res.threw ? 'upcoming-rejected' : 'upcoming-valid']
    }
    if (h.op === 'override-merge') return ['override-merged']
    if (h.mode === 'when-api-err' || h.mode === 'when-generic-err') return ['when-error']
    if (h.mode === 'unconfigured-503') return ['unconfigured-503']
    return ['db-merged']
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
        arbitrary: contextBoundaryArb,
        runs: 180,
        fixedSeeds: SEEDS,
        states: CONTEXT_BOUNDARY_STATES,
        constructed: [
            {
                name: 'user-context-api-error',
                enters: ['user-context-boundary'],
                build: (): ContextBoundaryHistory => ({ op: 'user-context', mode: 'api-error' }),
            },
            {
                name: 'cache-uncached',
                enters: ['cache-uncached'],
                build: (): ContextBoundaryHistory => ({ op: 'cache-mode', mode: 'uncached' }),
            },
            {
                name: 'cache-keyed',
                enters: ['cache-keyed'],
                build: (): ContextBoundaryHistory => ({ op: 'cache-mode', mode: 'keyed-and-nokey' }),
            },
            {
                name: 'ttl-zero-clone',
                enters: ['ttl-zero-clone'],
                build: (): ContextBoundaryHistory => ({ op: 'cache-mode', mode: 'ttl-zero' }),
            },
            {
                name: 'singleflight-clone',
                enters: ['singleflight-clone'],
                build: (): ContextBoundaryHistory => ({ op: 'cache-mode', mode: 'singleflight' }),
            },
            {
                name: 'cache-post-merge',
                enters: ['cache-post-merge'],
                build: (): ContextBoundaryHistory => ({ op: 'cache-mode', mode: 'post-merge-no-poison' }),
            },
            {
                name: 'raw-entry-valid',
                enters: ['raw-entry-valid'],
                build: (): ContextBoundaryHistory => ({ op: 'raw-entry', rawCase: 'ver-128-ok' }),
            },
            {
                name: 'raw-entry-rejected',
                enters: ['raw-entry-rejected'],
                build: (): ContextBoundaryHistory => ({ op: 'raw-entry', rawCase: 'both-rev-revs' }),
            },
            {
                name: 'raw-entry-non-object',
                enters: ['raw-entry-rejected'],
                build: (): ContextBoundaryHistory => ({ op: 'raw-entry', rawCase: 'entry-non-obj' }),
            },
            {
                name: 'raw-entry-enf-invalid',
                enters: ['raw-entry-rejected'],
                build: (): ContextBoundaryHistory => ({ op: 'raw-entry', rawCase: 'enf-invalid' }),
            },
            {
                name: 'raw-entry-path-protocol-relative',
                enters: ['raw-entry-rejected'],
                build: (): ContextBoundaryHistory => ({ op: 'raw-entry', rawCase: 'path-protocol-relative' }),
            },
            {
                name: 'upcoming-valid',
                enters: ['upcoming-valid'],
                build: (): ContextBoundaryHistory => ({ op: 'upcoming', upCase: 'full-valid' }),
            },
            {
                name: 'upcoming-rejected',
                enters: ['upcoming-rejected'],
                build: (): ContextBoundaryHistory => ({ op: 'upcoming', upCase: 'bad-eff' }),
            },
            {
                name: 'upcoming-ver-128-ok',
                enters: ['upcoming-valid'],
                build: (): ContextBoundaryHistory => ({ op: 'upcoming', upCase: 'ver-128-ok' }),
            },
            {
                name: 'upcoming-rev-513-fail',
                enters: ['upcoming-rejected'],
                build: (): ContextBoundaryHistory => ({ op: 'upcoming', upCase: 'rev-513-fail' }),
            },
            {
                name: 'upcoming-enf-before-eff',
                enters: ['upcoming-rejected'],
                build: (): ContextBoundaryHistory => ({ op: 'upcoming', upCase: 'enf-before-eff' }),
            },
            {
                name: 'upcoming-enf-eq-eff',
                enters: ['upcoming-valid'],
                build: (): ContextBoundaryHistory => ({ op: 'upcoming', upCase: 'enf-eq-eff' }),
            },
            {
                name: 'override-merged',
                enters: ['override-merged'],
                build: (): ContextBoundaryHistory => ({ op: 'override-merge', variant: 'minimal-override' }),
            },
            {
                name: 'override-req-true-explicit-rev',
                enters: ['override-merged'],
                build: (): ContextBoundaryHistory => ({
                    op: 'override-merge',
                    variant: 'req-true-explicit-revocable',
                }),
            },
            {
                name: 'override-ver-change-clears-revs',
                enters: ['override-merged'],
                build: (): ContextBoundaryHistory => ({
                    op: 'override-merge',
                    variant: 'version-change-clears-revs',
                }),
            },
            {
                name: 'override-scopes-path',
                enters: ['override-merged'],
                build: (): ContextBoundaryHistory => ({
                    op: 'override-merge',
                    variant: 'scopes-path',
                }),
            },
            {
                name: 'when-error',
                enters: ['when-error'],
                build: (): ContextBoundaryHistory => ({ op: 'db-and-when', mode: 'when-api-err' }),
            },
            {
                name: 'db-merged',
                enters: ['db-merged'],
                build: (): ContextBoundaryHistory => ({ op: 'db-and-when', mode: 'db-active-fut' }),
            },
            {
                name: 'db-merged-serial-tie',
                enters: ['db-merged'],
                build: (): ContextBoundaryHistory => ({ op: 'db-and-when', mode: 'db-serial-tie' }),
            },
            {
                name: 'unconfigured-503',
                enters: ['unconfigured-503'],
                build: (): ContextBoundaryHistory => ({ op: 'db-and-when', mode: 'unconfigured-503' }),
            },
        ],
    },
    reached: reachContextBoundary,
    model: modelContextBoundary,
    driver: async (h, observe) => {
        const mods = await loadContextAndReleases(observe)
        if (!mods) return

        try {
            if (h.op === 'user-context') {
                const input = { user: null, session: null, headers: new Headers() }
                if (h.mode === 'undefined') {
                    observe('boundary', await settledDetailed(() => mods.context.resolveUserContext(undefined, input)))
                    return
                }
                if (h.mode === 'api-error') {
                    observe(
                        'boundary',
                        await settledDetailed(() =>
                            mods.context.resolveUserContext(() => {
                                throw new APIError('FORBIDDEN', { code: 'CTX_CUSTOM', message: 'custom forbidden' })
                            }, input),
                        ),
                    )
                    return
                }
                observe(
                    'boundary',
                    await settledDetailed(() =>
                        mods.context.resolveUserContext(() => {
                            throw new Error('boom')
                        }, input),
                    ),
                )
                return
            }

            const docs = [baseContextDoc()]
            const docMap = new Map(docs.map((d) => [d.id, d]))
            const db = createMemoryDb()

            if (h.op === 'cache-mode') {
                if (h.mode === 'no-resolve') {
                    const resolverNoFn = mods.context.createDocumentResolver(docs, docMap, false, undefined, undefined)
                    observe('boundary', {
                        noResolveFn: await settledDetailed(async () => ({
                            docs: (
                                await resolverNoFn({
                                    adapter: db.adapter,
                                    context: undefined,
                                    headers: new Headers(),
                                    now: new Date(1000),
                                })
                            ).map(serializeEvaluatedDoc),
                        })),
                    })
                    return
                }
                if (h.mode === 'uncached') {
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
                    observe('boundary', {
                        uncachedOk,
                        uncachedSawDocs: seenDocs,
                        uncachedCallerHeadersClean,
                        uncachedApiErr,
                        uncachedGenericErr,
                    })
                    return
                }
                if (h.mode === 'keyed-and-nokey') {
                    vi.useFakeTimers({ toFake: ['Date'] })
                    try {
                        vi.setSystemTime(new Date(1000))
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
                        vi.setSystemTime(new Date(1050))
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
                        vi.setSystemTime(new Date(1000))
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
                            noKeyCacheFirst: noKeyFirst,
                            noKeyCacheSecond: noKeySecond,
                            noKeyLoaderCalls: noKeyCalls,
                            keyHeaderA,
                            keyHeaderB,
                            keyCallerHeadersClean,
                            keyApiErr,
                            keyGenericErr,
                        })
                    } finally {
                        vi.useRealTimers()
                    }
                    return
                }
                if (h.mode === 'ttl-zero') {
                    vi.useFakeTimers({ toFake: ['Date'] })
                    try {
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
                        vi.setSystemTime(new Date(1000))
                        const t1 = await ttlZeroResolver({
                            adapter: db.adapter,
                            context: undefined,
                            headers: new Headers(),
                            now: new Date(1000),
                        })
                        vi.setSystemTime(new Date(500))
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
                        vi.setSystemTime(new Date(1500))
                        const t3 = await ttlZeroResolver({
                            adapter: db.adapter,
                            context: undefined,
                            headers: new Headers(),
                            now: new Date(1500),
                        })
                        observe('boundary', {
                            ttlZeroFirstVer: t1[0]!.version,
                            ttlZeroBackdatedVer: t2[0]!.version,
                            ttlZeroLoaderCalls: ttlCalls,
                            ttlZeroLkgRevisionsIntact: t3[0]!.revisions,
                            ttlZeroLkgScopesIntact: t3[0]!.scopes,
                            ttlZeroLkgUpcomingVerIntact: t3[0]!.upcoming?.version ?? null,
                        })
                    } finally {
                        vi.useRealTimers()
                    }
                    return
                }
                if (h.mode === 'post-merge-no-poison') {
                    vi.useFakeTimers({ toFake: ['Date'] })
                    try {
                        const baseEffDocs = [baseContextDoc({ effectiveAt: new Date(5000), enforceAt: null })]
                        const baseEffMap = new Map(baseEffDocs.map((d) => [d.id, d]))
                        let staleMode: 'ok' | 'bad-merge' | 'err' = 'ok'
                        const staleLkgResolver = mods.context.createDocumentResolver(
                            baseEffDocs,
                            baseEffMap,
                            false,
                            () => {
                                if (staleMode === 'err') throw new Error('source down')
                                if (staleMode === 'bad-merge') {
                                    return { terms: { version: 'v2-bad', enforceAt: new Date(4000) } }
                                }
                                return { terms: { version: 'v1-ok' } }
                            },
                            { ttlMs: 1000, staleIfError: true },
                        )
                        vi.setSystemTime(new Date(1000))
                        const staleLkgFirst = await settledDetailed(async () => {
                            const r = await staleLkgResolver({
                                adapter: db.adapter,
                                context: undefined,
                                headers: new Headers(),
                                now: new Date(1000),
                            })
                            return r[0]!.version
                        })
                        vi.setSystemTime(new Date(2500))
                        staleMode = 'bad-merge'
                        const staleLkgAfterBadMerge = await settledDetailed(async () => {
                            const r = await staleLkgResolver({
                                adapter: db.adapter,
                                context: undefined,
                                headers: new Headers(),
                                now: new Date(2500),
                            })
                            return r[0]!.version
                        })
                        vi.setSystemTime(new Date(2600))
                        staleMode = 'err'
                        const staleLkgAfterErr = await settledDetailed(async () => {
                            const r = await staleLkgResolver({
                                adapter: db.adapter,
                                context: undefined,
                                headers: new Headers(),
                                now: new Date(2600),
                            })
                            return r[0]!.version
                        })

                        let noStaleMode: 'bad-merge' | 'good' = 'bad-merge'
                        const noStaleResolver = mods.context.createDocumentResolver(
                            baseEffDocs,
                            baseEffMap,
                            false,
                            () => {
                                if (noStaleMode === 'bad-merge') {
                                    return { terms: { version: 'v2-bad', enforceAt: new Date(4000) } }
                                }
                                return { terms: { version: 'v2-ok', enforceAt: new Date(6000) } }
                            },
                            { ttlMs: 1000, staleIfError: false },
                        )
                        vi.setSystemTime(new Date(1000))
                        const noStaleBadMerge = await settledDetailed(async () => {
                            const r = await noStaleResolver({
                                adapter: db.adapter,
                                context: undefined,
                                headers: new Headers(),
                                now: new Date(1000),
                            })
                            return r[0]!.version
                        })
                        noStaleMode = 'good'
                        vi.setSystemTime(new Date(1100))
                        const noStaleRetryGood = await settledDetailed(async () => {
                            const r = await noStaleResolver({
                                adapter: db.adapter,
                                context: undefined,
                                headers: new Headers(),
                                now: new Date(1100),
                            })
                            return r[0]!.version
                        })

                        const dbRel = createMemoryDb()
                        dbRel.seedRow('consentRelease', {
                            id: 'rel-1',
                            document: 'terms',
                            version: 'db-1',
                            revision: null,
                            revisions: null,
                            effectiveAt: new Date(500),
                            enforceAt: new Date(500),
                            createdAt: new Date(100),
                        })
                        let dbRelMode: 'bad-merge' | 'good' = 'bad-merge'
                        const dbRelResolver = mods.context.createDocumentResolver(
                            docs,
                            docMap,
                            true,
                            () => {
                                if (dbRelMode === 'bad-merge') {
                                    return { terms: { version: 'v3-bad', enforceAt: new Date(400) } }
                                }
                                return { terms: { version: 'v3-ok', enforceAt: new Date(600) } }
                            },
                            { ttlMs: 1000, staleIfError: false },
                        )
                        vi.setSystemTime(new Date(1000))
                        const dbReleaseBadMerge = await settledDetailed(async () => {
                            const r = await dbRelResolver({
                                adapter: dbRel.adapter,
                                context: undefined,
                                headers: new Headers(),
                                now: new Date(1000),
                            })
                            return r[0]!.version
                        })
                        dbRelMode = 'good'
                        vi.setSystemTime(new Date(1100))
                        const dbReleaseRetryGood = await settledDetailed(async () => {
                            const r = await dbRelResolver({
                                adapter: dbRel.adapter,
                                context: undefined,
                                headers: new Headers(),
                                now: new Date(1100),
                            })
                            return r[0]!.version
                        })

                        observe('boundary', {
                            staleLkgFirst,
                            staleLkgAfterBadMerge,
                            staleLkgAfterErr,
                            noStaleBadMerge,
                            noStaleRetryGood,
                            dbReleaseBadMerge,
                            dbReleaseRetryGood,
                        })
                    } finally {
                        vi.useRealTimers()
                    }
                    return
                }
                vi.useFakeTimers({ toFake: ['Date'] })
                try {
                    vi.setSystemTime(new Date(1000))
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
                    vi.setSystemTime(new Date(1100))
                    const r3 = await sfResolver({
                        adapter: db.adapter,
                        context: undefined,
                        headers: new Headers(),
                        now: new Date(1100),
                    })

                    let retryFail = true
                    let retryCalls = 0
                    const retryResolver = mods.context.createDocumentResolver(
                        docs,
                        docMap,
                        false,
                        () => {
                            retryCalls++
                            if (retryFail) throw new Error('transient')
                            return { terms: { version: `sf-retry-${retryCalls}` } }
                        },
                        { ttlMs: 1000 },
                    )
                    await settledDetailed(() =>
                        retryResolver({
                            adapter: db.adapter,
                            context: undefined,
                            headers: new Headers(),
                            now: new Date(1100),
                        }),
                    )
                    retryFail = false
                    const retryOk = (
                        await retryResolver({
                            adapter: db.adapter,
                            context: undefined,
                            headers: new Headers(),
                            now: new Date(1100),
                        })
                    )[0]!.version

                    observe('boundary', {
                        sfSameVersion: r1[0]!.version === r2[0]!.version && r1[0]!.version === 'sf-1',
                        sfLoaderCalls: sfCalls,
                        sfSecondWaiterRevisionsIntact: r2RevsSnapshot,
                        sfSecondWaiterScopesIntact: r2ScopesSnapshot,
                        sfSecondWaiterUpcomingIntact: r2UpcomingVer,
                        sfCacheHitRevisionsIntact: r3[0]!.revisions,
                        sfCacheHitScopesIntact: r3[0]!.scopes,
                        sfCacheHitUpcomingIntact: r3[0]!.upcoming?.version ?? null,
                        sfFailedRetryOk: retryOk,
                    })
                } finally {
                    vi.useRealTimers()
                }
                return
            }

            if (h.op === 'raw-entry') {
                const rawMap: Record<RawEntryCase, unknown> = {
                    'raw-undef': undefined,
                    'raw-null': null,
                    'raw-non-obj': 'bad-raw',
                    'unknown-plus-terms': { unknownDoc: 'bad-entry', terms: { version: '2.0' } },
                    'entry-non-obj': { terms: 'bad-entry' },
                    'ver-non-str': { terms: { version: 123 } },
                    'ver-empty': { terms: { version: '' } },
                    'ver-128-ok': { terms: { version: 'v'.repeat(128) } },
                    'ver-129-fail': { terms: { version: 'v'.repeat(129) } },
                    'both-rev-revs': { terms: { version: '2.0', revision: 'r1', revisions: { en: 'r1' } } },
                    'null-rev-with-revs': { terms: { version: '2.0', revision: null, revisions: { en: 'r1' } } },
                    'rev-with-null-revs': { terms: { version: '2.0', revision: 'r1', revisions: null } },
                    'rev-non-str': { terms: { version: '2.0', revision: 123 } },
                    'rev-empty': { terms: { version: '2.0', revision: '' } },
                    'rev-512-ok': { terms: { version: '2.0', revision: 'r'.repeat(512) } },
                    'rev-513-fail': { terms: { version: '2.0', revision: 'r'.repeat(513) } },
                    'revs-bad-map': { terms: { version: '2.0', revisions: {} } },
                    'eff-invalid': { terms: { version: '2.0', effectiveAt: 'bad-date' } },
                    'enf-invalid': { terms: { version: '2.0', enforceAt: 'bad-date' } },
                    'enf-before-eff': {
                        terms: { version: '2.0', effectiveAt: new Date(2000), enforceAt: new Date(1999) },
                    },
                    'enf-eq-eff': { terms: { version: '2.0', effectiveAt: new Date(2000), enforceAt: new Date(2000) } },
                    'null-eff-with-enf': { terms: { version: '2.0', effectiveAt: null, enforceAt: new Date(1000) } },
                    'eff-with-null-enf': { terms: { version: '2.0', effectiveAt: new Date(1000), enforceAt: null } },
                    'path-non-str': { terms: { version: '2.0', path: 123 } },
                    'path-no-slash': { terms: { version: '2.0', path: 'no-leading-slash' } },
                    'path-protocol-relative': { terms: { version: '2.0', path: '//evil.com' } },
                    'scopes-non-arr': { terms: { version: '2.0', scopes: 'not-array' } },
                    'scopes-non-str': { terms: { version: '2.0', scopes: [123] } },
                    'scopes-empty-str': { terms: { version: '2.0', scopes: [''] } },
                }
                const payload = rawMap[h.rawCase]
                const resolver = mods.context.createDocumentResolver(
                    docs,
                    docMap,
                    false,
                    () => payload as never,
                    undefined,
                )
                const out = await settledDetailed(() =>
                    resolver({ adapter: db.adapter, context: undefined, headers: new Headers(), now: new Date(1000) }),
                )
                if (!('returned' in out)) {
                    observe('boundary', out)
                    return
                }
                const first = out.returned[0]!
                if (h.rawCase === 'ver-128-ok') {
                    observe('boundary', { returned: { versionLen: first.version.length } })
                    return
                }
                if (h.rawCase === 'rev-512-ok') {
                    observe('boundary', { returned: { revisionLen: first.revision?.length ?? -1 } })
                    return
                }
                if (h.rawCase === 'null-rev-with-revs' || h.rawCase === 'rev-with-null-revs') {
                    observe('boundary', { returned: { revision: first.revision, revisions: first.revisions } })
                    return
                }
                if (
                    h.rawCase === 'enf-eq-eff' ||
                    h.rawCase === 'null-eff-with-enf' ||
                    h.rawCase === 'eff-with-null-enf'
                ) {
                    observe('boundary', {
                        returned: {
                            effectiveAtMs: first.effectiveAt?.getTime() ?? null,
                            enforceAtMs: first.enforceAt?.getTime() ?? null,
                        },
                    })
                    return
                }
                observe('boundary', { returned: first.version })
                return
            }

            if (h.op === 'upcoming') {
                const upMap: Record<UpcomingCase, unknown> = {
                    'null-clear': null,
                    'full-valid': {
                        version: '3.0',
                        revision: 'up-rev',
                        revisions: null,
                        effectiveAt: new Date(5000),
                        enforceAt: new Date(6000),
                    },
                    'default-enforce-map': {
                        version: '3.1',
                        revision: null,
                        revisions: { en: 'up-en' },
                        effectiveAt: new Date(5000),
                    },
                    'non-obj': 123,
                    'non-plain-date': Object.assign(new Date(), { version: '3.0', effectiveAt: new Date(5000) }),
                    'ver-array': { version: ['3.0'], effectiveAt: new Date(5000) },
                    'ver-num': { version: 123, effectiveAt: new Date(5000) },
                    'ver-empty': { version: '', effectiveAt: new Date(5000) },
                    'ver-128-ok': { version: 'v'.repeat(128), effectiveAt: new Date(5000) },
                    'ver-129-fail': { version: 'v'.repeat(129), effectiveAt: new Date(5000) },
                    'bad-eff': { version: '3.0', effectiveAt: 'bad' },
                    'bad-enf': { version: '3.0', effectiveAt: new Date(5000), enforceAt: 'bad' },
                    'enf-before-eff': { version: '3.2', effectiveAt: new Date(5000), enforceAt: new Date(4999) },
                    'enf-eq-eff': {
                        version: '3.2',
                        revision: 'r1',
                        effectiveAt: new Date(5000),
                        enforceAt: new Date(5000),
                    },
                    'rev-num': { version: '3.0', effectiveAt: new Date(5000), revision: 123 },
                    'rev-empty': { version: '3.0', effectiveAt: new Date(5000), revision: '' },
                    'rev-512-ok': { version: '3.0', effectiveAt: new Date(5000), revision: 'r'.repeat(512) },
                    'rev-513-fail': { version: '3.0', effectiveAt: new Date(5000), revision: 'r'.repeat(513) },
                    'both-rev-revs': {
                        version: '3.0',
                        effectiveAt: new Date(5000),
                        revision: 'r1',
                        revisions: { en: 'r1' },
                    },
                    'empty-revs': { version: '3.0', effectiveAt: new Date(5000), revisions: {} },
                }
                const upPayload = upMap[h.upCase]
                const resolver = mods.context.createDocumentResolver(
                    docs,
                    docMap,
                    false,
                    () => ({ terms: { version: '2.0', upcoming: upPayload } }) as never,
                    undefined,
                )
                const out = await settledDetailed(async () => {
                    const resDocs = await resolver({
                        adapter: db.adapter,
                        context: undefined,
                        headers: new Headers(),
                        now: new Date(1000),
                    })
                    const up = resDocs[0]!.upcoming
                    if (up === undefined) return 'UNDEFINED'
                    if (up === null) return null
                    if (h.upCase === 'ver-128-ok' || h.upCase === 'rev-512-ok') {
                        return {
                            versionLen: up.version.length,
                            revisionLen: up.revision?.length ?? null,
                            revisions: up.revisions,
                            effectiveAtMs: up.effectiveAt.getTime(),
                            enforceAtMs: up.enforceAt.getTime(),
                        }
                    }
                    return {
                        version: up.version,
                        revision: up.revision,
                        revisions: up.revisions,
                        effectiveAtMs: up.effectiveAt.getTime(),
                        enforceAtMs: up.enforceAt.getTime(),
                    }
                })
                observe('boundary', out)
                return
            }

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

            if (h.op === 'override-merge') {
                const specs: Record<
                    MergeOverrideVariant,
                    { override: Record<string, unknown>; docOverride?: Partial<NormalizedConsentDocument<unknown>> }
                > = {
                    'minimal-override': { override: { version: '1.5' } },
                    'clear-nulls': {
                        override: {
                            version: '1.6',
                            revision: null,
                            revisions: null,
                            effectiveAt: null,
                            enforceAt: null,
                            path: null,
                            upcoming: null,
                        },
                    },
                    'switch-rev-to-revs': { override: { version: '1.0', revisions: { en: 'new-en' } } },
                    'switch-revs-to-rev': {
                        override: { version: '1.0', revision: 'new-r' },
                        docOverride: { revisions: { en: 'base-en' }, revision: null },
                    },
                    'version-change-clears-revs': {
                        override: { version: '1.5' },
                        docOverride: { revisions: { en: 'base-en' }, revision: null },
                    },
                    'null-rev-keeps-revs': {
                        override: { version: '1.0', revision: null },
                        docOverride: { revisions: { en: 'base-en' }, revision: null },
                    },
                    'eff-only': { override: { version: '1.8', effectiveAt: new Date(3000) } },
                    'eff-and-enf': {
                        override: { version: '1.8', effectiveAt: new Date(3000), enforceAt: new Date(4000) },
                    },
                    'req-false-auto-rev': { override: { version: '1.9', required: false } },
                    'req-false-explicit-rev': { override: { version: '1.9', required: false, revocable: false } },
                    'req-true-explicit-revocable': {
                        override: { version: '1.0', required: true },
                        docOverride: { required: true, revocable: true, explicitRevocable: true },
                    },
                    'req-false-explicit-non-revocable': {
                        override: { version: '1.0', required: false },
                        docOverride: { required: false, revocable: false, explicitRevocable: true },
                    },
                    'req-true-explicit-revocable-overridden': {
                        override: { version: '1.0', required: true, revocable: false },
                        docOverride: { required: true, revocable: true, explicitRevocable: true },
                    },
                    'rev-only': { override: { version: '1.9', revocable: true } },
                    'scopes-path': { override: { version: '1.9', path: '/override', scopes: ['s1', 's2'] } },
                    'enf-before-base-eff': {
                        override: { version: '2.0', enforceAt: new Date(4999) },
                        docOverride: { effectiveAt: new Date(5000), enforceAt: null },
                    },
                    'enf-eq-base-eff': {
                        override: { version: '2.0', enforceAt: new Date(5000) },
                        docOverride: { effectiveAt: new Date(5000), enforceAt: null },
                    },
                    'preserve-base-revs': {
                        override: { version: '1.0' },
                        docOverride: { revisions: { en: 'base-en' }, revision: null },
                    },
                    'null-revs-keeps-rev': { override: { version: '1.0', revisions: null } },
                }
                const spec = specs[h.variant]
                const targetDocs = spec.docOverride
                    ? [
                          baseContextDoc({
                              revision: 'base-r',
                              effectiveAt: new Date(1000),
                              enforceAt: new Date(2000),
                              path: '/base',
                              scopes: ['base'],
                              ...spec.docOverride,
                          }),
                      ]
                    : richDocs
                const targetMap = new Map(targetDocs.map((d) => [d.id, d]))
                const resolver = mods.context.createDocumentResolver(
                    targetDocs,
                    targetMap,
                    false,
                    () => ({ terms: spec.override }) as never,
                    undefined,
                )
                const out = await settledDetailed(async () => {
                    const evaluated = await resolver({
                        adapter: dbEmpty.adapter,
                        context: undefined,
                        headers: new Headers(),
                        now: new Date(1000),
                    })
                    return serializeEvaluatedDoc(evaluated[0]!)
                })
                observe('boundary', out)
                return
            }

            // op === 'db-and-when'
            if (h.mode === 'when-api-err' || h.mode === 'when-generic-err') {
                const errDocs = [
                    baseContextDoc({
                        when: () => {
                            if (h.mode === 'when-api-err') {
                                throw new APIError('FORBIDDEN', { code: 'WHEN_FORBIDDEN', message: 'blocked in when' })
                            }
                            throw new Error('when boom')
                        },
                    }),
                ]
                const errMap = new Map(errDocs.map((d) => [d.id, d]))
                const resolver = mods.context.createDocumentResolver(errDocs, errMap, false, undefined, undefined)
                observe(
                    'boundary',
                    await settledDetailed(() =>
                        resolver({
                            adapter: dbEmpty.adapter,
                            context: undefined,
                            headers: new Headers(),
                            now: new Date(1000),
                        }),
                    ),
                )
                return
            }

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

            if (h.mode === 'db-active-fut' || h.mode === 'db-serial-tie') {
                if (h.mode === 'db-serial-tie') {
                    await dbWithActive.adapter.create({
                        model: 'consentRelease',
                        data: {
                            id: '9',
                            document: 'terms',
                            version: 'db-9',
                            revision: null,
                            revisions: null,
                            effectiveAt: new Date(900),
                            enforceAt: new Date(900),
                            createdAt: new Date(100),
                        },
                    })
                    await dbWithActive.adapter.create({
                        model: 'consentRelease',
                        data: {
                            id: '10',
                            document: 'terms',
                            version: 'db-10',
                            revision: null,
                            revisions: null,
                            effectiveAt: new Date(900),
                            enforceAt: new Date(900),
                            createdAt: new Date(100),
                        },
                    })
                    const resolverSerial = mods.context.createDocumentResolver(
                        richDocs,
                        richMap,
                        true,
                        undefined,
                        undefined,
                    )
                    const outSerial = await settledDetailed(() =>
                        resolverSerial({
                            adapter: dbWithActive.adapter,
                            context: undefined,
                            headers: new Headers(),
                            now: new Date(1000),
                            serial: true,
                        }),
                    )
                    observe(
                        'boundary',
                        'returned' in outSerial ? { returned: outSerial.returned[0]!.version } : outSerial,
                    )
                    return
                }
                const resolver = mods.context.createDocumentResolver(richDocs, richMap, true, undefined, undefined)
                const out = await settledDetailed(() =>
                    resolver({
                        adapter: dbWithActive.adapter,
                        context: undefined,
                        headers: new Headers(),
                        now: new Date(1000),
                    }),
                )
                observe('boundary', 'returned' in out ? { returned: serializeEvaluatedDoc(out.returned[0]!) } : out)
                return
            }
            if (h.mode === 'db-fut-only' || h.mode === 'unconfigured-503') {
                const dbTarget = createMemoryDb()
                if (h.mode === 'db-fut-only') {
                    await dbTarget.adapter.create({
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
                }
                const nullVerDocs = [baseContextDoc({ version: null })]
                const nullVerMap = new Map(nullVerDocs.map((d) => [d.id, d]))
                const resolver = mods.context.createDocumentResolver(
                    nullVerDocs,
                    nullVerMap,
                    true,
                    undefined,
                    undefined,
                )
                const out = await settledDetailed(() =>
                    resolver({
                        adapter: dbTarget.adapter,
                        context: undefined,
                        headers: new Headers(),
                        now: new Date(1000),
                    }),
                )
                observe('boundary', 'returned' in out ? { returned: serializeEvaluatedDoc(out.returned[0]!) } : out)
                return
            }
            const clearUp = h.mode === 'db-clear-upcoming'
            const resolver = mods.context.createDocumentResolver(
                richDocs,
                richMap,
                true,
                () => ({ terms: clearUp ? { version: 'ovr-clear', upcoming: null } : { version: 'ovr-1.0' } }),
                undefined,
            )
            const out = await settledDetailed(() =>
                resolver({
                    adapter: dbWithActive.adapter,
                    context: undefined,
                    headers: new Headers(),
                    now: new Date(1000),
                }),
            )
            observe(
                'boundary',
                'returned' in out
                    ? {
                          returned: {
                              version: out.returned[0]!.version,
                              upcoming: serializeEvaluatedDoc(out.returned[0]!).upcoming,
                          },
                      }
                    : out,
            )
        } catch (error) {
            observe('boundary', { unexpectedError: errorClass(error) })
        }
    },
    check: traceCheck('context/validation-merging-and-singleflight'),
    calibrations: [
        {
            name: 'singleflight invokes resolveFn twice concurrently',
            law: 'context/validation-merging-and-singleflight',
            history: { constructed: 'singleflight-clone' },
            corrupt: (trace) =>
                replaceAt(trace, 'boundary', (v) => ({ ...(v as Record<string, unknown>), sfLoaderCalls: 2 })),
        },
        {
            name: 'unconfigured policy falls back silently instead of 503',
            law: 'context/validation-merging-and-singleflight',
            history: { constructed: 'unconfigured-503' },
            corrupt: (trace) => replaceAt(trace, 'boundary', () => ({ returned: 'fallback' })),
        },
    ],
})
