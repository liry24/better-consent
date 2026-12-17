/*
This oracle owns consent status evaluation and revision matching in `packages/better-consent/src/service.ts`:
`evaluateConsentStatus(documents, events, now, legacyAcceptedAt)` and
`resolveRevisionAndVariant(doc, variant, revision)`.

```ts
const status = evaluateConsentStatus(documents, events, now, legacyAcceptedAt)
const resolved = resolveRevisionAndVariant(doc, 'ja', 'hash-ja')
```

The laws.
1. `service/state-resolution`: For every document set, event history, evaluation timestamp `now`, and optional
   `legacyAcceptedAt`, a document is `active` iff `effectiveAt === null || now >= effectiveAt` and `enforced` iff
   `active && ((enforceAt ?? effectiveAt) === null || now >= (enforceAt ?? effectiveAt))`. When explicit events exist
   for `document`, the latest event (by highest `createdAt`, breaking ties by later array index) alone determines
   `accepted` (`latest.action === 'accept' && latest.version === doc.version`) and `legacyAcceptedAt` is ignored.
   Only when zero explicit events exist for `document` and `doc.effectiveAt !== null` and a finite `legacyAcceptedAt`
   satisfies `legacyAcceptedAt >= doc.effectiveAt` is `legacyAccepted = true` and `accepted = true`. `pendingDocuments`
   collects applicable required active unaccepted docs in declaration order; `enforcedDocuments` collects applicable
   required enforced unaccepted docs in declaration order.
2. `service/revision-matching`: When `doc.revisions` is present, `resolveRevisionAndVariant` requires a non-null
   matching revision (`409 CONSENT_REVISION_MISMATCH` otherwise), rejecting unknown/inherited `variant` names such as
   `toString`, inferring `variant` when omitted only if uniquely matched, and rejecting variants longer than 64 chars
   (`400 CONSENT_INVALID_VARIANT`). When only `doc.revision` is present, the exact revision is required (`409`).

How the oracle knows.
An independent pure model computes latest-event winner, two-stage timestamps, legacy fallback gating, and
revision/variant resolution directly from the generated history and compares serialized traces.

Limits.
Event IDs, custom DB columns, and adapter persistence live in `ledger-idempotency.oracle.test.ts`.
*/
import { oracleProperty } from '@tanstack/oracles'
import { APIError } from 'better-auth/api'
import * as fc from 'fast-check'

import type {
    ConsentAction,
    ConsentUpcomingRelease,
    EvaluatedDocumentState,
} from '../../packages/better-consent/src/types'
import { errorClass, replaceAt, SEEDS, serializeValue, traceCheck, weighted, type Entry, type Observe } from './support'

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

type ServiceModule = typeof import('../../packages/better-consent/src/service')
async function loadService(observe: Observe): Promise<ServiceModule | undefined> {
    try {
        return await import('../../packages/better-consent/src/service')
    } catch (error) {
        observe('module load', { threw: error instanceof Error ? error.constructor.name : typeof error })
        return undefined
    }
}

const DOC_IDS = ['terms', 'privacy', 'marketing'] as const
const VERSIONS = ['v1', 'v2', 'v3'] as const
const VARIANTS = ['en', 'ja'] as const
const REVISIONS = ['h1', 'h2', 'h3'] as const

interface DocSpec {
    readonly id: (typeof DOC_IDS)[number]
    readonly version: (typeof VERSIONS)[number]
    readonly required: boolean
    readonly revocable: boolean
    readonly allowLegacy: boolean
    readonly applicable: boolean
    readonly effectiveAtMs: number | null
    readonly enforceAtMs: number | null
    readonly revision: string | null
    readonly path: string | null
    readonly scopes: readonly string[]
}

type EventIdTag = 'index' | 'num-9' | 'num-10' | 'none'

interface EventSpec {
    readonly document: (typeof DOC_IDS)[number]
    readonly version: (typeof VERSIONS)[number]
    readonly action: ConsentAction
    readonly variant: string | null
    readonly revision: string | null
    readonly createdAtMs: number
    readonly idTag: EventIdTag
}

interface StateHistory {
    readonly docs: readonly [DocSpec, DocSpec, DocSpec]
    readonly events: readonly EventSpec[]
    readonly nowMs: number
    readonly legacyMs: number | null | 'invalid'
    readonly legacyMode: 'single' | 'map'
    readonly serialTie: boolean
}

const docSpecArb = (id: (typeof DOC_IDS)[number]): fc.Arbitrary<DocSpec> =>
    fc.record({
        id: fc.constant(id),
        version: fc.constantFrom(...VERSIONS),
        required: fc.boolean(),
        revocable: fc.boolean(),
        allowLegacy: weighted([3, fc.constant(false)], [1, fc.constant(true)]),
        applicable: fc.boolean(),
        effectiveAtMs: weighted([2, fc.constant<number | null>(null)], [5, fc.integer({ min: 1000, max: 5000 })]),
        enforceAtMs: weighted([3, fc.constant<number | null>(null)], [5, fc.integer({ min: 1000, max: 7000 })]),
        revision: weighted([2, fc.constant<string | null>(null)], [3, fc.constantFrom<string | null>(...REVISIONS)]),
        path: fc.constantFrom<string | null>('/terms', null),
        scopes: fc.constantFrom<readonly string[]>([], ['app'], ['app', 'seller']),
    })

const eventSpecArb: fc.Arbitrary<EventSpec> = fc.record({
    document: fc.constantFrom(...DOC_IDS),
    version: fc.constantFrom(...VERSIONS),
    action: fc.constantFrom<ConsentAction>('accept', 'revoke'),
    variant: weighted([2, fc.constant<string | null>(null)], [3, fc.constantFrom<string | null>(...VARIANTS)]),
    revision: weighted([2, fc.constant<string | null>(null)], [3, fc.constantFrom<string | null>(...REVISIONS)]),
    createdAtMs: fc.integer({ min: 1000, max: 6000 }),
    idTag: weighted(
        [3, fc.constant<EventIdTag>('index')],
        [2, fc.constant<EventIdTag>('num-9')],
        [2, fc.constant<EventIdTag>('num-10')],
        [1, fc.constant<EventIdTag>('none')],
    ),
})

const stateHistoryArb: fc.Arbitrary<StateHistory> = fc.record({
    docs: fc.tuple(docSpecArb('terms'), docSpecArb('privacy'), docSpecArb('marketing')),
    events: fc.array(eventSpecArb, { minLength: 0, maxLength: 8 }),
    nowMs: fc.integer({ min: 500, max: 7500 }),
    legacyMs: weighted(
        [3, fc.constant<number | null | 'invalid'>(null)],
        [4, fc.integer({ min: 500, max: 7000 })],
        [1, fc.constant<number | null | 'invalid'>('invalid')],
    ),
    legacyMode: fc.constantFrom<'single' | 'map'>('single', 'map'),
    serialTie: fc.boolean(),
})

function normalizeDoc(spec: DocSpec): EvaluatedDocumentState {
    const effectiveAt = spec.effectiveAtMs === null ? null : new Date(spec.effectiveAtMs)
    const rawEnforce = spec.enforceAtMs === null ? null : new Date(spec.enforceAtMs)
    const enforceAt =
        effectiveAt !== null && rawEnforce !== null && rawEnforce.getTime() < effectiveAt.getTime()
            ? effectiveAt
            : rawEnforce
    return {
        id: spec.id,
        version: spec.version,
        required: spec.required,
        revocable: spec.revocable,
        allowLegacy: spec.allowLegacy,
        applicable: spec.applicable,
        revision: spec.revision,
        revisions: null,
        effectiveAt,
        enforceAt: enforceAt ?? effectiveAt,
        path: spec.path,
        scopes: [...spec.scopes],
        upcoming: null as ConsentUpcomingRelease | null,
    }
}

function modelLegacyForDoc(history: StateHistory, docId: string): number | null {
    if (history.legacyMode === 'map' && docId === 'marketing') return null
    return typeof history.legacyMs === 'number' && Number.isFinite(history.legacyMs) ? history.legacyMs : null
}

function resolveModelEventId(event: EventSpec, index: number): string | undefined {
    if (event.idTag === 'index') return `ev_${index}`
    if (event.idTag === 'num-9') return '9'
    if (event.idTag === 'num-10') return '10'
    return undefined
}

function compareModelEventId(a: string, b: string, serial: boolean): number {
    if (serial) {
        const isUint = /^(?:0|[1-9]\d*)$/u
        if (isUint.test(a) && isUint.test(b)) {
            if (a.length !== b.length) return a.length - b.length
        }
    }
    return a < b ? -1 : a > b ? 1 : 0
}

function modelEvaluateStatus(history: StateHistory): readonly Entry[] {
    const latestMap = new Map<string, { event: EventSpec; index: number }>()
    for (let index = 0; index < history.events.length; index++) {
        const event = history.events[index]!
        const prev = latestMap.get(event.document)
        let isLater = !prev
        if (prev) {
            if (event.createdAtMs !== prev.event.createdAtMs) {
                isLater = event.createdAtMs > prev.event.createdAtMs
            } else {
                const candId = resolveModelEventId(event, index)
                const prevId = resolveModelEventId(prev.event, prev.index)
                isLater =
                    candId !== undefined && prevId !== undefined
                        ? compareModelEventId(candId, prevId, history.serialTie) >= 0
                        : true
            }
        }
        if (isLater) {
            latestMap.set(event.document, { event, index })
        }
    }

    const pendingDocuments: string[] = []
    const enforcedDocuments: string[] = []
    const documents = history.docs.map((raw) => {
        const doc = normalizeDoc(raw)
        const effMs = doc.effectiveAt ? doc.effectiveAt.getTime() : null
        const enfMs = doc.enforceAt ? doc.enforceAt.getTime() : effMs
        const active = effMs === null || history.nowMs >= effMs
        const enforced = active && (enfMs === null || history.nowMs >= enfMs)
        const latest = latestMap.get(doc.id)?.event
        const validLegacyMs = modelLegacyForDoc(history, doc.id)

        let accepted = false
        let legacyAccepted = false
        let acceptedVersion: string | null = null
        let acceptedAt: Date | null = null
        let revokedAt: Date | null = null
        let lastAction: ConsentAction | null = null
        let variant: string | null = null
        let acceptedRevision: string | null = null

        if (latest) {
            lastAction = latest.action
            variant = latest.variant
            if (latest.action === 'accept') {
                accepted = latest.version === doc.version
                acceptedVersion = latest.version
                acceptedAt = new Date(latest.createdAtMs)
                acceptedRevision = latest.revision
            } else {
                revokedAt = new Date(latest.createdAtMs)
            }
        } else if (
            doc.applicable &&
            (doc.required || raw.allowLegacy) &&
            effMs !== null &&
            validLegacyMs !== null &&
            validLegacyMs >= effMs
        ) {
            legacyAccepted = true
            accepted = true
            acceptedVersion = doc.version
            acceptedAt = new Date(validLegacyMs)
        }

        if (doc.applicable && doc.required && active && !accepted) pendingDocuments.push(doc.id)
        if (doc.applicable && doc.required && enforced && !accepted) enforcedDocuments.push(doc.id)

        return {
            document: doc.id,
            version: doc.version,
            required: doc.required,
            revocable: doc.revocable,
            applicable: doc.applicable,
            active,
            enforced,
            accepted,
            legacyAccepted,
            acceptedVersion,
            acceptedAt,
            revokedAt,
            lastAction,
            variant,
            revision: doc.revision,
            revisions: null,
            acceptedRevision,
            effectiveAt: doc.effectiveAt,
            enforceAt: doc.enforceAt,
            path: doc.path,
            scopes: [...doc.scopes],
            upcoming: null,
        }
    })

    return [
        [
            'status',
            serializeValue({
                hasPendingConsent: pendingDocuments.length > 0,
                needsConsent: enforcedDocuments.length > 0,
                pendingDocuments,
                enforcedDocuments,
                documents,
            }),
        ],
    ]
}

const STATE_NAMES = [
    'before-effective',
    'grace-period',
    'enforced',
    'legacy-satisfied',
    'optional-legacy-opted-in',
    'per-doc-legacy-map',
    'explicit-revoke-blocks-legacy',
    'stale-version',
    'same-ts-tie-break',
    'non-applicable-excluded',
    'optional-excluded',
    'invalid-legacy-ignored',
] as const

oracleProperty<StateHistory, readonly Entry[]>({
    id: 'service/state-resolution',
    owns: ['packages/better-consent/src/service.ts'],
    law: {
        statement:
            'For every document timeline, event history, evaluation timestamp, and legacyAcceptedAt cutoff, evaluateConsentStatus computes active/enforced grace states, restricts legacy fallback to applicable required (or explicit allowLegacy) documents, ignores legacyAcceptedAt whenever an explicit event exists, invalidates stale versions, and excludes non-applicable or optional documents from pendingDocuments and enforcedDocuments.',
        authority: 'Spec §3.3 state derivation and grace period, AGENTS.md append-only consent rules.',
        limits: 'DB loading and batch writes are covered by ledger-idempotency.oracle.test.ts.',
    },
    histories: {
        arbitrary: stateHistoryArb,
        runs: 300,
        fixedSeeds: SEEDS,
        states: STATE_NAMES,
        constructed: [
            {
                name: 'grace-period-and-enforced',
                enters: ['before-effective', 'grace-period', 'enforced'],
                build: (base) => ({
                    ...base,
                    docs: [
                        { ...base.docs[0], required: true, applicable: true, effectiveAtMs: 3000, enforceAtMs: 4000 },
                        { ...base.docs[1], required: true, applicable: true, effectiveAtMs: 4000, enforceAtMs: 5000 },
                        { ...base.docs[2], required: true, applicable: true, effectiveAtMs: 1000, enforceAtMs: 3000 },
                    ],
                    events: [],
                    nowMs: 3000,
                    legacyMs: null,
                    legacyMode: 'single',
                    serialTie: false,
                }),
            },
            {
                name: 'legacy-satisfied',
                enters: ['legacy-satisfied'],
                build: (base) => ({
                    ...base,
                    docs: [
                        { ...base.docs[0], required: true, applicable: true, effectiveAtMs: 2000, enforceAtMs: 2000 },
                        base.docs[1],
                        base.docs[2],
                    ],
                    events: base.events.filter((e) => e.document !== 'terms'),
                    nowMs: 5000,
                    legacyMs: 2000,
                    legacyMode: 'single',
                    serialTie: false,
                }),
            },
            {
                name: 'optional-allow-legacy-and-map',
                enters: [
                    'optional-legacy-opted-in',
                    'per-doc-legacy-map',
                    'optional-excluded',
                    'non-applicable-excluded',
                ],
                build: (base) => ({
                    ...base,
                    docs: [
                        {
                            ...base.docs[0],
                            required: true,
                            allowLegacy: true,
                            applicable: false,
                            effectiveAtMs: 1000,
                            enforceAtMs: 1000,
                        },
                        {
                            ...base.docs[1],
                            required: false,
                            allowLegacy: true,
                            applicable: true,
                            effectiveAtMs: 1000,
                            enforceAtMs: 1000,
                        },
                        {
                            ...base.docs[2],
                            required: false,
                            allowLegacy: false,
                            applicable: true,
                            effectiveAtMs: 1000,
                            enforceAtMs: 1000,
                        },
                    ],
                    events: [],
                    nowMs: 5000,
                    legacyMs: 2000,
                    legacyMode: 'map',
                    serialTie: false,
                }),
            },
            {
                name: 'explicit-revoke-blocks-legacy',
                enters: ['explicit-revoke-blocks-legacy'],
                build: (base) => ({
                    ...base,
                    docs: [
                        {
                            ...base.docs[0],
                            required: true,
                            applicable: true,
                            version: 'v1',
                            effectiveAtMs: 2000,
                            enforceAtMs: 2000,
                        },
                        base.docs[1],
                        base.docs[2],
                    ],
                    events: [
                        {
                            document: 'terms',
                            version: 'v1',
                            action: 'revoke',
                            variant: null,
                            revision: null,
                            createdAtMs: 1500,
                            idTag: 'index',
                        },
                    ],
                    nowMs: 5000,
                    legacyMs: 4000,
                    legacyMode: 'single',
                    serialTie: false,
                }),
            },
            {
                name: 'stale-version-and-tie',
                enters: ['stale-version', 'same-ts-tie-break'],
                build: (base) => ({
                    ...base,
                    docs: [
                        {
                            ...base.docs[0],
                            required: true,
                            applicable: true,
                            version: 'v2',
                            effectiveAtMs: 1000,
                            enforceAtMs: 1000,
                        },
                        {
                            ...base.docs[1],
                            required: true,
                            applicable: true,
                            version: 'v2',
                            effectiveAtMs: 1000,
                            enforceAtMs: 1000,
                        },
                        base.docs[2],
                    ],
                    events: [
                        {
                            document: 'terms',
                            version: 'v1',
                            action: 'accept',
                            variant: null,
                            revision: null,
                            createdAtMs: 2000,
                            idTag: 'none',
                        },
                        {
                            document: 'privacy',
                            version: 'v2',
                            action: 'revoke',
                            variant: null,
                            revision: null,
                            createdAtMs: 2000,
                            idTag: 'num-10',
                        },
                        {
                            document: 'privacy',
                            version: 'v2',
                            action: 'accept',
                            variant: null,
                            revision: null,
                            createdAtMs: 2000,
                            idTag: 'num-9',
                        },
                    ],
                    nowMs: 3000,
                    legacyMs: null,
                    legacyMode: 'single',
                    serialTie: true,
                }),
            },
            {
                name: 'same-ts-missing-id-ties',
                enters: ['same-ts-tie-break'],
                build: (base) => ({
                    ...base,
                    docs: [
                        {
                            ...base.docs[0],
                            required: true,
                            applicable: true,
                            version: 'v1',
                            effectiveAtMs: 1000,
                            enforceAtMs: 1000,
                        },
                        base.docs[1],
                        {
                            ...base.docs[2],
                            required: false,
                            applicable: true,
                            version: 'v1',
                            effectiveAtMs: 1000,
                            enforceAtMs: 1000,
                        },
                    ],
                    events: [
                        {
                            document: 'terms',
                            version: 'v1',
                            action: 'accept',
                            variant: null,
                            revision: null,
                            createdAtMs: 2000,
                            idTag: 'none',
                        },
                        {
                            document: 'terms',
                            version: 'v1',
                            action: 'revoke',
                            variant: null,
                            revision: null,
                            createdAtMs: 2000,
                            idTag: 'none',
                        },
                        {
                            document: 'marketing',
                            version: 'v1',
                            action: 'accept',
                            variant: null,
                            revision: null,
                            createdAtMs: 2000,
                            idTag: 'index',
                        },
                        {
                            document: 'marketing',
                            version: 'v1',
                            action: 'revoke',
                            variant: null,
                            revision: null,
                            createdAtMs: 2000,
                            idTag: 'none',
                        },
                    ],
                    nowMs: 3000,
                    legacyMs: null,
                    legacyMode: 'single',
                    serialTie: false,
                }),
            },
            {
                name: 'excluded-and-invalid-legacy',
                enters: ['non-applicable-excluded', 'optional-excluded', 'invalid-legacy-ignored'],
                build: (base) => ({
                    ...base,
                    docs: [
                        { ...base.docs[0], required: true, applicable: false, effectiveAtMs: 1000, enforceAtMs: 1000 },
                        {
                            ...base.docs[1],
                            required: false,
                            allowLegacy: false,
                            applicable: true,
                            effectiveAtMs: 1000,
                            enforceAtMs: 1000,
                        },
                        { ...base.docs[2], required: true, applicable: true, effectiveAtMs: 1000, enforceAtMs: 1000 },
                    ],
                    events: [],
                    nowMs: 3000,
                    legacyMs: 'invalid',
                    legacyMode: 'single',
                    serialTie: false,
                }),
            },
        ],
    },
    reached: (history) => {
        const states = new Set<string>()
        if (history.legacyMode === 'map') states.add('per-doc-legacy-map')
        const docsById = new Set<string>()
        for (const ev of history.events) docsById.add(ev.document)
        for (const raw of history.docs) {
            const doc = normalizeDoc(raw)
            const effMs = doc.effectiveAt ? doc.effectiveAt.getTime() : null
            const enfMs = doc.enforceAt ? doc.enforceAt.getTime() : effMs
            if (effMs !== null && history.nowMs < effMs) states.add('before-effective')
            else if (enfMs !== null && history.nowMs < enfMs) states.add('grace-period')
            else if (enfMs !== null && history.nowMs >= enfMs) states.add('enforced')

            if (!doc.applicable) states.add('non-applicable-excluded')
            if (!doc.required) states.add('optional-excluded')
            const docLegacyMs = modelLegacyForDoc(history, doc.id)
            if (
                !docsById.has(doc.id) &&
                doc.applicable &&
                (doc.required || raw.allowLegacy) &&
                effMs !== null &&
                docLegacyMs !== null &&
                docLegacyMs >= effMs
            ) {
                states.add('legacy-satisfied')
                if (!doc.required && raw.allowLegacy) states.add('optional-legacy-opted-in')
            }
            const docEvents = history.events.filter((e) => e.document === doc.id)
            if (
                docEvents.some((e) => e.action === 'revoke') &&
                doc.applicable &&
                (doc.required || raw.allowLegacy) &&
                effMs !== null &&
                docLegacyMs !== null &&
                docLegacyMs >= effMs
            ) {
                states.add('explicit-revoke-blocks-legacy')
            }
            if (docEvents.some((e) => e.action === 'accept' && e.version !== doc.version)) {
                states.add('stale-version')
            }
            const seenTimes = new Set<number>()
            for (const e of docEvents) {
                if (seenTimes.has(e.createdAtMs)) states.add('same-ts-tie-break')
                seenTimes.add(e.createdAtMs)
            }
        }
        if (history.legacyMs === 'invalid') states.add('invalid-legacy-ignored')
        return [...states]
    },
    model: modelEvaluateStatus,
    driver: async (history, observe) => {
        const service = await loadService(observe)
        if (!service) return
        const docs = history.docs.map(normalizeDoc)
        const events = history.events.map((ev, index) => {
            const evId = resolveModelEventId(ev, index)
            return {
                ...(evId !== undefined ? { id: evId } : {}),
                userId: 'u_1',
                document: ev.document,
                version: ev.version,
                action: ev.action,
                variant: ev.variant,
                revision: ev.revision,
                createdAt: new Date(ev.createdAtMs),
            }
        })
        const legacyDate =
            history.legacyMs === null
                ? null
                : history.legacyMs === 'invalid'
                  ? new Date(Number.NaN)
                  : new Date(history.legacyMs)
        const legacyInput =
            history.legacyMode === 'map'
                ? new Map<string, Date | null>([
                      ['terms', legacyDate],
                      ['privacy', legacyDate],
                  ])
                : legacyDate
        try {
            const result = service.evaluateConsentStatus(
                docs,
                events,
                new Date(history.nowMs),
                legacyInput,
                history.serialTie ? { serial: true } : undefined,
            )
            observe('status', serializeValue(result))
        } catch (err) {
            observe('status', { threw: errorClass(err) })
        }
    },
    check: traceCheck('service/state-resolution'),
    calibrations: [
        {
            name: 'legacy fallback resurrects revoked consent',
            law: 'service/state-resolution',
            history: { constructed: 'explicit-revoke-blocks-legacy' },
            corrupt: (trace) =>
                replaceAt(trace, 'status', (current) => {
                    const obj = current as { needsConsent: boolean }
                    return { ...obj, needsConsent: false }
                }),
        },
        {
            name: 'grace period prematurely flips needsConsent true',
            law: 'service/state-resolution',
            history: { constructed: 'grace-period-and-enforced' },
            corrupt: (trace) =>
                replaceAt(trace, 'status', (current) => {
                    const obj = current as { pendingDocuments: string[] }
                    return { ...obj, pendingDocuments: [] }
                }),
        },
    ],
})

type RevisionMode = 'none' | 'single' | 'unique-map' | 'shared-map'
interface RevisionHistory {
    readonly mode: RevisionMode
    readonly variant: string | null | undefined
    readonly revision: string | null | undefined
}

const revisionHistoryArb: fc.Arbitrary<RevisionHistory> = fc.record({
    mode: fc.constantFrom<RevisionMode>('none', 'single', 'unique-map', 'shared-map'),
    variant: weighted(
        [2, fc.constant<string | null | undefined>(null)],
        [1, fc.constant<string | null | undefined>(undefined)],
        [
            3,
            fc.constantFrom<string | null | undefined>(
                'en',
                'ja',
                'fr',
                '',
                'toString',
                'exact-64',
                'too-long',
                'ctrl-low',
                'ctrl-del',
                'printable-edges',
                'non-string',
            ),
        ],
    ),
    revision: weighted(
        [2, fc.constant<string | null | undefined>(null)],
        [1, fc.constant<string | null | undefined>(undefined)],
        [
            4,
            fc.constantFrom<string | null | undefined>(
                'rev-single',
                'h-en',
                'h-ja',
                'h-shared',
                'wrong',
                '',
                'exact-512',
                'too-long-513',
                'ctrl-low',
                'ctrl-del',
                'printable-edges',
                'non-string',
            ),
        ],
    ),
})

function buildRevDoc(mode: RevisionMode): EvaluatedDocumentState {
    return {
        id: 'terms',
        version: 'v1',
        required: true,
        revocable: false,
        applicable: true,
        revision: mode === 'single' ? 'rev-single' : null,
        revisions:
            mode === 'unique-map'
                ? { en: 'h-en', ja: 'h-ja' }
                : mode === 'shared-map'
                  ? { en: 'h-shared', en_us: 'h-shared', ja: 'h-ja' }
                  : null,
        effectiveAt: null,
        enforceAt: null,
        path: null,
        scopes: [],
        upcoming: null,
    }
}

function resolveModelVariantInput(variant: string | null | undefined): unknown {
    if (variant === 'too-long') return 'v'.repeat(65)
    if (variant === 'exact-64') return 'v'.repeat(64)
    if (variant === 'ctrl-low') return 'a\x1fb'
    if (variant === 'ctrl-del') return 'a\x7fb'
    if (variant === 'printable-edges') return ' ~'
    if (variant === 'non-string') return 123
    return variant ?? null
}

function resolveModelRevisionInput(revision: string | null | undefined): unknown {
    if (revision === 'too-long-513') return 'r'.repeat(513)
    if (revision === 'exact-512') return 'r'.repeat(512)
    if (revision === 'ctrl-low') return 'a\x1fb'
    if (revision === 'ctrl-del') return 'a\x7fb'
    if (revision === 'printable-edges') return ' ~'
    if (revision === 'non-string') return 123
    return revision ?? null
}

function hasInvalidControl(value: string): boolean {
    for (let i = 0; i < value.length; i++) {
        const c = value.charCodeAt(i)
        if (c < 0x20 || c === 0x7f) return true
    }
    return false
}

function modelResolveRevision(history: RevisionHistory): readonly Entry[] {
    const rawVariant = resolveModelVariantInput(history.variant)
    if (
        rawVariant !== null &&
        (typeof rawVariant !== 'string' ||
            !rawVariant.length ||
            rawVariant.length > 64 ||
            hasInvalidControl(rawVariant))
    ) {
        return [
            [
                'result',
                {
                    threw: 'APIError',
                    statusCode: 400,
                    code: 'CONSENT_INVALID_VARIANT',
                    message: 'Invalid consent variant for document "terms"',
                },
            ],
        ]
    }
    const rawRevision = resolveModelRevisionInput(history.revision)
    if (
        rawRevision !== null &&
        (typeof rawRevision !== 'string' ||
            !rawRevision.length ||
            rawRevision.length > 512 ||
            hasInvalidControl(rawRevision))
    ) {
        return [
            [
                'result',
                {
                    threw: 'APIError',
                    statusCode: 400,
                    code: 'CONSENT_INVALID_REVISION',
                    message: 'Invalid consent revision for document "terms"',
                },
            ],
        ]
    }
    const doc = buildRevDoc(history.mode)
    if (doc.revisions !== null) {
        if (rawRevision === null) {
            return [
                [
                    'result',
                    {
                        threw: 'APIError',
                        statusCode: 409,
                        code: 'CONSENT_REVISION_MISMATCH',
                        message: 'Document "terms" requires a matching revision',
                    },
                ],
            ]
        }
        if (rawVariant !== null) {
            if (!Object.hasOwn(doc.revisions, rawVariant) || doc.revisions[rawVariant] !== rawRevision) {
                return [
                    [
                        'result',
                        {
                            threw: 'APIError',
                            statusCode: 409,
                            code: 'CONSENT_REVISION_MISMATCH',
                            message: `Revision mismatch for document "terms" variant "${rawVariant}"`,
                        },
                    ],
                ]
            }
            return [['result', { returned: { variant: rawVariant, revision: rawRevision } }]]
        }
        const matches = Object.entries(doc.revisions).filter(([, expected]) => expected === rawRevision)
        if (matches.length === 0) {
            return [
                [
                    'result',
                    {
                        threw: 'APIError',
                        statusCode: 409,
                        code: 'CONSENT_REVISION_MISMATCH',
                        message: 'Revision mismatch for document "terms"',
                    },
                ],
            ]
        }
        return [
            ['result', { returned: { variant: matches.length === 1 ? matches[0]![0] : null, revision: rawRevision } }],
        ]
    }
    if (doc.revision !== null) {
        if (rawRevision === null || rawRevision !== doc.revision) {
            return [
                [
                    'result',
                    {
                        threw: 'APIError',
                        statusCode: 409,
                        code: 'CONSENT_REVISION_MISMATCH',
                        message: 'Revision mismatch for document "terms"',
                    },
                ],
            ]
        }
        return [['result', { returned: { variant: rawVariant, revision: doc.revision } }]]
    }
    return [['result', { returned: { variant: rawVariant, revision: rawRevision } }]]
}

const REV_STATES = [
    'none-passthrough',
    'single-match',
    'single-mismatch',
    'map-variant-match',
    'map-inferred-variant',
    'map-ambiguous-variant',
    'map-prototype-key-rejected',
    'exact-64-variant',
    'invalid-variant-input',
    'exact-512-revision',
    'invalid-revision-input',
] as const

oracleProperty<RevisionHistory, readonly Entry[]>({
    id: 'service/revision-matching',
    owns: ['packages/better-consent/src/service.ts'],
    law: {
        statement:
            'For every document revision configuration and submitted (variant, revision), resolveRevisionAndVariant enforces 400 on invalid variant/revision types, bounds, and control characters, and 409 on missing, mismatched, or prototype-inherited revisions/variants while inferring unique variant matches cleanly.',
        authority: 'Spec §4.2 i18n text-hash validation.',
        limits: 'Multi-item batch atomicity is covered by ledger-idempotency.oracle.test.ts.',
    },
    histories: {
        arbitrary: revisionHistoryArb,
        runs: 220,
        fixedSeeds: SEEDS,
        states: REV_STATES,
        constructed: [
            {
                name: 'none',
                enters: ['none-passthrough'],
                build: () => ({ mode: 'none', variant: 'ja', revision: 'rev-single' }),
            },
            {
                name: 'single-ok',
                enters: ['single-match'],
                build: () => ({ mode: 'single', variant: 'ja', revision: 'rev-single' }),
            },
            {
                name: 'single-bad',
                enters: ['single-mismatch'],
                build: () => ({ mode: 'single', variant: null, revision: 'wrong' }),
            },
            {
                name: 'map-explicit',
                enters: ['map-variant-match'],
                build: () => ({ mode: 'unique-map', variant: 'ja', revision: 'h-ja' }),
            },
            {
                name: 'map-inferred',
                enters: ['map-inferred-variant'],
                build: () => ({ mode: 'unique-map', variant: null, revision: 'h-en' }),
            },
            {
                name: 'map-ambiguous',
                enters: ['map-ambiguous-variant'],
                build: () => ({ mode: 'shared-map', variant: null, revision: 'h-shared' }),
            },
            {
                name: 'map-proto',
                enters: ['map-prototype-key-rejected'],
                build: () => ({ mode: 'unique-map', variant: 'toString', revision: 'h-en' }),
            },
            {
                name: 'exact-64',
                enters: ['exact-64-variant'],
                build: () => ({ mode: 'none', variant: 'exact-64', revision: null }),
            },
            {
                name: 'bad-variant',
                enters: ['invalid-variant-input'],
                build: () => ({ mode: 'none', variant: 'too-long', revision: null }),
            },
            {
                name: 'bad-variant-ctrl-low',
                enters: ['invalid-variant-input'],
                build: () => ({ mode: 'none', variant: 'ctrl-low', revision: null }),
            },
            {
                name: 'bad-variant-ctrl-del',
                enters: ['invalid-variant-input'],
                build: () => ({ mode: 'none', variant: 'ctrl-del', revision: null }),
            },
            {
                name: 'bad-variant-non-str',
                enters: ['invalid-variant-input'],
                build: () => ({ mode: 'none', variant: 'non-string', revision: null }),
            },
            {
                name: 'exact-512-rev',
                enters: ['exact-512-revision'],
                build: () => ({ mode: 'none', variant: null, revision: 'exact-512' }),
            },
            {
                name: 'printable-edges-ok',
                enters: ['none-passthrough'],
                build: () => ({ mode: 'none', variant: 'printable-edges', revision: 'printable-edges' }),
            },
            {
                name: 'bad-rev-empty',
                enters: ['invalid-revision-input'],
                build: () => ({ mode: 'none', variant: null, revision: '' }),
            },
            {
                name: 'bad-rev-513',
                enters: ['invalid-revision-input'],
                build: () => ({ mode: 'none', variant: null, revision: 'too-long-513' }),
            },
            {
                name: 'bad-rev-ctrl-low',
                enters: ['invalid-revision-input'],
                build: () => ({ mode: 'none', variant: null, revision: 'ctrl-low' }),
            },
            {
                name: 'bad-rev-ctrl-del',
                enters: ['invalid-revision-input'],
                build: () => ({ mode: 'none', variant: null, revision: 'ctrl-del' }),
            },
            {
                name: 'bad-rev-non-str',
                enters: ['invalid-revision-input'],
                build: () => ({ mode: 'none', variant: null, revision: 'non-string' }),
            },
        ],
    },
    reached: (history) => {
        const states: string[] = []
        const rawVar = resolveModelVariantInput(history.variant)
        const varBad =
            rawVar !== null &&
            (typeof rawVar !== 'string' || !rawVar.length || rawVar.length > 64 || hasInvalidControl(rawVar))
        const rawRev = resolveModelRevisionInput(history.revision)
        const revBad =
            !varBad &&
            rawRev !== null &&
            (typeof rawRev !== 'string' || !rawRev.length || rawRev.length > 512 || hasInvalidControl(rawRev))
        if (history.variant === 'exact-64' && !revBad) states.push('exact-64-variant')
        if (varBad) states.push('invalid-variant-input')
        if (history.revision === 'exact-512' && !varBad) states.push('exact-512-revision')
        if (revBad) states.push('invalid-revision-input')
        if (!varBad && !revBad) {
            if (history.mode === 'none') states.push('none-passthrough')
            if (history.mode === 'single' && history.revision === 'rev-single') states.push('single-match')
            if (history.mode === 'single' && history.revision !== 'rev-single') states.push('single-mismatch')
            if (history.mode === 'unique-map' && history.variant === 'ja' && history.revision === 'h-ja') {
                states.push('map-variant-match')
            }
            if (history.mode === 'unique-map' && !history.variant && history.revision === 'h-en') {
                states.push('map-inferred-variant')
            }
            if (history.mode === 'shared-map' && !history.variant && history.revision === 'h-shared') {
                states.push('map-ambiguous-variant')
            }
            if ((history.mode === 'unique-map' || history.mode === 'shared-map') && history.variant === 'toString') {
                states.push('map-prototype-key-rejected')
            }
        }
        return states
    },
    model: modelResolveRevision,
    driver: async (history, observe) => {
        const service = await loadService(observe)
        if (!service) return
        const variantArg = resolveModelVariantInput(history.variant) as string | null
        const revisionArg = resolveModelRevisionInput(history.revision) as string | null
        observe(
            'result',
            await settledDetailed(() =>
                service.resolveRevisionAndVariant(buildRevDoc(history.mode), variantArg, revisionArg),
            ),
        )
    },
    check: traceCheck('service/revision-matching'),
    calibrations: [
        {
            name: 'inherited property accepted as variant',
            law: 'service/revision-matching',
            history: { constructed: 'map-proto' },
            corrupt: (trace) =>
                replaceAt(trace, 'result', () => ({ returned: { variant: 'toString', revision: 'h-en' } })),
        },
        {
            name: 'oversized variant accepted',
            law: 'service/revision-matching',
            history: { constructed: 'bad-variant' },
            corrupt: (trace) => replaceAt(trace, 'result', () => ({ returned: { variant: 'x', revision: null } })),
        },
    ],
})
