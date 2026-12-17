/*
This oracle owns append-only consent mutations, two-phase atomicity, idempotency, Just-in-Time
assertions, keyset audit pagination, legacy fallbacks, row loading, and consent transfer in
`packages/better-consent/src/service.ts`, custom evidence validation/resolvers in
`packages/better-consent/src/fields.ts`, and isolated hooks in `packages/better-consent/src/lifecycle.ts`.

```ts
const accept = await service.acceptConsent(adapter, logger, session, headers, body, now)
const revoke = await service.revokeConsent(adapter, logger, session, headers, body, now)
const fields = await prepareFields(schemaFields, rawInput, resolveCtx, { maxBytes })
```

The laws.
1. `ledger/mutations-and-idempotency`: For every mutation sequence, every batch validates all items
   (existence, duplicates, applicability, active window, version, revision, revocability, Standard Schema
   fields, managed resolvers, maxBytes, and before-hooks) in Phase 1 before appending ANY row in Phase 2,
   keeping committed rows strictly unchanged on failure. Repeated accepts of the active version or repeated
   revokes of an already-unaccepted document append zero rows (`changed: false`, `hooks.status === 'skipped'`).
   Same-timestamp writes advance `createdAt` monotonically per document. Impersonated sessions throw `403
   CONSENT_IMPERSONATION_FORBIDDEN` unless `allowImpersonation: true`. After-hooks receive
   `structuredClone`-isolated inputs and never roll back committed rows when they throw, reporting `hooks:
   { status: 'failed', failed: [...] }` and calling `onHookError` (shielded from throwing).
2. `service/boundaries-and-legacy`: For every service boundary case (`limits` defaults and bounds, `hooks`
   omission, null session fast-fail, `resolveDocuments` and explicit-context `getStatusForActor`, static
   and async `resolveLegacyDate`, accepting on `legacyAccepted`, revoking across version upgrades and
   revision fallback chains, monotonic `now <= prev`, `variant` length limits, `assertConsentForActor`
   scopes and grace periods, `listUserConsents` defaults/cursors/filters, `transferUserConsents`
   deduplication and partial custom columns, and `loadUserConsentRows` 500-page chunking, 200-page cap,
   stuck-cursor bailout, and UTF-8 ID tiebreaking), production matches the specification model identically.
3. `fields/validation-and-normalization`: `validateAndWrapCustomFields`, `prepareFields`, `presentFields`,
   `normalizeJsonValue`, `normalizeRevisionsMap`, `matchesFieldType`, and `wrapJsonFieldOutput` reject cyclic,
   non-finite, sparse, accessor, oversized, or prototype-polluting inputs with `400`, apply validators/resolvers
   deterministically, hide `returned: false` columns, and preserve ISO date strings inside JSON columns.

How the oracle knows.
An independent state machine maintains the append-only event log, computes active statuses, resolver and
hook invocations, full returned records/statuses, and validation outcomes step by step, and checks both
returned results and raw memory-DB snapshots (confirming prefix immutability on every step).

Limits.
Pure status derivation without writes is isolated in `state-resolution.oracle.test.ts`. DB keyset cursor
encoding internals also live in `context-and-releases.oracle.test.ts`.
*/
import type { DBAdapter, Where } from '@better-auth/core/db/adapter'
import { oracleProperty } from '@tanstack/oracles'
import { APIError } from 'better-auth/api'
import * as fc from 'fast-check'
import * as v from 'valibot'
import * as z from 'zod'

import type {
    ConsentAction,
    ConsentAfterHook,
    ConsentFields,
    ConsentHookErrorEvent,
    ConsentRecord,
    ConsentStatus,
} from '../../packages/better-consent/src/types'
import {
    createMemoryDb,
    createTestLogger,
    errorClass,
    replaceAt,
    SEEDS,
    settled,
    traceCheck,
    weighted,
    type Entry,
    type Observe,
} from './support'

function sanitizeObserveDates(value: unknown, seen = new WeakSet<object>()): unknown {
    if (value instanceof Date) {
        return { __date: Number.isFinite(value.getTime()) ? value.toISOString() : 'Invalid Date' }
    }
    if (value === null || typeof value !== 'object') return value
    if (seen.has(value)) return '[Circular]'
    seen.add(value)
    if (Array.isArray(value)) return value.map((item) => sanitizeObserveDates(item, seen))
    const out: Record<string, unknown> = {}
    for (const [key, entry] of Object.entries(value)) {
        out[key] = sanitizeObserveDates(entry, seen)
    }
    return out
}

async function settledField<T>(
    fn: () => T | Promise<T>,
): Promise<
    | { returned: unknown }
    | { threw: 'APIError'; statusCode: number; code: string | null; message: string }
    | { threw: string; message: string }
> {
    try {
        return { returned: sanitizeObserveDates(await fn()) }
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

type DetailedOutcome =
    | { readonly returned: unknown }
    | {
          readonly threw: 'APIError'
          readonly statusCode: number
          readonly code: string | null
          readonly message: string
          readonly missingDocuments?: readonly string[]
      }
    | { readonly threw: string; readonly message: string }

async function settledDetailed<T>(fn: () => T | Promise<T>): Promise<DetailedOutcome> {
    try {
        return { returned: sanitizeObserveDates(await fn()) }
    } catch (error) {
        if (error instanceof APIError) {
            const body = error.body as { code?: unknown; message?: unknown; missingDocuments?: unknown } | undefined
            const rawMissing = body?.missingDocuments
            const missingDocuments =
                Array.isArray(rawMissing) && rawMissing.every((item): item is string => typeof item === 'string')
                    ? [...rawMissing]
                    : undefined
            return {
                threw: 'APIError',
                statusCode: error.statusCode,
                code: typeof body?.code === 'string' ? body.code : null,
                message: typeof body?.message === 'string' ? body.message : error.message,
                ...(missingDocuments !== undefined ? { missingDocuments } : {}),
            }
        }
        return {
            threw: errorClass(error),
            message: error instanceof Error ? error.message : String(error),
        }
    }
}

function normalizeLedgerError(outcome: DetailedOutcome): DetailedOutcome {
    if (
        'threw' in outcome &&
        outcome.threw === 'APIError' &&
        'code' in outcome &&
        outcome.code === 'CONSENT_INVALID_FIELDS'
    ) {
        return {
            threw: 'APIError',
            statusCode: outcome.statusCode,
            code: outcome.code,
            message: outcome.message.length > 0 ? '<fields-validation-error>' : '',
        }
    }
    return outcome
}

function summarizeRecord(rec: ConsentRecord<ConsentFields<unknown>, string, string | null>) {
    if (Object.hasOwn(rec, 'hiddenToken')) throw new Error('Leaked hiddenToken')
    const raw = rec as unknown as Record<string, unknown>
    return {
        hasId: typeof rec.id === 'string' && rec.id.length > 0,
        userId: rec.userId,
        document: rec.document,
        version: rec.version,
        action: rec.action,
        variant: rec.variant,
        revision: rec.revision,
        createdAtMs: rec.createdAt.getTime(),
        source: raw['source'] ?? null,
        note: raw['note'] ?? null,
        regionTag: raw['regionTag'] ?? null,
    }
}

function mkSess(uid: string) {
    return {
        session: {
            id: `${uid}_sess`,
            userId: uid,
            expiresAt: new Date(100_000),
            createdAt: new Date(1000),
            updatedAt: new Date(1000),
            token: `t_${uid}`,
        },
        user: {
            id: uid,
            createdAt: new Date(1000),
            updatedAt: new Date(1000),
            email: `${uid}@test`,
            emailVerified: false,
            name: uid,
        },
    }
}

function makeLoadMockRow(id: string, createdAtMs: number) {
    return {
        id,
        userId: 'u1',
        document: 'terms',
        version: 'v1',
        action: 'accept' as const,
        variant: null,
        revision: null,
        createdAt: new Date(createdAtMs),
    }
}

function extractSessionId(session: unknown): string | null {
    if (!session || typeof session !== 'object') return null
    const inner = (session as { session?: unknown }).session
    if (!inner || typeof inner !== 'object') return null
    const id = (inner as { id?: unknown }).id
    return typeof id === 'string' ? id : null
}

function summarizeStatus(status: ConsentStatus) {
    return {
        hasPendingConsent: status.hasPendingConsent,
        needsConsent: status.needsConsent,
        pendingDocuments: status.pendingDocuments,
        enforcedDocuments: status.enforcedDocuments,
        documents: status.documents.map((d) => ({
            document: d.document,
            version: d.version,
            required: d.required,
            revocable: d.revocable,
            applicable: d.applicable,
            active: d.active,
            enforced: d.enforced,
            accepted: d.accepted,
            legacyAccepted: d.legacyAccepted,
            acceptedVersion: d.acceptedVersion,
            acceptedAtMs: d.acceptedAt?.getTime() ?? null,
            revokedAtMs: d.revokedAt?.getTime() ?? null,
            lastAction: d.lastAction,
            variant: d.variant,
            revision: d.revision,
            acceptedRevision: d.acceptedRevision,
        })),
    }
}

function captureSyncError(fn: () => unknown): string {
    try {
        fn()
        return 'NO_ERR'
    } catch (err) {
        return err instanceof Error ? err.message : String(err)
    }
}

const makeSession = (impersonated: boolean) => ({
    user: { id: 'alice', email: 'alice@example.com', createdAt: new Date(500) },
    session: { id: 'sess_1', userId: 'alice', ...(impersonated ? { impersonatedBy: 'admin_1' } : {}) },
})

async function loadModules(observe: Observe) {
    try {
        const [schema, fields, lifecycle, service] = await Promise.all([
            import('../../packages/better-consent/src/schema'),
            import('../../packages/better-consent/src/fields'),
            import('../../packages/better-consent/src/lifecycle'),
            import('../../packages/better-consent/src/service'),
        ])
        return { schema, fields, lifecycle, service }
    } catch (error) {
        observe('module load', { threw: error instanceof Error ? error.constructor.name : typeof error })
        return undefined
    }
}

type OpItemKind = 'valid' | 'wrong-version' | 'wrong-revision' | 'unknown-doc' | 'invalid-field' | 'spoof-managed'
type OpSpec =
    | {
          readonly kind: 'accept'
          readonly items: readonly {
              readonly doc: 'terms' | 'marketing' | 'euOnly' | 'upcoming' | 'unknown'
              readonly mode: OpItemKind
              readonly note: string
              readonly mutateHook: boolean
          }[]
          readonly impersonated: boolean
          readonly beforeRejects: boolean
          readonly afterFails: boolean
          readonly atMs: number
      }
    | {
          readonly kind: 'revoke'
          readonly items: readonly {
              readonly doc: 'terms' | 'marketing' | 'unknown'
              readonly badVersion: boolean
              readonly invalidVariant: boolean
          }[]
          readonly impersonated: boolean
          readonly beforeFailsGeneric: boolean
          readonly afterFails: boolean
          readonly onHookErrorThrows: boolean
          readonly atMs: number
      }
    | {
          readonly kind: 'assert'
          readonly target: 'all' | 'marketing' | 'scope-comms' | 'unknown' | 'grace'
          readonly atMs: number
      }
    | {
          readonly kind: 'list'
          readonly limit: number
          readonly filterMarketing: boolean
          readonly actionFilter: 'all' | 'accept' | 'revoke'
      }
    | {
          readonly kind: 'transfer'
          readonly sameUser: boolean
          readonly subsetMarketing: boolean
          readonly afterFails: boolean
      }

interface LedgerHistory {
    readonly allowImpersonation: boolean | undefined
    readonly region: 'EU' | 'US'
    readonly ops: readonly OpSpec[]
}

const acceptItemArb = fc.record({
    doc: fc.constantFrom<'terms' | 'marketing' | 'euOnly' | 'upcoming' | 'unknown'>(
        'terms',
        'marketing',
        'euOnly',
        'upcoming',
        'unknown',
    ),
    mode: weighted(
        [6, fc.constant<OpItemKind>('valid')],
        [1, fc.constant<OpItemKind>('wrong-version')],
        [1, fc.constant<OpItemKind>('wrong-revision')],
        [1, fc.constant<OpItemKind>('invalid-field')],
        [1, fc.constant<OpItemKind>('spoof-managed')],
    ),
    note: fc.constantFrom('  alpha  ', 'beta', 'toolong-'.repeat(40)),
    mutateHook: fc.boolean(),
})

const revokeItemArb = fc.record({
    doc: fc.constantFrom<'terms' | 'marketing' | 'unknown'>('terms', 'marketing', 'unknown'),
    badVersion: fc.boolean(),
    invalidVariant: fc.boolean(),
})

const opSpecArb: fc.Arbitrary<OpSpec> = weighted(
    [
        4,
        fc.record({
            kind: fc.constant<'accept'>('accept'),
            items: fc.array(acceptItemArb, { minLength: 0, maxLength: 3 }),
            impersonated: fc.boolean(),
            beforeRejects: fc.boolean(),
            afterFails: fc.boolean(),
            atMs: fc.constantFrom(5000, 5000, 6000),
        }),
    ],
    [
        3,
        fc.record({
            kind: fc.constant<'revoke'>('revoke'),
            items: fc.array(revokeItemArb, { minLength: 1, maxLength: 2 }),
            impersonated: fc.boolean(),
            beforeFailsGeneric: fc.boolean(),
            afterFails: fc.boolean(),
            onHookErrorThrows: fc.boolean(),
            atMs: fc.constantFrom(5000, 6000, 7000),
        }),
    ],
    [
        1,
        fc.record({
            kind: fc.constant<'assert'>('assert'),
            target: fc.constantFrom<'all' | 'marketing' | 'scope-comms' | 'unknown' | 'grace'>(
                'all',
                'marketing',
                'scope-comms',
                'unknown',
                'grace',
            ),
            atMs: fc.constantFrom(5000, 7000),
        }),
    ],
    [
        1,
        fc.record({
            kind: fc.constant<'list'>('list'),
            limit: fc.constantFrom(1, 2, 10),
            filterMarketing: fc.boolean(),
            actionFilter: fc.constantFrom<'all' | 'accept' | 'revoke'>('all', 'accept', 'revoke'),
        }),
    ],
    [
        1,
        fc.record({
            kind: fc.constant<'transfer'>('transfer'),
            sameUser: fc.boolean(),
            subsetMarketing: fc.boolean(),
            afterFails: fc.boolean(),
        }),
    ],
)

const ledgerHistoryArb: fc.Arbitrary<LedgerHistory> = fc.record({
    allowImpersonation: fc.constantFrom<boolean | undefined>(undefined, false, true),
    region: fc.constantFrom<'EU' | 'US'>('EU', 'US'),
    ops: fc.array(opSpecArb, { minLength: 1, maxLength: 5 }),
})

interface StoredRowModel {
    readonly document: string
    readonly version: string
    readonly action: ConsentAction
    readonly variant: string | null
    readonly revision: string | null
    readonly source: string
    readonly note: string | null
    readonly regionTag: string
    readonly createdAtMs: number
}

function modelLedger(h: LedgerHistory): readonly Entry[] {
    const aliceRows: StoredRowModel[] = []
    const bobRows: StoredRowModel[] = []
    const out: Entry[] = []
    const latestMsByDoc = new Map<string, number>()

    const docConfig = {
        terms: {
            version: 'v1',
            rev: 'r1',
            required: true,
            revocable: false,
            applicable: true,
            effMs: 1000,
            enfMs: 1000,
            scopes: ['app'],
        },
        marketing: {
            version: 'v1',
            rev: null,
            required: false,
            revocable: true,
            applicable: true,
            effMs: 1000,
            enfMs: 1000,
            scopes: ['comms'],
        },
        euOnly: {
            version: 'v1',
            rev: null,
            required: true,
            revocable: true,
            applicable: h.region === 'EU',
            effMs: 1000,
            enfMs: 1000,
            scopes: ['eu'],
        },
        upcoming: {
            version: 'v2',
            rev: null,
            required: false,
            revocable: true,
            applicable: true,
            effMs: 20_000,
            enfMs: 25_000,
            scopes: [],
        },
    } as const

    const toModelRecord = (row: StoredRowModel, userId: string) => ({
        hasId: true,
        userId,
        document: row.document,
        version: row.version,
        action: row.action,
        variant: row.variant,
        revision: row.revision,
        createdAtMs: row.createdAtMs,
        source: row.source,
        note: row.note,
        regionTag: row.regionTag,
    })

    const getLatest = (docId: keyof typeof docConfig) => {
        const matching = aliceRows.filter((r) => r.document === docId)
        return matching.at(-1)
    }

    const isAccepted = (docId: keyof typeof docConfig) => {
        const cfg = docConfig[docId]
        const latest = getLatest(docId)
        return latest ? latest.action === 'accept' && latest.version === cfg.version : false
    }

    const computeStatus = (nowMs: number) => {
        const pendingDocuments: string[] = []
        const enforcedDocuments: string[] = []
        const documents = (Object.keys(docConfig) as (keyof typeof docConfig)[]).map((docId) => {
            const c = docConfig[docId]
            const latest = getLatest(docId)
            const active = nowMs >= c.effMs
            const enforced = active && nowMs >= c.enfMs
            const accepted = latest ? latest.action === 'accept' && latest.version === c.version : false
            if (c.applicable && c.required && active && !accepted) pendingDocuments.push(docId)
            if (c.applicable && c.required && enforced && !accepted) enforcedDocuments.push(docId)
            return {
                document: docId,
                version: c.version,
                required: c.required,
                revocable: c.revocable,
                applicable: c.applicable,
                active,
                enforced,
                accepted,
                legacyAccepted: false,
                acceptedVersion: latest?.action === 'accept' ? latest.version : null,
                acceptedAtMs: latest?.action === 'accept' ? latest.createdAtMs : null,
                revokedAtMs: latest?.action === 'revoke' ? latest.createdAtMs : null,
                lastAction: latest ? latest.action : null,
                variant: latest ? latest.variant : null,
                revision: c.rev,
                acceptedRevision: latest?.action === 'accept' ? latest.revision : null,
            }
        })
        return {
            hasPendingConsent: pendingDocuments.length > 0,
            needsConsent: enforcedDocuments.length > 0,
            pendingDocuments,
            enforcedDocuments,
            documents,
        }
    }

    const impersonationBlocked = h.allowImpersonation !== true

    for (let idx = 0; idx < h.ops.length; idx++) {
        const op = h.ops[idx]!
        const prefixSnapshot = JSON.stringify(aliceRows)

        if (op.kind === 'accept') {
            const xReq = `accept-${idx}`
            const ctxObj = { region: h.region }
            const callbacks: unknown[] = []
            const hookErrors: unknown[] = []

            if (op.impersonated && impersonationBlocked) {
                out.push([
                    `op[${idx}]`,
                    {
                        threw: 'APIError',
                        statusCode: 403,
                        code: 'CONSENT_IMPERSONATION_FORBIDDEN',
                        message: 'Impersonated sessions cannot accept or revoke user consent',
                        callbacks,
                        hookErrors,
                    },
                ])
                out.push([`prefix[${idx}]`, JSON.stringify(aliceRows) === prefixSnapshot])
                continue
            }
            if (op.items.length === 0) {
                out.push([
                    `op[${idx}]`,
                    {
                        threw: 'APIError',
                        statusCode: 400,
                        code: 'CONSENT_INVALID_BATCH',
                        message: 'Consent batch must contain between 1 and 10 documents',
                        callbacks,
                        hookErrors,
                    },
                ])
                out.push([`prefix[${idx}]`, JSON.stringify(aliceRows) === prefixSnapshot])
                continue
            }
            let error: DetailedOutcome | undefined
            const seen = new Set<string>()
            for (const item of op.items) {
                if (item.doc === 'unknown' || item.mode === 'unknown-doc') {
                    error = {
                        threw: 'APIError',
                        statusCode: 400,
                        code: 'CONSENT_UNKNOWN_DOCUMENT',
                        message: 'Unknown consent document: unknown',
                    }
                    break
                }
                if (seen.has(item.doc)) {
                    error = {
                        threw: 'APIError',
                        statusCode: 400,
                        code: 'CONSENT_DUPLICATE_DOCUMENT',
                        message: `Duplicate consent document in batch: ${item.doc}`,
                    }
                    break
                }
                seen.add(item.doc)
            }

            const pendingWrites: {
                docId: keyof typeof docConfig
                version: string
                revision: string | null
                note: string
                regionTag: string
            }[] = []
            if (error === undefined) {
                for (const item of op.items) {
                    const docId = item.doc as keyof typeof docConfig
                    const cfg = docConfig[docId]
                    if (!cfg.applicable) {
                        error = {
                            threw: 'APIError',
                            statusCode: 400,
                            code: 'CONSENT_NOT_APPLICABLE',
                            message: `Document "${docId}" is not applicable to this user context`,
                        }
                        break
                    }
                    if (op.atMs < cfg.effMs) {
                        error = {
                            threw: 'APIError',
                            statusCode: 409,
                            code: 'CONSENT_NOT_ACTIVE',
                            message: `Document "${docId}" is not yet effective`,
                        }
                        break
                    }
                    if (item.mode === 'wrong-version') {
                        error = {
                            threw: 'APIError',
                            statusCode: 409,
                            code: 'CONSENT_VERSION_MISMATCH',
                            message: `Expected version "${cfg.version}" for document "${docId}"`,
                        }
                        break
                    }
                    if (item.mode === 'wrong-revision' && cfg.rev !== null) {
                        error = {
                            threw: 'APIError',
                            statusCode: 409,
                            code: 'CONSENT_REVISION_MISMATCH',
                            message: `Revision mismatch for document "${docId}"`,
                        }
                        break
                    }
                    if (item.mode === 'spoof-managed' || item.mode === 'invalid-field' || item.note.length > 100) {
                        error = {
                            threw: 'APIError',
                            statusCode: 400,
                            code: 'CONSENT_INVALID_FIELDS',
                            message: '<fields-validation-error>',
                        }
                        break
                    }
                    const resolvedRev = cfg.rev !== null ? cfg.rev : item.mode === 'wrong-revision' ? 'wrong-rev' : null
                    callbacks.push({
                        kind: 'resolve',
                        document: docId,
                        version: cfg.version,
                        action: 'accept',
                        variant: null,
                        revision: resolvedRev,
                        userId: 'alice',
                        hasSession: true,
                        xReq,
                        context: ctxObj,
                    })
                    if (!isAccepted(docId)) {
                        pendingWrites.push({
                            docId,
                            version: cfg.version,
                            revision: resolvedRev,
                            note: item.note.trim(),
                            regionTag: `${h.region}:banner`,
                        })
                    }
                }
            }

            if (error !== undefined) {
                out.push([`op[${idx}]`, { ...error, callbacks, hookErrors }])
            } else if (pendingWrites.length === 0) {
                out.push([
                    `op[${idx}]`,
                    {
                        returned: {
                            output: 'ok',
                            changed: false,
                            records: [],
                            status: computeStatus(op.atMs),
                            hooks: { status: 'skipped', failed: [] },
                        },
                        callbacks,
                        hookErrors,
                    },
                ])
            } else {
                callbacks.push({
                    kind: 'before',
                    operation: 'accept',
                    userId: 'alice',
                    hasSession: true,
                    xReq,
                    context: ctxObj,
                    items: pendingWrites.map((p) => ({
                        document: p.docId,
                        version: p.version,
                        action: 'accept',
                        variant: null,
                        revision: p.revision,
                        fields: {
                            hiddenToken: 'secret',
                            note: p.note,
                            regionTag: p.regionTag,
                            source: 'banner',
                        },
                    })),
                })

                if (op.beforeRejects) {
                    out.push([
                        `op[${idx}]`,
                        {
                            threw: 'APIError',
                            statusCode: 400,
                            code: 'BEFORE_ABORT',
                            message: 'Before hook rejected',
                            callbacks,
                            hookErrors,
                        },
                    ])
                } else {
                    const inserted: StoredRowModel[] = []
                    for (const p of pendingWrites) {
                        const prevMs = latestMsByDoc.get(p.docId)
                        const createdAtMs = prevMs !== undefined && prevMs >= op.atMs ? prevMs + 1 : op.atMs
                        latestMsByDoc.set(p.docId, createdAtMs)
                        const row: StoredRowModel = {
                            document: p.docId,
                            version: p.version,
                            action: 'accept',
                            variant: null,
                            revision: p.revision,
                            source: 'banner',
                            note: p.note,
                            regionTag: p.regionTag,
                            createdAtMs,
                        }
                        aliceRows.push(row)
                        inserted.push(row)
                    }
                    const records = inserted.map((r) => toModelRecord(r, 'alice'))
                    const nextStatus = computeStatus(op.atMs)
                    callbacks.push({
                        kind: 'after',
                        operation: 'accept',
                        userId: 'alice',
                        hasSession: true,
                        xReq,
                        xTainted: null,
                        context: ctxObj,
                        output: 'ok',
                        records,
                        status: nextStatus,
                    })
                    if (op.afterFails) {
                        hookErrors.push({
                            operation: 'accept',
                            userId: 'alice',
                            hook: 'accept.after',
                            errorMessage: 'after failed',
                        })
                    }
                    out.push([
                        `op[${idx}]`,
                        {
                            returned: {
                                output: 'ok',
                                changed: true,
                                records,
                                status: nextStatus,
                                hooks: op.afterFails
                                    ? { status: 'failed', failed: ['accept.after'] }
                                    : { status: 'completed', failed: [] },
                            },
                            callbacks,
                            hookErrors,
                        },
                    ])
                }
            }
            const beforeParsed = JSON.parse(prefixSnapshot) as StoredRowModel[]
            out.push([
                `prefix[${idx}]`,
                aliceRows.length >= beforeParsed.length &&
                    beforeParsed.every((r, i) => JSON.stringify(r) === JSON.stringify(aliceRows[i])),
            ])
        } else if (op.kind === 'revoke') {
            const xReq = `revoke-${idx}`
            const ctxObj = { region: h.region }
            const callbacks: unknown[] = []
            const hookErrors: unknown[] = []

            if (op.impersonated && impersonationBlocked) {
                out.push([
                    `op[${idx}]`,
                    {
                        threw: 'APIError',
                        statusCode: 403,
                        code: 'CONSENT_IMPERSONATION_FORBIDDEN',
                        message: 'Impersonated sessions cannot accept or revoke user consent',
                        callbacks,
                        hookErrors,
                    },
                ])
                out.push([`prefix[${idx}]`, true])
                continue
            }
            let error: DetailedOutcome | undefined
            const seen = new Set<string>()
            for (const item of op.items) {
                if (item.doc === 'unknown') {
                    error = {
                        threw: 'APIError',
                        statusCode: 400,
                        code: 'CONSENT_UNKNOWN_DOCUMENT',
                        message: 'Unknown consent document: unknown',
                    }
                    break
                }
                if (seen.has(item.doc)) {
                    error = {
                        threw: 'APIError',
                        statusCode: 400,
                        code: 'CONSENT_DUPLICATE_DOCUMENT',
                        message: `Duplicate consent document in batch: ${item.doc}`,
                    }
                    break
                }
                seen.add(item.doc)
            }
            const pendingWrites: {
                docId: keyof typeof docConfig
                version: string
                revision: string | null
                regionTag: string
            }[] = []
            if (error === undefined) {
                for (const item of op.items) {
                    const docId = item.doc as keyof typeof docConfig
                    const cfg = docConfig[docId]
                    if (!cfg.revocable) {
                        error = {
                            threw: 'APIError',
                            statusCode: 400,
                            code: 'CONSENT_NOT_REVOCABLE',
                            message: `Document "${docId}" is not revocable`,
                        }
                        break
                    }
                    const latest = getLatest(docId)
                    const acceptedVersion = latest?.action === 'accept' ? latest.version : null
                    const targetVersion = acceptedVersion ?? cfg.version
                    if (item.badVersion) {
                        error = {
                            threw: 'APIError',
                            statusCode: 409,
                            code: 'CONSENT_VERSION_MISMATCH',
                            message: `Version mismatch when revoking document "${docId}"`,
                        }
                        break
                    }
                    if (item.invalidVariant) {
                        error = {
                            threw: 'APIError',
                            statusCode: 400,
                            code: 'CONSENT_INVALID_VARIANT',
                            message: `Invalid consent variant for document "${docId}"`,
                        }
                        break
                    }
                    const resolvedRev = (latest?.action === 'accept' ? latest.revision : null) ?? cfg.rev
                    callbacks.push({
                        kind: 'resolve',
                        document: docId,
                        version: targetVersion,
                        action: 'revoke',
                        variant: null,
                        revision: resolvedRev,
                        userId: 'alice',
                        hasSession: true,
                        xReq,
                        context: ctxObj,
                    })
                    if (isAccepted(docId)) {
                        pendingWrites.push({
                            docId,
                            version: targetVersion,
                            revision: resolvedRev,
                            regionTag: `${h.region}:settings`,
                        })
                    }
                }
            }
            if (error !== undefined) {
                out.push([`op[${idx}]`, { ...error, callbacks, hookErrors }])
            } else if (pendingWrites.length === 0) {
                out.push([
                    `op[${idx}]`,
                    {
                        returned: {
                            output: 'ok',
                            changed: false,
                            records: [],
                            status: computeStatus(op.atMs),
                            hooks: { status: 'skipped', failed: [] },
                        },
                        callbacks,
                        hookErrors,
                    },
                ])
            } else {
                callbacks.push({
                    kind: 'before',
                    operation: 'revoke',
                    userId: 'alice',
                    hasSession: true,
                    xReq,
                    context: ctxObj,
                    items: pendingWrites.map((p) => ({
                        document: p.docId,
                        version: p.version,
                        action: 'revoke',
                        variant: null,
                        revision: p.revision,
                        fields: {
                            hiddenToken: 'secret',
                            note: null,
                            regionTag: p.regionTag,
                            source: 'settings',
                        },
                    })),
                })

                if (op.beforeFailsGeneric) {
                    out.push([
                        `op[${idx}]`,
                        {
                            threw: 'APIError',
                            statusCode: 500,
                            code: 'CONSENT_HOOK_FAILED',
                            message: 'Consent before hook failed',
                            callbacks,
                            hookErrors,
                        },
                    ])
                } else {
                    const inserted: StoredRowModel[] = []
                    for (const p of pendingWrites) {
                        const prevMs = latestMsByDoc.get(p.docId)
                        const createdAtMs = prevMs !== undefined && prevMs >= op.atMs ? prevMs + 1 : op.atMs
                        latestMsByDoc.set(p.docId, createdAtMs)
                        const row: StoredRowModel = {
                            document: p.docId,
                            version: p.version,
                            action: 'revoke',
                            variant: null,
                            revision: p.revision,
                            source: 'settings',
                            note: null,
                            regionTag: p.regionTag,
                            createdAtMs,
                        }
                        aliceRows.push(row)
                        inserted.push(row)
                    }
                    const records = inserted.map((r) => toModelRecord(r, 'alice'))
                    const nextStatus = computeStatus(op.atMs)
                    callbacks.push({
                        kind: 'after',
                        operation: 'revoke',
                        userId: 'alice',
                        hasSession: true,
                        xReq,
                        xTainted: null,
                        context: ctxObj,
                        output: 'ok',
                        records,
                        status: nextStatus,
                    })
                    if (op.afterFails) {
                        hookErrors.push({
                            operation: 'revoke',
                            userId: 'alice',
                            hook: 'revoke.after',
                            errorMessage: 'revoke after failed',
                        })
                    }
                    out.push([
                        `op[${idx}]`,
                        {
                            returned: {
                                output: 'ok',
                                changed: true,
                                records,
                                status: nextStatus,
                                hooks: op.afterFails
                                    ? { status: 'failed', failed: ['revoke.after'] }
                                    : { status: 'completed', failed: [] },
                            },
                            callbacks,
                            hookErrors,
                        },
                    ])
                }
            }
            const beforeParsed = JSON.parse(prefixSnapshot) as StoredRowModel[]
            out.push([
                `prefix[${idx}]`,
                aliceRows.length >= beforeParsed.length &&
                    beforeParsed.every((r, i) => JSON.stringify(r) === JSON.stringify(aliceRows[i])),
            ])
        } else if (op.kind === 'assert') {
            if (op.target === 'unknown') {
                out.push([
                    `op[${idx}]`,
                    {
                        threw: 'APIError',
                        statusCode: 400,
                        code: 'CONSENT_UNKNOWN_DOCUMENT',
                        message: 'Unknown consent document: nope',
                    },
                ])
                continue
            }
            const status = computeStatus(op.atMs)
            const missing: string[] = []
            for (const doc of status.documents) {
                if (!doc.applicable) continue
                if (op.target === 'marketing' && doc.document !== 'marketing') continue
                if (op.target === 'scope-comms' && doc.document !== 'marketing') continue
                if ((op.target === 'all' || op.target === 'grace') && !doc.required) continue
                const gate = op.target === 'grace' ? doc.active : doc.enforced
                if (gate && !doc.accepted) missing.push(doc.document)
            }
            out.push([
                `op[${idx}]`,
                missing.length > 0
                    ? {
                          threw: 'APIError',
                          statusCode: 403,
                          code: 'CONSENT_REQUIRED',
                          message: `Consent required for: ${missing.join(', ')}`,
                          missingDocuments: missing,
                      }
                    : { returned: { ok: true, status } },
            ])
        } else if (op.kind === 'list') {
            const filtered = aliceRows
                .filter(
                    (r) =>
                        (!op.filterMarketing || r.document === 'marketing') &&
                        (op.actionFilter === 'all' || r.action === op.actionFilter),
                )
                .toSorted((a, b) => b.createdAtMs - a.createdAtMs)
            const splitTiedAtLimit =
                filtered.length > op.limit && filtered[op.limit - 1]!.createdAtMs === filtered[op.limit]!.createdAtMs
            const pageModels = splitTiedAtLimit ? [] : filtered.slice(0, op.limit).map((r) => toModelRecord(r, 'alice'))
            out.push([
                `op[${idx}]`,
                {
                    returned: {
                        count: Math.min(op.limit, filtered.length),
                        hasMore: filtered.length > op.limit,
                        hasNextCursor: filtered.length > op.limit,
                        isDescByCreatedAt: true,
                        exactPage: pageModels.toSorted(
                            (a, b) =>
                                b.createdAtMs - a.createdAtMs ||
                                (b.document < a.document ? -1 : b.document > a.document ? 1 : 0),
                        ),
                    },
                },
            ])
        } else if (op.kind === 'transfer') {
            const xReq = `transfer-${idx}`
            const ctxObj = { region: h.region }
            const callbacks: unknown[] = []
            const hookErrors: unknown[] = []

            if (op.sameUser) {
                out.push([
                    `op[${idx}]`,
                    {
                        returned: {
                            transferred: 0,
                            records: [],
                            output: 'ok',
                            hooks: { status: 'skipped', failed: [] },
                        },
                        callbacks,
                        hookErrors,
                    },
                ])
                continue
            }
            const sourceRows = aliceRows.filter((r) => !op.subsetMarketing || r.document === 'marketing')
            const sigFor = (r: StoredRowModel) =>
                `${r.document}\u0000${r.version}\u0000${r.action}\u0000${r.variant ?? ''}\u0000${r.revision ?? ''}\u0000${r.createdAtMs}`
            const existing = new Set(bobRows.map(sigFor))
            const copiedRows: StoredRowModel[] = []
            for (const r of sourceRows) {
                const sig = sigFor(r)
                if (existing.has(sig)) continue
                existing.add(sig)
                bobRows.push(r)
                copiedRows.push(r)
            }
            if (copiedRows.length === 0) {
                out.push([
                    `op[${idx}]`,
                    {
                        returned: {
                            transferred: 0,
                            records: [],
                            output: 'ok',
                            hooks: { status: 'skipped', failed: [] },
                        },
                        callbacks,
                        hookErrors,
                    },
                ])
            } else {
                const records = copiedRows.map((r) => toModelRecord(r, 'bob'))
                callbacks.push({
                    kind: 'transfer.after',
                    fromUserId: 'alice',
                    toUserId: 'bob',
                    xReq,
                    context: ctxObj,
                    output: 'ok',
                    records,
                })
                if (op.afterFails) {
                    hookErrors.push({
                        operation: 'transfer',
                        userId: 'bob',
                        hook: 'transfer.after',
                        errorMessage: 'transfer after failed',
                    })
                }
                out.push([
                    `op[${idx}]`,
                    {
                        returned: {
                            transferred: copiedRows.length,
                            records,
                            output: 'ok',
                            hooks: op.afterFails
                                ? { status: 'failed', failed: ['transfer.after'] }
                                : { status: 'completed', failed: [] },
                        },
                        callbacks,
                        hookErrors,
                    },
                ])
            }
        }
    }
    return out
}

const LEDGER_STATES = [
    'batch-atomicity-abort',
    'idempotent-accept',
    'idempotent-revoke',
    'non-revocable-rejected',
    'impersonation-blocked',
    'impersonation-allowed',
    'before-hook-isolation',
    'after-hook-non-rollback',
    'monotonic-same-ts',
    'transfer-idempotent',
] as const

oracleProperty<LedgerHistory, readonly Entry[]>({
    id: 'ledger/mutations-and-idempotency',
    owns: [
        'packages/better-consent/src/service.ts',
        'packages/better-consent/src/fields.ts',
        'packages/better-consent/src/lifecycle.ts',
    ],
    law: {
        statement:
            'For every mutation sequence, Phase 1 validation rejects partial/invalid batches with 0 DB writes, repeats are idempotent with 0 rows appended, earlier ledger rows stay immutable, impersonation obeys allowImpersonation, before hooks cannot mutate persisted data, and after-hook errors never roll back committed writes.',
        authority: 'AGENTS.md append-only/impersonation/hook invariants, Spec §3.1 and §5.1.',
        limits: 'DB cursor ordering across >=500 rows and keyset encoding live in context-and-releases.oracle.test.ts.',
    },
    histories: {
        arbitrary: ledgerHistoryArb,
        runs: 220,
        fixedSeeds: SEEDS,
        states: LEDGER_STATES,
        constructed: [
            {
                name: 'batch-abort-and-before-hook',
                enters: ['batch-atomicity-abort', 'before-hook-isolation'],
                build: () => ({
                    allowImpersonation: false,
                    region: 'EU',
                    ops: [
                        {
                            kind: 'accept',
                            items: [
                                { doc: 'terms', mode: 'valid', note: '  alpha  ', mutateHook: true },
                                { doc: 'marketing', mode: 'wrong-version', note: 'beta', mutateHook: false },
                            ],
                            impersonated: false,
                            beforeRejects: false,
                            afterFails: false,
                            atMs: 5000,
                        },
                        {
                            kind: 'accept',
                            items: [{ doc: 'terms', mode: 'valid', note: '  alpha  ', mutateHook: true }],
                            impersonated: false,
                            beforeRejects: false,
                            afterFails: false,
                            atMs: 5000,
                        },
                    ],
                }),
            },
            {
                name: 'idempotent-accept-revoke-monotonic',
                enters: ['idempotent-accept', 'idempotent-revoke', 'monotonic-same-ts', 'after-hook-non-rollback'],
                build: () => ({
                    allowImpersonation: false,
                    region: 'US',
                    ops: [
                        {
                            kind: 'accept',
                            items: [{ doc: 'marketing', mode: 'valid', note: 'beta', mutateHook: false }],
                            impersonated: false,
                            beforeRejects: false,
                            afterFails: true,
                            atMs: 5000,
                        },
                        {
                            kind: 'accept',
                            items: [{ doc: 'marketing', mode: 'valid', note: 'beta', mutateHook: false }],
                            impersonated: false,
                            beforeRejects: false,
                            afterFails: false,
                            atMs: 5000,
                        },
                        {
                            kind: 'revoke',
                            items: [{ doc: 'marketing', badVersion: false, invalidVariant: false }],
                            impersonated: false,
                            beforeFailsGeneric: false,
                            afterFails: true,
                            onHookErrorThrows: true,
                            atMs: 5000,
                        },
                        {
                            kind: 'revoke',
                            items: [{ doc: 'marketing', badVersion: false, invalidVariant: false }],
                            impersonated: false,
                            beforeFailsGeneric: false,
                            afterFails: false,
                            onHookErrorThrows: false,
                            atMs: 5000,
                        },
                    ],
                }),
            },
            {
                name: 'non-revocable-and-impersonation-blocked',
                enters: ['non-revocable-rejected', 'impersonation-blocked'],
                build: () => ({
                    allowImpersonation: undefined,
                    region: 'US',
                    ops: [
                        {
                            kind: 'accept',
                            items: [{ doc: 'terms', mode: 'valid', note: 'beta', mutateHook: false }],
                            impersonated: true,
                            beforeRejects: false,
                            afterFails: false,
                            atMs: 5000,
                        },
                        {
                            kind: 'revoke',
                            items: [{ doc: 'terms', badVersion: false, invalidVariant: false }],
                            impersonated: false,
                            beforeFailsGeneric: false,
                            afterFails: false,
                            onHookErrorThrows: false,
                            atMs: 5000,
                        },
                    ],
                }),
            },
            {
                name: 'impersonation-allowed-and-transfer',
                enters: ['impersonation-allowed', 'transfer-idempotent'],
                build: () => ({
                    allowImpersonation: true,
                    region: 'US',
                    ops: [
                        {
                            kind: 'accept',
                            items: [{ doc: 'terms', mode: 'valid', note: 'beta', mutateHook: false }],
                            impersonated: true,
                            beforeRejects: false,
                            afterFails: false,
                            atMs: 5000,
                        },
                        { kind: 'transfer', sameUser: false, subsetMarketing: false, afterFails: true },
                        { kind: 'transfer', sameUser: false, subsetMarketing: false, afterFails: false },
                    ],
                }),
            },
        ],
    },
    reached: (h) => {
        const states = new Set<string>()
        let hasAcceptedMarketing = false
        for (const op of h.ops) {
            if (op.kind === 'accept') {
                if (op.impersonated)
                    states.add(h.allowImpersonation ? 'impersonation-allowed' : 'impersonation-blocked')
                if (op.items.some((i) => i.mutateHook && i.doc === 'terms' && i.mode === 'valid'))
                    states.add('before-hook-isolation')
                if (
                    op.items.length > 1 &&
                    op.items.some((i) => i.doc === 'terms' && i.mode === 'valid') &&
                    op.items.some((i) => i.mode === 'wrong-version')
                ) {
                    states.add('batch-atomicity-abort')
                }
                if (op.afterFails) states.add('after-hook-non-rollback')
                if (
                    !op.impersonated &&
                    !op.beforeRejects &&
                    op.items.length === 1 &&
                    op.items[0]!.doc === 'marketing' &&
                    op.items[0]!.mode === 'valid' &&
                    op.items[0]!.note.length <= 100
                ) {
                    if (hasAcceptedMarketing) states.add('idempotent-accept')
                    hasAcceptedMarketing = true
                }
            } else if (op.kind === 'revoke') {
                if (op.items.some((i) => i.doc === 'terms')) states.add('non-revocable-rejected')
                if (
                    !op.impersonated &&
                    op.items.length === 1 &&
                    op.items[0]!.doc === 'marketing' &&
                    !op.items[0]!.badVersion &&
                    !op.items[0]!.invalidVariant
                ) {
                    if (hasAcceptedMarketing) states.add('monotonic-same-ts')
                    else states.add('idempotent-revoke')
                    hasAcceptedMarketing = false
                }
            }
        }
        const transferCount = h.ops.filter((o) => o.kind === 'transfer' && !o.sameUser).length
        if (transferCount >= 2) states.add('transfer-idempotent')
        return [...states]
    },
    model: modelLedger,
    driver: async (h, observe) => {
        const mods = await loadModules(observe)
        if (!mods) return

        const db = createMemoryDb()
        const { logger } = createTestLogger()

        let beforeRejectsFlag = false
        let beforeGenericErrorFlag = false
        let afterFailsFlag = false
        let onHookErrorThrowsFlag = false
        let mutateInBefore = false
        const callbackEvents: unknown[] = []
        const hookErrorEvents: {
            readonly operation: ConsentAction | 'transfer'
            readonly userId: string
            readonly hook: ConsentAfterHook
            readonly errorMessage: string
        }[] = []

        const options = {
            documents: {
                terms: {
                    version: 'v1',
                    revision: 'r1',
                    effectiveAt: new Date(1000),
                    enforceAt: new Date(1000),
                    scopes: ['app'],
                },
                marketing: {
                    version: 'v1',
                    required: false,
                    revocable: true,
                    effectiveAt: new Date(1000),
                    enforceAt: new Date(1000),
                    scopes: ['comms'],
                },
                euOnly: {
                    version: 'v1',
                    required: true,
                    revocable: true,
                    effectiveAt: new Date(1000),
                    enforceAt: new Date(1000),
                    scopes: ['eu'],
                    when: (ctx: unknown) => (ctx as { region: string }).region === 'EU',
                },
                upcoming: {
                    version: 'v2',
                    required: false,
                    revocable: true,
                    effectiveAt: new Date(20_000),
                    enforceAt: new Date(25_000),
                },
            },
            context: () => ({ region: h.region }),
            ...(h.allowImpersonation === undefined ? {} : { allowImpersonation: h.allowImpersonation }),
            limits: { maxBytes: 256, maxBatch: 10 },
            fields: {
                source: { type: 'string', validate: z.enum(['banner', 'settings']) },
                note: { type: 'string', required: false, validate: v.pipe(v.string(), v.trim(), v.maxLength(100)) },
                regionTag: {
                    type: 'string',
                    input: false,
                    resolve: (ctx: {
                        document: string
                        version: string
                        action: ConsentAction
                        variant: string | null
                        revision: string | null
                        userId: string
                        session: unknown
                        headers: Headers
                        context: unknown
                        changes: Readonly<Record<string, unknown>>
                    }) => {
                        callbackEvents.push({
                            kind: 'resolve',
                            document: ctx.document,
                            version: ctx.version,
                            action: ctx.action,
                            variant: ctx.variant,
                            revision: ctx.revision,
                            userId: ctx.userId,
                            hasSession: extractSessionId(ctx.session) === 'sess_1',
                            xReq: ctx.headers.get('x-req'),
                            context: ctx.context,
                        })
                        return `${(ctx.context as { region: string }).region}:${String(ctx.changes.source)}`
                    },
                },
                hiddenToken: { type: 'string', input: false, defaultValue: 'secret', returned: false },
            },
            hooks: {
                accept: {
                    before: (event: {
                        operation: ConsentAction
                        userId: string
                        session: unknown
                        headers: Headers
                        context: unknown
                        items: readonly {
                            document: string
                            version: string
                            action: ConsentAction
                            variant: string | null
                            revision: string | null
                            fields: Record<string, unknown>
                        }[]
                    }) => {
                        callbackEvents.push({
                            kind: 'before',
                            operation: event.operation,
                            userId: event.userId,
                            hasSession: extractSessionId(event.session) === 'sess_1',
                            xReq: event.headers.get('x-req'),
                            context: structuredClone(event.context),
                            items: structuredClone(event.items),
                        })
                        if (mutateInBefore) {
                            event.headers.set('x-tainted', '1')
                            event.headers.set('x-req', 'tampered-header')
                            if (event.context && typeof event.context === 'object') {
                                ;(event.context as { region: string }).region = 'TAMPERED'
                            }
                            if (event.items[0]) event.items[0].fields.source = 'tampered'
                        }
                        if (beforeRejectsFlag) {
                            throw new APIError('BAD_REQUEST', { code: 'BEFORE_ABORT', message: 'Before hook rejected' })
                        }
                    },
                    after: (event: {
                        operation: ConsentAction
                        userId: string
                        session: unknown
                        headers: Headers
                        context: unknown
                        output: 'ok' | 'failed'
                        records: readonly ConsentRecord<ConsentFields<unknown>, string, string | null>[] | null
                        status: ConsentStatus
                    }) => {
                        callbackEvents.push({
                            kind: 'after',
                            operation: event.operation,
                            userId: event.userId,
                            hasSession: extractSessionId(event.session) === 'sess_1',
                            xReq: event.headers.get('x-req'),
                            xTainted: event.headers.get('x-tainted'),
                            context: event.context,
                            output: event.output,
                            records: event.records ? event.records.map(summarizeRecord) : null,
                            status: summarizeStatus(event.status),
                        })
                        if (afterFailsFlag) throw new Error('after failed')
                    },
                },
                revoke: {
                    before: (event: {
                        operation: ConsentAction
                        userId: string
                        session: unknown
                        headers: Headers
                        context: unknown
                        items: readonly {
                            document: string
                            version: string
                            action: ConsentAction
                            variant: string | null
                            revision: string | null
                            fields: Record<string, unknown>
                        }[]
                    }) => {
                        callbackEvents.push({
                            kind: 'before',
                            operation: event.operation,
                            userId: event.userId,
                            hasSession: extractSessionId(event.session) === 'sess_1',
                            xReq: event.headers.get('x-req'),
                            context: structuredClone(event.context),
                            items: structuredClone(event.items),
                        })
                        if (beforeGenericErrorFlag) throw new Error('boom')
                    },
                    after: (event: {
                        operation: ConsentAction
                        userId: string
                        session: unknown
                        headers: Headers
                        context: unknown
                        output: 'ok' | 'failed'
                        records: readonly ConsentRecord<ConsentFields<unknown>, string, string | null>[] | null
                        status: ConsentStatus
                    }) => {
                        callbackEvents.push({
                            kind: 'after',
                            operation: event.operation,
                            userId: event.userId,
                            hasSession: extractSessionId(event.session) === 'sess_1',
                            xReq: event.headers.get('x-req'),
                            xTainted: event.headers.get('x-tainted'),
                            context: event.context,
                            output: event.output,
                            records: event.records ? event.records.map(summarizeRecord) : null,
                            status: summarizeStatus(event.status),
                        })
                        if (afterFailsFlag) throw new Error('revoke after failed')
                    },
                },
                transfer: {
                    after: (event: {
                        fromUserId: string
                        toUserId: string
                        headers: Headers
                        context: unknown
                        output: 'ok' | 'failed'
                        records: readonly ConsentRecord<ConsentFields<unknown>, string, string | null>[] | null
                    }) => {
                        callbackEvents.push({
                            kind: 'transfer.after',
                            fromUserId: event.fromUserId,
                            toUserId: event.toUserId,
                            xReq: event.headers.get('x-req'),
                            context: event.context,
                            output: event.output,
                            records: event.records ? event.records.map(summarizeRecord) : null,
                        })
                        if (afterFailsFlag) throw new Error('transfer after failed')
                    },
                },
            },
            onHookError: (event: ConsentHookErrorEvent) => {
                hookErrorEvents.push({
                    operation: event.operation,
                    userId: event.userId,
                    hook: event.hook,
                    errorMessage: event.error instanceof Error ? event.error.message : String(event.error),
                })
                if (onHookErrorThrowsFlag) throw new Error('callback crash')
            },
        } as unknown as Parameters<typeof mods.schema.buildConsentConfig>[0]

        const config = mods.schema.buildConsentConfig(options)
        const service = mods.service.createConsentService(options, config)

        const snapshotAlice = () => db.snapshot('consent').filter((r) => r.userId === 'alice')

        for (let idx = 0; idx < h.ops.length; idx++) {
            const op = h.ops[idx]!
            const beforeSnap = snapshotAlice()
            callbackEvents.length = 0
            hookErrorEvents.length = 0

            if (op.kind === 'accept') {
                beforeRejectsFlag = op.beforeRejects
                afterFailsFlag = op.afterFails
                mutateInBefore = op.items.some((i) => i.mutateHook)
                onHookErrorThrowsFlag = false

                const bodyDocs = op.items.map((item) => {
                    if (item.doc === 'unknown' || item.mode === 'unknown-doc') {
                        return { document: 'unknown', version: 'v1', fields: { source: 'banner' } }
                    }
                    const ver = item.mode === 'wrong-version' ? 'v999' : item.doc === 'upcoming' ? 'v2' : 'v1'
                    const rev = item.mode === 'wrong-revision' ? 'wrong-rev' : item.doc === 'terms' ? 'r1' : null
                    const fields: Record<string, unknown> =
                        item.mode === 'invalid-field'
                            ? { source: 'bad-enum' }
                            : item.mode === 'spoof-managed'
                              ? { source: 'banner', regionTag: 'spoofed' }
                              : { source: 'banner', note: item.note }
                    return { document: item.doc, version: ver, revision: rev, fields }
                })

                const res = normalizeLedgerError(
                    await settledDetailed(async () => {
                        const result = await service.acceptConsent(
                            db.adapter,
                            logger,
                            makeSession(op.impersonated),
                            new Headers({ 'x-req': `accept-${idx}` }),
                            { documents: bodyDocs },
                            new Date(op.atMs),
                        )
                        return {
                            output: result.output,
                            changed: result.changed,
                            records: (result.records ?? []).map(summarizeRecord),
                            status: summarizeStatus(result.status!),
                            hooks: result.hooks,
                        }
                    }),
                )
                observe(`op[${idx}]`, {
                    ...res,
                    callbacks: [...callbackEvents],
                    hookErrors: [...hookErrorEvents],
                })
                const afterSnap = snapshotAlice()
                observe(
                    `prefix[${idx}]`,
                    afterSnap.length >= beforeSnap.length &&
                        beforeSnap.every((row, i) => JSON.stringify(row) === JSON.stringify(afterSnap[i])),
                )
            } else if (op.kind === 'revoke') {
                beforeRejectsFlag = false
                beforeGenericErrorFlag = op.beforeFailsGeneric
                afterFailsFlag = op.afterFails
                onHookErrorThrowsFlag = op.onHookErrorThrows
                mutateInBefore = false

                const bodyDocs = op.items.map((item) => ({
                    document: item.doc,
                    ...(item.badVersion ? { version: 'v999' } : {}),
                    ...(item.invalidVariant ? { variant: 'x'.repeat(65) } : {}),
                    fields: { source: 'settings' },
                }))

                const res = await settledDetailed(async () => {
                    const result = await service.revokeConsent(
                        db.adapter,
                        logger,
                        makeSession(op.impersonated),
                        new Headers({ 'x-req': `revoke-${idx}` }),
                        { documents: bodyDocs },
                        new Date(op.atMs),
                    )
                    return {
                        output: result.output,
                        changed: result.changed,
                        records: (result.records ?? []).map(summarizeRecord),
                        status: summarizeStatus(result.status!),
                        hooks: result.hooks,
                    }
                })
                observe(`op[${idx}]`, {
                    ...res,
                    callbacks: [...callbackEvents],
                    hookErrors: [...hookErrorEvents],
                })
                const afterSnap = snapshotAlice()
                observe(
                    `prefix[${idx}]`,
                    afterSnap.length >= beforeSnap.length &&
                        beforeSnap.every((row, i) => JSON.stringify(row) === JSON.stringify(afterSnap[i])),
                )
            } else if (op.kind === 'assert') {
                const res = await settledDetailed(async () => {
                    const status = await service.assertConsentForActor(
                        db.adapter,
                        {
                            userId: 'alice',
                            user: { id: 'alice' },
                            session: makeSession(false),
                            headers: new Headers({ 'x-req': `assert-${idx}` }),
                            ...(op.target === 'unknown' ? { documents: ['nope'] } : {}),
                            ...(op.target === 'marketing' ? { documents: ['marketing'] } : {}),
                            ...(op.target === 'scope-comms' ? { scope: 'comms' } : {}),
                            ...(op.target === 'grace' ? { includeGracePeriod: true } : {}),
                        },
                        new Date(op.atMs),
                    )
                    return { ok: true, status: summarizeStatus(status) }
                })
                observe(`op[${idx}]`, res)
            } else if (op.kind === 'list') {
                const res = await settledDetailed(async () => {
                    const page = await service.listUserConsents(
                        db.adapter,
                        {
                            userId: 'alice',
                            limit: op.limit,
                            ...(op.filterMarketing ? { document: 'marketing' } : {}),
                            ...(op.actionFilter === 'all' ? {} : { action: op.actionFilter }),
                        },
                        false,
                    )
                    const isDescByCreatedAt = page.records.every(
                        (r, i) => i === 0 || r.createdAt.getTime() <= page.records[i - 1]!.createdAt.getTime(),
                    )
                    const allAlice = beforeSnap
                        .filter(
                            (r) =>
                                (!op.filterMarketing || r.document === 'marketing') &&
                                (op.actionFilter === 'all' || r.action === op.actionFilter),
                        )
                        .toSorted((a, b) => (b.createdAt as Date).getTime() - (a.createdAt as Date).getTime())
                    const splitTiedAtLimit =
                        allAlice.length > op.limit &&
                        (allAlice[op.limit - 1]!.createdAt as Date).getTime() ===
                            (allAlice[op.limit]!.createdAt as Date).getTime()
                    return {
                        count: page.records.length,
                        hasMore: page.hasMore,
                        hasNextCursor: page.nextCursor !== null,
                        isDescByCreatedAt,
                        exactPage: splitTiedAtLimit
                            ? []
                            : page.records
                                  .map(summarizeRecord)
                                  .toSorted(
                                      (a, b) =>
                                          b.createdAtMs - a.createdAtMs ||
                                          (b.document < a.document ? -1 : b.document > a.document ? 1 : 0),
                                  ),
                    }
                })
                observe(`op[${idx}]`, res)
            } else if (op.kind === 'transfer') {
                afterFailsFlag = op.afterFails
                onHookErrorThrowsFlag = false
                const res = await settledDetailed(async () => {
                    const tr = await service.transferUserConsents(db.adapter, logger, {
                        fromUserId: 'alice',
                        toUserId: op.sameUser ? 'alice' : 'bob',
                        headers: new Headers({ 'x-req': `transfer-${idx}` }),
                        ...(op.subsetMarketing ? { documents: ['marketing'] } : {}),
                    })
                    return {
                        transferred: tr.transferred,
                        records: tr.records!.map(summarizeRecord),
                        output: tr.output,
                        hooks: tr.hooks,
                    }
                })
                observe(`op[${idx}]`, {
                    ...res,
                    callbacks: [...callbackEvents],
                    hookErrors: [...hookErrorEvents],
                })
            }
        }
    },
    check: traceCheck('ledger/mutations-and-idempotency'),
    calibrations: [
        {
            name: 'failed second batch item still wrote first row',
            law: 'ledger/mutations-and-idempotency',
            history: { constructed: 'batch-abort-and-before-hook' },
            corrupt: (trace) => replaceAt(trace, 'prefix[0]', () => false),
        },
        {
            name: 'impersonated consent write wrongly allowed',
            law: 'ledger/mutations-and-idempotency',
            history: { constructed: 'non-revocable-and-impersonation-blocked' },
            corrupt: (trace) =>
                replaceAt(trace, 'op[0]', () => ({
                    returned: {
                        output: 'ok',
                        changed: true,
                        records: [],
                        hooks: { status: 'skipped', failed: [] },
                    },
                    callbacks: [],
                    hookErrors: [],
                })),
        },
    ],
})

type LimitsHooksKind =
    | 'default-batch-50'
    | 'custom-batch-2-and-null-session'
    | 'empty-sub-hooks'
    | 'max-bytes-65500'
    | 'transfer-limits'
type ActorLegacyKind = 'explicit-ctx-and-direct' | 'implicit-ctx-and-forward' | 'legacy-cutoffs-and-errors'
type UpgradeRevisionKind =
    | 'legacy-accept-flow'
    | 'stale-upgrade-and-monotonic'
    | 'revoke-fallbacks-and-variant'
    | 'resolve-revision-direct'
type AssertListKind = 'assert-scopes-grace' | 'list-pages-filters'
type TransferEdgeKind = 'fast-paths' | 'partial-dedupe'
type LoadRowsKind = 'two-pages-501' | 'tail-empty' | 'stuck-cursor' | 'cap-200' | 'utf8-tiebreak'

type ServiceBoundaryHistory =
    | { readonly op: 'limits-hooks'; readonly kind: LimitsHooksKind }
    | { readonly op: 'actor-legacy'; readonly kind: ActorLegacyKind }
    | { readonly op: 'upgrade-revision'; readonly kind: UpgradeRevisionKind }
    | { readonly op: 'assert-list'; readonly kind: AssertListKind }
    | { readonly op: 'transfer-edges'; readonly kind: TransferEdgeKind }
    | { readonly op: 'load-rows'; readonly kind: LoadRowsKind }

const SERVICE_BOUNDARY_STATES = [
    'limits-hooks-boundary',
    'actor-legacy-resolved',
    'upgrade-revision-checked',
    'assert-list-checked',
    'transfer-edges-checked',
    'load-rows-tiebreak',
] as const

type ServiceBoundaryState = (typeof SERVICE_BOUNDARY_STATES)[number]

const serviceBoundaryArb: fc.Arbitrary<ServiceBoundaryHistory> = weighted(
    [
        3,
        fc.record({
            op: fc.constant('limits-hooks' as const),
            kind: fc.constantFrom<LimitsHooksKind>(
                'default-batch-50',
                'custom-batch-2-and-null-session',
                'empty-sub-hooks',
                'max-bytes-65500',
                'transfer-limits',
            ),
        }),
    ],
    [
        3,
        fc.record({
            op: fc.constant('actor-legacy' as const),
            kind: fc.constantFrom<ActorLegacyKind>(
                'explicit-ctx-and-direct',
                'implicit-ctx-and-forward',
                'legacy-cutoffs-and-errors',
            ),
        }),
    ],
    [
        4,
        fc.record({
            op: fc.constant('upgrade-revision' as const),
            kind: fc.constantFrom<UpgradeRevisionKind>(
                'legacy-accept-flow',
                'stale-upgrade-and-monotonic',
                'revoke-fallbacks-and-variant',
                'resolve-revision-direct',
            ),
        }),
    ],
    [
        3,
        fc.record({
            op: fc.constant('assert-list' as const),
            kind: fc.constantFrom<AssertListKind>('assert-scopes-grace', 'list-pages-filters'),
        }),
    ],
    [
        3,
        fc.record({
            op: fc.constant('transfer-edges' as const),
            kind: fc.constantFrom<TransferEdgeKind>('fast-paths', 'partial-dedupe'),
        }),
    ],
    [
        3,
        fc.record({
            op: fc.constant('load-rows' as const),
            kind: fc.constantFrom<LoadRowsKind>(
                'two-pages-501',
                'tail-empty',
                'stuck-cursor',
                'cap-200',
                'utf8-tiebreak',
            ),
        }),
    ],
)

function invalidVariantError(docId: string): DetailedOutcome {
    return {
        threw: 'APIError',
        statusCode: 400,
        code: 'CONSENT_INVALID_VARIANT',
        message: `Invalid consent variant for document "${docId}"`,
    }
}

function unknownDocError(docId: string): DetailedOutcome {
    return {
        threw: 'APIError',
        statusCode: 400,
        code: 'CONSENT_UNKNOWN_DOCUMENT',
        message: `Unknown consent document: ${docId}`,
    }
}

function modelLimitsHooks(kind: LimitsHooksKind): readonly Entry[] {
    if (kind === 'default-batch-50') {
        return [
            ['accept50', { returned: { changed: true, count: 50 } }],
            [
                'accept51',
                {
                    threw: 'APIError',
                    statusCode: 400,
                    code: 'CONSENT_INVALID_BATCH',
                    message: 'Consent batch must contain between 1 and 50 documents',
                },
            ],
        ]
    }
    if (kind === 'custom-batch-2-and-null-session') {
        const batch2Err: DetailedOutcome = {
            threw: 'APIError',
            statusCode: 400,
            code: 'CONSENT_INVALID_BATCH',
            message: 'Consent batch must contain between 1 and 2 documents',
        }
        return [
            ['nullSessionEmptyAccept', batch2Err],
            ['nonArrayAccept', batch2Err],
            ['overBatch3', batch2Err],
            ['exactBatch2', { returned: { changed: true, count: 2, hooks: { status: 'skipped', failed: [] } } }],
            ['nullSessionEmptyRevoke', batch2Err],
        ]
    }
    if (kind === 'empty-sub-hooks') {
        return [
            [
                'emptySubHooks',
                {
                    returned: {
                        acceptHooks: { status: 'skipped', failed: [] },
                        revokeHooks: { status: 'skipped', failed: [] },
                        transferHooks: { status: 'skipped', failed: [] },
                    },
                },
            ],
        ]
    }
    if (kind === 'max-bytes-65500') {
        const fieldsTooLarge: DetailedOutcome = {
            threw: 'APIError',
            statusCode: 400,
            code: 'CONSENT_INVALID_FIELDS',
            message: 'Consent fields payload is not serializable or exceeds size limit',
        }
        return [
            ['maxBytes65500Ok', { returned: { changed: true, payloadLen: 65500 } }],
            ['maxBytes66000Fail', fieldsTooLarge],
            ['overMaxBytes80', fieldsTooLarge],
        ]
    }
    return [
        [
            'transferNoHooks',
            { returned: { transferred: 51, hooks: { status: 'skipped', failed: [] }, userFindOneCalls: 0 } },
        ],
        ['transferEmptyHooks', { returned: { transferred: 2, hooks: { status: 'skipped', failed: [] } } }],
    ]
}

function modelActorLegacy(kind: ActorLegacyKind): readonly Entry[] {
    if (kind === 'explicit-ctx-and-direct') {
        return [
            ['directResolve', { returned: [{ id: 'terms', version: 'v1', applicable: true }] }],
            [
                'explicitCtxNullUser',
                {
                    returned: {
                        contextCalls: 0,
                        findManyCalls: 0,
                        legacyCalls: 0,
                        context: { region: 'EU' },
                        applicable: true,
                        accepted: false,
                    },
                },
            ],
            ['noLegacyStrictNull', { returned: { legacyAtStrictNull: true } }],
        ]
    }
    if (kind === 'implicit-ctx-and-forward') {
        return [
            [
                'implicitCtxAndLegacyForward',
                {
                    returned: {
                        contextCall: { userId: 'u_leg', sessionId: 'sess_1', xCtx: 'yes' },
                        legacyCall: {
                            userId: 'u_leg',
                            userIdFromUser: 'u_leg',
                            sessionId: 'sess_1',
                            context: { region: 'EU' },
                            xCtx: 'yes',
                            document: 'terms',
                        },
                        applicable: true,
                        accepted: true,
                        legacyAccepted: true,
                        acceptedAtMs: 2000,
                        legacyAtMs: 2000,
                    },
                },
            ],
            [
                'forwardThroughAcceptAndRevoke',
                {
                    returned: {
                        acceptedVersion: 'v2',
                        revokedCount: 1,
                        ctxArgs: [
                            { userId: 'alice', sessionId: 'sess_1', xFwd: 'acc-1' },
                            { userId: 'alice', sessionId: 'sess_1', xFwd: 'rev-1' },
                        ],
                        resolveHeaders: ['acc-1', 'rev-1'],
                    },
                },
            ],
        ]
    }
    return [
        [
            'legacyCases',
            {
                returned: {
                    staticEqual: { legacyAccepted: true, accepted: true, acceptedAtMs: 2000 },
                    staticUserEqualCutoff: { legacyAccepted: true, accepted: true, acceptedAtMs: 2000 },
                    staticUserStringCreatedAt: { legacyAccepted: true, accepted: true, acceptedAtMs: 2000 },
                    staticUserAfterCutoff: {
                        legacyAccepted: false,
                        accepted: false,
                        acceptedAtMs: null,
                        strictNull: true,
                    },
                    staticUserMissingCreatedAt: {
                        legacyAccepted: false,
                        accepted: false,
                        acceptedAtMs: null,
                        strictNull: true,
                    },
                    staticUserNull: { legacyAccepted: false, accepted: false, acceptedAtMs: null, strictNull: true },
                    staticUserInvalidCreatedAt: {
                        legacyAccepted: false,
                        accepted: false,
                        acceptedAtMs: null,
                        strictNull: true,
                    },
                    staticBefore: { legacyAccepted: false, accepted: false, acceptedAtMs: null },
                    staticInvalid: { legacyAccepted: false, accepted: false, acceptedAtMs: null, strictNull: true },
                    fnNull: { legacyAccepted: false, accepted: false, acceptedAtMs: null },
                    fnUndefined: { legacyAccepted: false, accepted: false, acceptedAtMs: null },
                    fnNonDate: { legacyAccepted: false, accepted: false, acceptedAtMs: null },
                    fnInvalidDate: { legacyAccepted: false, accepted: false, acceptedAtMs: null },
                    fnScopeFilter: {
                        seenDocs: ['reqApp', 'optLegacy'],
                        accepted: { reqApp: true, optDefault: false, optLegacy: true, nonApp: false },
                    },
                    fnApiError: {
                        threw: 'APIError',
                        statusCode: 403,
                        code: 'LEGACY_DENIED',
                        message: 'Legacy blocked',
                    },
                    fnGenericError: {
                        threw: 'APIError',
                        statusCode: 503,
                        code: 'CONSENT_CONTEXT_UNAVAILABLE',
                        message: 'Failed to resolve legacy consent timestamp',
                    },
                },
            },
        ],
    ]
}

function modelUpgradeRevision(kind: UpgradeRevisionKind): readonly Entry[] {
    if (kind === 'legacy-accept-flow') {
        return [
            [
                'legacyBeforeAccept',
                {
                    returned: {
                        legacyAccepted: true,
                        accepted: true,
                        acceptedVersion: 'v1',
                        acceptedAtMs: 2000,
                        acceptedRevision: null,
                    },
                },
            ],
            [
                'acceptOnLegacy',
                {
                    returned: {
                        changed: true,
                        appended: 1,
                        legacyAccepted: false,
                        acceptedAtMs: 3000,
                        acceptedRevision: 'r1',
                        siblingLegacyAccepted: true,
                    },
                },
            ],
            ['repeatAfterLegacyAccept', { returned: { changed: false, appended: 0 } }],
        ]
    }
    if (kind === 'stale-upgrade-and-monotonic') {
        return [
            [
                'beforeUpgradeStatus',
                {
                    returned: {
                        accepted: false,
                        acceptedVersion: 'v1',
                        acceptedRevision: 'rev-old',
                        acceptedAtMs: 5000,
                        variant: 'en',
                    },
                },
            ],
            [
                'revokeBadVer',
                {
                    threw: 'APIError',
                    statusCode: 409,
                    code: 'CONSENT_VERSION_MISMATCH',
                    message: 'Version mismatch when revoking document "marketing"',
                },
            ],
            [
                'revokeOldVer',
                { returned: { changed: true, appended: 1, version: 'v1', createdAtMs: 5001, revokeHooks: 1 } },
            ],
            ['revokeNewVer', { returned: { changed: false, appended: 0 } }],
            ['acceptOlderNow', { returned: { changed: true, createdAtMs: 5002, variantLen: 64, revision: 'rev-new' } }],
            ['revokeEqualNow', { returned: { changed: true, createdAtMs: 5003, revision: 'rev-new' } }],
        ]
    }
    if (kind === 'revoke-fallbacks-and-variant') {
        return [
            [
                'revokeRevisionFallbacks',
                {
                    returned: {
                        siblingLegacyAcceptedDuringRevoke: true,
                        fromDocRevision: 'doc-rev',
                        fromNullChain: null,
                        fromExplicitOverride: 'r-override',
                    },
                },
            ],
            ['variantEmpty', invalidVariantError('docNoRev')],
            ['variantTooLong', invalidVariantError('docNoRev')],
            [
                'revokeRevisionValidation',
                {
                    returned: {
                        emptyRev: {
                            threw: 'APIError',
                            statusCode: 400,
                            code: 'CONSENT_INVALID_REVISION',
                            message: 'Invalid consent revision for document "docNoRev"',
                        },
                        rev513: {
                            threw: 'APIError',
                            statusCode: 400,
                            code: 'CONSENT_INVALID_REVISION',
                            message: 'Invalid consent revision for document "docNoRev"',
                        },
                        revCtrl: {
                            threw: 'APIError',
                            statusCode: 400,
                            code: 'CONSENT_INVALID_REVISION',
                            message: 'Invalid consent revision for document "docNoRev"',
                        },
                        revNonStr: {
                            threw: 'APIError',
                            statusCode: 400,
                            code: 'CONSENT_INVALID_REVISION',
                            message: 'Invalid consent revision for document "docNoRev"',
                        },
                        rev512Ok: { returned: 512 },
                    },
                },
            ],
            [
                'bannedUserPolicy',
                {
                    returned: {
                        bannedFalse: { returned: { changed: true } },
                        bannedPermanent: {
                            threw: 'APIError',
                            statusCode: 403,
                            code: 'CONSENT_USER_BANNED',
                            message: 'Banned users cannot accept consent documents',
                        },
                        bannedNullExpiry: {
                            threw: 'APIError',
                            statusCode: 403,
                            code: 'CONSENT_USER_BANNED',
                            message: 'Banned users cannot accept consent documents',
                        },
                        bannedFutureExpiry: {
                            threw: 'APIError',
                            statusCode: 403,
                            code: 'CONSENT_USER_BANNED',
                            message: 'Banned users cannot accept consent documents',
                        },
                        bannedInvalidExpiry: {
                            threw: 'APIError',
                            statusCode: 403,
                            code: 'CONSENT_USER_BANNED',
                            message: 'Banned users cannot accept consent documents',
                        },
                        bannedNanExpiry: {
                            threw: 'APIError',
                            statusCode: 403,
                            code: 'CONSENT_USER_BANNED',
                            message: 'Banned users cannot accept consent documents',
                        },
                        bannedEqualExpiryDate: { returned: { changed: false } },
                        bannedPastExpiryString: { returned: { changed: true } },
                        bannedPastExpiryNumber: { returned: { changed: false } },
                        revokeAllowedWhileBanned: { returned: { changed: true } },
                    },
                },
            ],
        ]
    }
    return [
        [
            'resolveRevisionDirect',
            {
                returned: {
                    mapMissingRev: {
                        threw: 'APIError',
                        statusCode: 409,
                        code: 'CONSENT_REVISION_MISMATCH',
                        message: 'Document "m" requires a matching revision',
                    },
                    mapMissingVariant: {
                        threw: 'APIError',
                        statusCode: 409,
                        code: 'CONSENT_REVISION_MISMATCH',
                        message: 'Revision mismatch for document "m" variant "missing"',
                    },
                    mapProtoVariant: {
                        threw: 'APIError',
                        statusCode: 409,
                        code: 'CONSENT_REVISION_MISMATCH',
                        message: 'Revision mismatch for document "m" variant "toString"',
                    },
                    mapWrongRevForVariant: {
                        threw: 'APIError',
                        statusCode: 409,
                        code: 'CONSENT_REVISION_MISMATCH',
                        message: 'Revision mismatch for document "m" variant "de"',
                    },
                    mapExactVariant: { returned: { variant: 'en', revision: 'shared' } },
                    mapUniqueRevInferredVariant: { returned: { variant: 'de', revision: 'rev-de' } },
                    mapAmbiguousRevVariantNull: { returned: { variant: null, revision: 'shared' } },
                    mapUnknownRevNoVariant: {
                        threw: 'APIError',
                        statusCode: 409,
                        code: 'CONSENT_REVISION_MISMATCH',
                        message: 'Revision mismatch for document "m"',
                    },
                    singleMissingRev: {
                        threw: 'APIError',
                        statusCode: 409,
                        code: 'CONSENT_REVISION_MISMATCH',
                        message: 'Revision mismatch for document "s"',
                    },
                    singleWrongRev: {
                        threw: 'APIError',
                        statusCode: 409,
                        code: 'CONSENT_REVISION_MISMATCH',
                        message: 'Revision mismatch for document "s"',
                    },
                    singleOk: { returned: { variant: 'en', revision: 'r1' } },
                    nonePassThrough: { returned: { variant: 'en', revision: 'custom' } },
                    noneDefaults: { returned: { variant: null, revision: null } },
                },
            },
        ],
    ]
}

function modelAssertList(kind: AssertListKind): readonly Entry[] {
    if (kind === 'assert-scopes-grace') {
        return [
            ['assertUnknown', unknownDocError('missing')],
            [
                'assertMultiScopes',
                {
                    threw: 'APIError',
                    statusCode: 403,
                    code: 'CONSENT_REQUIRED',
                    message: 'Consent required for: optS2',
                    missingDocuments: ['optS2'],
                },
            ],
            ['assertGraceExcluded', { returned: { ok: true, pendingCount: 1, needsConsent: false } }],
            [
                'assertGraceIncluded',
                {
                    threw: 'APIError',
                    statusCode: 403,
                    code: 'CONSENT_REQUIRED',
                    message: 'Consent required for: grace',
                    missingDocuments: ['grace'],
                },
            ],
            ['assertFutureNotActive', { returned: { ok: true, pendingCount: 1, needsConsent: false } }],
        ]
    }
    return [
        ['listUnknownDoc', unknownDocError('nope')],
        [
            'listDefaultLimitPages',
            {
                returned: {
                    page1Count: 50,
                    page1HasMore: true,
                    page1HasCursor: true,
                    page1FirstMs: 1500,
                    page1LastMs: 1010,
                    page2Count: 1,
                    page2HasMore: false,
                    page2HasCursor: false,
                    page2FirstMs: 1000,
                },
            },
        ],
        ['listFilteredDocAndAction', { returned: { count: 8, allMatch: true, hasMore: false } }],
        [
            'listInvalidCursor',
            { threw: 'APIError', statusCode: 400, code: 'CONSENT_INVALID_CURSOR', message: 'Invalid cursor' },
        ],
    ]
}

function modelTransferEdges(kind: TransferEdgeKind): readonly Entry[] {
    if (kind === 'fast-paths') {
        return [
            ['unknownBeforeSameUser', { outcome: unknownDocError('unknown'), findManyCalls: 0 }],
            [
                'sameUserFastReturn',
                {
                    outcome: {
                        returned: {
                            transferred: 0,
                            recordsLength: 0,
                            output: 'ok',
                            hooks: { status: 'skipped', failed: [] },
                        },
                    },
                    findManyCalls: 0,
                },
            ],
            [
                'emptySourceSingleQuery',
                {
                    outcome: {
                        returned: {
                            transferred: 0,
                            recordsLength: 0,
                            output: 'ok',
                            hooks: { status: 'skipped', failed: [] },
                        },
                    },
                    findManyCalls: 1,
                },
            ],
        ]
    }
    return [
        [
            'transferPartialAndDedupe',
            {
                returned: {
                    transferred: 4,
                    output: 'ok',
                    hooks: { status: 'completed', failed: [] },
                    transferCtxArgs: [{ hasUser: true, userId: 'u_dst', hasSession: false, xTr: '1' }],
                    afterHookCount: 1,
                    secretLeaked: false,
                    createdPayloads: [
                        {
                            document: 'terms',
                            variant: 'en',
                            revision: 'r1',
                            createdAtMs: 1000,
                            hasTag: true,
                            hasNote: false,
                            hasSecret: true,
                        },
                        {
                            document: 'terms',
                            variant: 'fr',
                            revision: 'r1',
                            createdAtMs: 1001,
                            hasTag: false,
                            hasNote: false,
                            hasSecret: false,
                        },
                        {
                            document: 'marketing',
                            variant: null,
                            revision: null,
                            createdAtMs: 2000,
                            hasTag: false,
                            hasNote: true,
                            hasSecret: false,
                        },
                        {
                            document: 'marketing',
                            variant: null,
                            revision: null,
                            createdAtMs: 2500,
                            hasTag: false,
                            hasNote: false,
                            hasSecret: false,
                        },
                    ],
                },
            },
        ],
        [
            'transferSecondRunAllExisting',
            { returned: { transferred: 0, hooks: { status: 'skipped', failed: [] }, afterHookCountAfterSecondRun: 1 } },
        ],
        [
            'transferSameMsSerialAndReverseRandomTarget',
            {
                returned: {
                    firstTransferred: 2,
                    targetAcceptedAfterTransfer: false,
                    targetLastActionAfterTransfer: 'revoke',
                    targetCreatedAtMs: [4000, 4001],
                    secondTransferred: 0,
                    srcAcceptBatchMktRevoked: false,
                    srcRevokeBatchMktRevoked: false,
                    utf8DefaultAcceptChanged: false,
                    serialAcceptChanged: true,
                    utf8DefaultRevokeChanged: true,
                    serialRevokeChanged: true,
                    relSerialVersion: 'v10',
                    relSerialLastAction: 'revoke',
                    relUtf8Version: 'v9',
                    relUtf8LastAction: 'accept',
                    toLedgerEventIds: ['10', '9'],
                },
            },
        ],
        [
            'transferTransformAndPostCommitFailure',
            {
                returned: {
                    contextErrorThrew: {
                        threw: 'APIError',
                        statusCode: 503,
                        code: 'CONSENT_CONTEXT_UNAVAILABLE',
                        message: 'Failed to resolve consent context',
                    },
                    consentCountAfterContextErr: 1,
                    missingTargetUserCtxSawUser: false,
                    okTransferOutput: 'ok',
                    okTransferVal: 'raw-note',
                    failedOutputTransfer: {
                        transferred: 1,
                        recordsIsNull: true,
                        output: 'failed',
                        hooks: { status: 'completed', failed: [] },
                    },
                    retryTransferredAfterFailedOutput: 0,
                    afterEvents: [
                        { output: 'ok', recordsIsNull: false, hasContext: true },
                        { output: 'failed', recordsIsNull: true, hasContext: true },
                    ],
                    inputCalls: 1,
                    outputCalls: 3,
                    txRollbackAndOutputDegraded: {
                        acceptRollbackThrew: true,
                        acceptCountAfterRollback: 0,
                        transferRollbackThrew: true,
                        transferDstCountAfterRollback: 0,
                        acceptFailOut: {
                            changed: true,
                            output: 'failed',
                            recordsIsNull: true,
                            hooks: { status: 'completed', failed: [] },
                        },
                        revokeFailOut: {
                            changed: true,
                            output: 'failed',
                            recordsIsNull: true,
                            hooks: { status: 'completed', failed: [] },
                        },
                        txAfterHooks: [
                            { op: 'accept', output: 'ok', recordsIsNull: false },
                            { op: 'accept', output: 'failed', recordsIsNull: true },
                            { op: 'revoke', output: 'failed', recordsIsNull: true },
                        ],
                    },
                },
            },
        ],
    ]
}

function modelLoadRows(kind: LoadRowsKind): readonly Entry[] {
    if (kind === 'two-pages-501') {
        return [
            [
                'twoPages501Rows',
                {
                    returned: {
                        calls: 2,
                        firstLimit: 500,
                        firstSortBy: { field: 'id', direction: 'asc' },
                        firstWhere: [{ field: 'userId', value: 'u1' }],
                        secondWhere: [
                            { field: 'userId', value: 'u1' },
                            { field: 'id', operator: 'gt', value: 'r500' },
                        ],
                        total: 501,
                        firstId: 'r501',
                        lastId: 'r500',
                    },
                },
            ],
        ]
    }
    if (kind === 'tail-empty') return [['tailEmptyIdStops', { returned: { calls: 1, total: 500 } }]]
    if (kind === 'stuck-cursor') return [['stuckCursorStops', { returned: { calls: 2, total: 1000 } }]]
    if (kind === 'cap-200') return [['cap200PagesStops', { returned: { calls: 200, total: 100_000 } }]]
    return [['equalCreatedAtUtf8Tiebreak', { returned: { utf8: ['3', '10', '2'], serial: ['3', '2', '10'] } }]]
}

function modelServiceBoundary(h: ServiceBoundaryHistory): readonly Entry[] {
    if (h.op === 'limits-hooks') return modelLimitsHooks(h.kind)
    if (h.op === 'actor-legacy') return modelActorLegacy(h.kind)
    if (h.op === 'upgrade-revision') return modelUpgradeRevision(h.kind)
    if (h.op === 'assert-list') return modelAssertList(h.kind)
    if (h.op === 'transfer-edges') return modelTransferEdges(h.kind)
    return modelLoadRows(h.kind)
}

function reachServiceBoundary(h: ServiceBoundaryHistory): readonly ServiceBoundaryState[] {
    if (h.op === 'limits-hooks') return ['limits-hooks-boundary']
    if (h.op === 'actor-legacy') return ['actor-legacy-resolved']
    if (h.op === 'upgrade-revision') return ['upgrade-revision-checked']
    if (h.op === 'assert-list') return ['assert-list-checked']
    if (h.op === 'transfer-edges') return ['transfer-edges-checked']
    return ['load-rows-tiebreak']
}

oracleProperty<ServiceBoundaryHistory, readonly Entry[]>({
    id: 'service/boundaries-and-legacy',
    owns: ['packages/better-consent/src/service.ts'],
    law: {
        statement:
            'For every service boundary condition, default limits, optional hooks, null-session guards, explicit-context skips, legacy fallback resolution and materialization, version-upgrade revocations, monotonic timestamps, variant lengths, scope/grace assertions, cursor pagination, transfer deduplication/partial columns, and multi-page row loading match the specification model.',
        authority: 'Spec §3.3, §4.2, §5.1 and AGENTS.md legacy/impersonation/append-only rules.',
        limits: 'DB cursor ordering tests against real adapter constraints also run in integration tests.',
    },
    histories: {
        arbitrary: serviceBoundaryArb,
        runs: 60,
        fixedSeeds: SEEDS,
        states: SERVICE_BOUNDARY_STATES,
        constructed: [
            {
                name: 'limits-hooks-default50',
                enters: ['limits-hooks-boundary'],
                build: (): ServiceBoundaryHistory => ({ op: 'limits-hooks', kind: 'default-batch-50' }),
            },
            {
                name: 'actor-legacy-cutoffs',
                enters: ['actor-legacy-resolved'],
                build: (): ServiceBoundaryHistory => ({ op: 'actor-legacy', kind: 'legacy-cutoffs-and-errors' }),
            },
            {
                name: 'upgrade-revision-monotonic',
                enters: ['upgrade-revision-checked'],
                build: (): ServiceBoundaryHistory => ({ op: 'upgrade-revision', kind: 'stale-upgrade-and-monotonic' }),
            },
            {
                name: 'assert-list-scopes',
                enters: ['assert-list-checked'],
                build: (): ServiceBoundaryHistory => ({ op: 'assert-list', kind: 'assert-scopes-grace' }),
            },
            {
                name: 'transfer-fast-paths',
                enters: ['transfer-edges-checked'],
                build: (): ServiceBoundaryHistory => ({ op: 'transfer-edges', kind: 'fast-paths' }),
            },
            {
                name: 'load-rows-utf8-tiebreak',
                enters: ['load-rows-tiebreak'],
                build: (): ServiceBoundaryHistory => ({ op: 'load-rows', kind: 'utf8-tiebreak' }),
            },
        ],
    },
    reached: reachServiceBoundary,
    model: modelServiceBoundary,
    driver: async (h, observe) => {
        const mods = await loadModules(observe)
        if (!mods) return

        const { logger } = createTestLogger()
        const sess = makeSession(false)

        if (h.op === 'limits-hooks') {
            if (h.kind === 'default-batch-50' || h.kind === 'max-bytes-65500' || h.kind === 'transfer-limits') {
                const dbA = createMemoryDb()
                const docs51 = Object.fromEntries(
                    Array.from({ length: 51 }, (_, i) => [
                        `d${i}`,
                        { version: 'v1', required: false, effectiveAt: new Date(1000) },
                    ]),
                )
                const optsA = {
                    documents: docs51,
                    fields: { payload: { type: 'string', required: false } },
                } as unknown as Parameters<typeof mods.schema.buildConsentConfig>[0]
                const cfgA = mods.schema.buildConsentConfig(optsA)
                const getSvcA = () => mods.service.createConsentService(optsA, cfgA)

                if (h.kind === 'default-batch-50') {
                    observe(
                        'accept50',
                        await settledDetailed(async () => {
                            const r = await getSvcA().acceptConsent(
                                dbA.adapter,
                                logger,
                                sess,
                                new Headers(),
                                {
                                    documents: Array.from({ length: 50 }, (_, i) => ({
                                        document: `d${i}`,
                                        version: 'v1',
                                    })),
                                },
                                new Date(2000),
                            )
                            return { changed: r.changed, count: r.records!.length }
                        }),
                    )
                    observe(
                        'accept51',
                        await settledDetailed(() =>
                            getSvcA().acceptConsent(
                                dbA.adapter,
                                logger,
                                sess,
                                new Headers(),
                                {
                                    documents: Array.from({ length: 51 }, (_, i) => ({
                                        document: `d${i}`,
                                        version: 'v1',
                                    })),
                                },
                                new Date(2000),
                            ),
                        ),
                    )
                    return
                }
                if (h.kind === 'max-bytes-65500') {
                    observe(
                        'maxBytes65500Ok',
                        await settledDetailed(async () => {
                            const r = await getSvcA().acceptConsent(
                                dbA.adapter,
                                logger,
                                sess,
                                new Headers(),
                                {
                                    documents: [
                                        { document: 'd50', version: 'v1', fields: { payload: 'x'.repeat(65500) } },
                                    ],
                                },
                                new Date(2000),
                            )
                            const recRaw = r.records![0]! as unknown as Record<string, unknown>
                            return { changed: r.changed, payloadLen: String(recRaw['payload']).length }
                        }),
                    )
                    observe(
                        'maxBytes66000Fail',
                        await settledDetailed(() =>
                            getSvcA().acceptConsent(
                                dbA.adapter,
                                logger,
                                sess,
                                new Headers(),
                                {
                                    documents: [
                                        { document: 'd0', version: 'v1', fields: { payload: 'x'.repeat(66000) } },
                                    ],
                                },
                                new Date(2000),
                            ),
                        ),
                    )
                    const opts80 = {
                        documents: { d2: { version: 'v1', required: false, effectiveAt: new Date(1000) } },
                        limits: { maxBytes: 80, maxBatch: 2 },
                        hooks: {},
                        fields: { payload: { type: 'string', required: false } },
                    } as unknown as Parameters<typeof mods.schema.buildConsentConfig>[0]
                    observe(
                        'overMaxBytes80',
                        await settledDetailed(() =>
                            mods.service
                                .createConsentService(opts80, mods.schema.buildConsentConfig(opts80))
                                .acceptConsent(
                                    createMemoryDb().adapter,
                                    logger,
                                    sess,
                                    new Headers(),
                                    {
                                        documents: [
                                            { document: 'd2', version: 'v1', fields: { payload: 'a'.repeat(90) } },
                                        ],
                                    },
                                    new Date(2000),
                                ),
                        ),
                    )
                    return
                }
                observe(
                    'transferNoHooks',
                    await settledDetailed(async () => {
                        const svcA = getSvcA()
                        await svcA.acceptConsent(
                            dbA.adapter,
                            logger,
                            sess,
                            new Headers(),
                            { documents: Array.from({ length: 50 }, (_, i) => ({ document: `d${i}`, version: 'v1' })) },
                            new Date(2000),
                        )
                        await svcA.acceptConsent(
                            dbA.adapter,
                            logger,
                            sess,
                            new Headers(),
                            { documents: [{ document: 'd50', version: 'v1' }] },
                            new Date(2000),
                        )
                        let userFindOneCalls = 0
                        const spiedNoHookAdapter: DBAdapter = {
                            ...dbA.adapter,
                            findOne: async (args) => {
                                if (args.model === 'user') userFindOneCalls++
                                return dbA.adapter.findOne(args)
                            },
                        }
                        const tr = await svcA.transferUserConsents(spiedNoHookAdapter, logger, {
                            fromUserId: 'alice',
                            toUserId: 'bob',
                            headers: new Headers(),
                        })
                        return { transferred: tr.transferred, hooks: tr.hooks, userFindOneCalls }
                    }),
                )
                const dbB = createMemoryDb()
                const optsB = {
                    documents: {
                        d0: { version: 'v1', required: false, revocable: true, effectiveAt: new Date(1000) },
                        d1: { version: 'v1', required: false, revocable: true, effectiveAt: new Date(1000) },
                    },
                    limits: { maxBytes: 80, maxBatch: 2 },
                    hooks: {},
                } as unknown as Parameters<typeof mods.schema.buildConsentConfig>[0]
                const svcB = mods.service.createConsentService(optsB, mods.schema.buildConsentConfig(optsB))
                await svcB.acceptConsent(
                    dbB.adapter,
                    logger,
                    sess,
                    new Headers(),
                    {
                        documents: [
                            { document: 'd0', version: 'v1' },
                            { document: 'd1', version: 'v1' },
                        ],
                    },
                    new Date(2000),
                )
                observe(
                    'transferEmptyHooks',
                    await settledDetailed(async () => {
                        const tr = await svcB.transferUserConsents(dbB.adapter, logger, {
                            fromUserId: 'alice',
                            toUserId: 'bob',
                            headers: new Headers(),
                        })
                        return { transferred: tr.transferred, hooks: tr.hooks }
                    }),
                )
                return
            }

            if (h.kind === 'custom-batch-2-and-null-session') {
                const dbB = createMemoryDb()
                const optsB = {
                    documents: {
                        d0: { version: 'v1', required: false, revocable: true, effectiveAt: new Date(1000) },
                        d1: { version: 'v1', required: false, revocable: true, effectiveAt: new Date(1000) },
                        d2: { version: 'v1', required: false, revocable: true, effectiveAt: new Date(1000) },
                    },
                    limits: { maxBytes: 80, maxBatch: 2 },
                    hooks: {},
                } as unknown as Parameters<typeof mods.schema.buildConsentConfig>[0]
                const svcB = mods.service.createConsentService(optsB, mods.schema.buildConsentConfig(optsB))
                observe(
                    'nullSessionEmptyAccept',
                    await settledDetailed(() =>
                        svcB.acceptConsent(
                            dbB.adapter,
                            logger,
                            null as never,
                            new Headers(),
                            { documents: [] },
                            new Date(2000),
                        ),
                    ),
                )
                observe(
                    'nonArrayAccept',
                    await settledDetailed(() =>
                        svcB.acceptConsent(
                            dbB.adapter,
                            logger,
                            sess,
                            new Headers(),
                            { documents: 'bad' as never },
                            new Date(2000),
                        ),
                    ),
                )
                observe(
                    'overBatch3',
                    await settledDetailed(() =>
                        svcB.acceptConsent(
                            dbB.adapter,
                            logger,
                            sess,
                            new Headers(),
                            {
                                documents: [
                                    { document: 'd0', version: 'v1' },
                                    { document: 'd1', version: 'v1' },
                                    { document: 'd2', version: 'v1' },
                                ],
                            },
                            new Date(2000),
                        ),
                    ),
                )
                observe(
                    'exactBatch2',
                    await settledDetailed(async () => {
                        const r = await svcB.acceptConsent(
                            dbB.adapter,
                            logger,
                            sess,
                            new Headers(),
                            {
                                documents: [
                                    { document: 'd0', version: 'v1' },
                                    { document: 'd1', version: 'v1' },
                                ],
                            },
                            new Date(2000),
                        )
                        return { changed: r.changed, count: r.records!.length, hooks: r.hooks }
                    }),
                )
                observe(
                    'nullSessionEmptyRevoke',
                    await settledDetailed(() =>
                        svcB.revokeConsent(
                            dbB.adapter,
                            logger,
                            null as never,
                            new Headers(),
                            { documents: [] },
                            new Date(2000),
                        ),
                    ),
                )
                return
            }

            const dbC = createMemoryDb()
            const optsC = {
                documents: { d0: { version: 'v1', required: false, revocable: true, effectiveAt: new Date(1000) } },
                hooks: { accept: {}, revoke: {}, transfer: {} },
            } as unknown as Parameters<typeof mods.schema.buildConsentConfig>[0]
            const svcC = mods.service.createConsentService(optsC, mods.schema.buildConsentConfig(optsC))
            observe(
                'emptySubHooks',
                await settledDetailed(async () => {
                    const acc = await svcC.acceptConsent(
                        dbC.adapter,
                        logger,
                        sess,
                        new Headers(),
                        { documents: [{ document: 'd0', version: 'v1' }] },
                        new Date(2000),
                    )
                    const rev = await svcC.revokeConsent(
                        dbC.adapter,
                        logger,
                        sess,
                        new Headers(),
                        { documents: [{ document: 'd0' }] },
                        new Date(3000),
                    )
                    const tr = await svcC.transferUserConsents(dbC.adapter, logger, {
                        fromUserId: 'alice',
                        toUserId: 'bob',
                        headers: new Headers(),
                    })
                    return { acceptHooks: acc.hooks, revokeHooks: rev.hooks, transferHooks: tr.hooks }
                }),
            )
            return
        }

        if (h.op === 'actor-legacy') {
            const db = createMemoryDb()
            let findManyCalls = 0
            const countedAdapter: DBAdapter = {
                ...db.adapter,
                async findMany(args) {
                    findManyCalls++
                    return db.adapter.findMany(args)
                },
            }
            let contextCalls = 0
            let legacyCalls = 0
            let lastContextCall: unknown
            let lastLegacyCall: unknown
            const opts = {
                documents: {
                    terms: {
                        version: 'v1',
                        effectiveAt: new Date(2000),
                        enforceAt: new Date(2000),
                        when: (c: unknown) => (c as { region?: string } | undefined)?.region === 'EU',
                    },
                },
                context: (input: { user: unknown; session: unknown; headers: Headers }) => {
                    contextCalls++
                    lastContextCall = {
                        userId: (input.user as { id?: string } | null | undefined)?.id ?? null,
                        sessionId: extractSessionId(input.session),
                        xCtx: input.headers.get('x-ctx'),
                    }
                    return { region: input.headers.get('x-ctx') === 'yes' ? 'EU' : 'US' }
                },
                legacyAcceptedAt: (input: {
                    userId: string
                    user: unknown
                    session: unknown
                    context: unknown
                    headers: Headers
                    document: string
                }) => {
                    legacyCalls++
                    lastLegacyCall = {
                        userId: input.userId,
                        userIdFromUser: (input.user as { id?: string } | null | undefined)?.id ?? null,
                        sessionId: extractSessionId(input.session),
                        context: input.context,
                        xCtx: input.headers.get('x-ctx'),
                        document: input.document,
                    }
                    return new Date(2000)
                },
            } as unknown as Parameters<typeof mods.schema.buildConsentConfig>[0]
            const cfg = mods.schema.buildConsentConfig(opts)
            const svc = mods.service.createConsentService(opts, cfg)

            if (h.kind === 'explicit-ctx-and-direct') {
                observe(
                    'directResolve',
                    await settledDetailed(async () => {
                        const docs = await svc.resolveDocuments({
                            adapter: countedAdapter,
                            context: { region: 'EU' },
                            headers: new Headers(),
                            now: new Date(2000),
                        })
                        return docs.map((d) => ({ id: d.id, version: d.version, applicable: d.applicable }))
                    }),
                )
                contextCalls = 0
                legacyCalls = 0
                findManyCalls = 0
                observe(
                    'explicitCtxNullUser',
                    await settledDetailed(async () => {
                        const res = await svc.getStatusForActor(
                            countedAdapter,
                            {
                                userId: null,
                                user: { id: 'anon' },
                                session: null,
                                headers: new Headers(),
                                hasExplicitContext: true,
                                context: { region: 'EU' },
                            },
                            new Date(2000),
                        )
                        return {
                            contextCalls,
                            findManyCalls,
                            legacyCalls,
                            context: res.context,
                            applicable: res.status.documents[0]!.applicable,
                            accepted: res.status.documents[0]!.accepted,
                        }
                    }),
                )
                observe(
                    'noLegacyStrictNull',
                    await settledDetailed(async () => {
                        const noLegOpts = {
                            documents: { terms: { version: 'v1', effectiveAt: new Date(2000) } },
                        } as unknown as Parameters<typeof mods.schema.buildConsentConfig>[0]
                        const noLegSvc = mods.service.createConsentService(
                            noLegOpts,
                            mods.schema.buildConsentConfig(noLegOpts),
                        )
                        const res = await noLegSvc.getStatusForActor(
                            db.adapter,
                            { userId: 'u_empty', user: { id: 'u_empty' }, session: sess, headers: new Headers() },
                            new Date(2500),
                        )
                        return { legacyAtStrictNull: Object.is(res.legacyAt, null) }
                    }),
                )
                return
            }

            if (h.kind === 'implicit-ctx-and-forward') {
                observe(
                    'implicitCtxAndLegacyForward',
                    await settledDetailed(async () => {
                        const res = await svc.getStatusForActor(
                            countedAdapter,
                            {
                                userId: 'u_leg',
                                user: { id: 'u_leg', createdAt: new Date(500) },
                                session: makeSession(false),
                                headers: new Headers({ 'x-ctx': 'yes' }),
                            },
                            new Date(2000),
                        )
                        return {
                            contextCall: lastContextCall,
                            legacyCall: lastLegacyCall,
                            applicable: res.status.documents[0]!.applicable,
                            accepted: res.status.documents[0]!.accepted,
                            legacyAccepted: res.status.documents[0]!.legacyAccepted,
                            acceptedAtMs: res.status.documents[0]!.acceptedAt?.getTime() ?? null,
                            legacyAtMs:
                                res.legacyAt instanceof Date
                                    ? res.legacyAt.getTime()
                                    : (res.legacyAt?.get('terms')?.getTime() ?? null),
                        }
                    }),
                )
                observe(
                    'forwardThroughAcceptAndRevoke',
                    await settledDetailed(async () => {
                        const dbRel = createMemoryDb()
                        await dbRel.adapter.create({
                            model: 'consentRelease',
                            data: {
                                id: 'rel_1',
                                document: 'terms',
                                version: 'v2',
                                revision: null,
                                revisions: null,
                                effectiveAt: new Date(2000),
                                enforceAt: new Date(2000),
                                createdAt: new Date(1000),
                            },
                        })
                        const ctxArgs: unknown[] = []
                        const resolveHeaders: (string | null)[] = []
                        const optsRel = {
                            documents: {
                                terms: { version: 'v1', required: false, revocable: true, effectiveAt: new Date(1000) },
                            },
                            releases: { enabled: true },
                            resolve: (input: { headers: Headers }) => {
                                resolveHeaders.push(input.headers.get('x-fwd'))
                                return {}
                            },
                            context: (input: { user: unknown; session: unknown; headers: Headers }) => {
                                ctxArgs.push({
                                    userId: (input.user as { id?: string } | null | undefined)?.id ?? null,
                                    sessionId: extractSessionId(input.session),
                                    xFwd: input.headers.get('x-fwd'),
                                })
                                return {}
                            },
                        } as unknown as Parameters<typeof mods.schema.buildConsentConfig>[0]
                        const svcRel = mods.service.createConsentService(
                            optsRel,
                            mods.schema.buildConsentConfig(optsRel),
                        )
                        const acc = await svcRel.acceptConsent(
                            dbRel.adapter,
                            logger,
                            sess,
                            new Headers({ 'x-fwd': 'acc-1' }),
                            { documents: [{ document: 'terms', version: 'v2' }] },
                            new Date(2000),
                        )
                        const rev = await svcRel.revokeConsent(
                            dbRel.adapter,
                            logger,
                            sess,
                            new Headers({ 'x-fwd': 'rev-1' }),
                            { documents: [{ document: 'terms' }] },
                            new Date(3000),
                        )
                        return {
                            acceptedVersion: acc.records![0]!.version,
                            revokedCount: rev.records!.length,
                            ctxArgs,
                            resolveHeaders,
                        }
                    }),
                )
                return
            }

            const runLegacy = async (
                legacyAcceptedAt: unknown,
                actorUser: { id: string; createdAt?: unknown } | null = { id: 'u_empty', createdAt: new Date(500) },
                withStrictNull = false,
            ) => {
                const lOpts = {
                    documents: { terms: { version: 'v1', effectiveAt: new Date(2000) } },
                    legacyAcceptedAt,
                } as unknown as Parameters<typeof mods.schema.buildConsentConfig>[0]
                const lSvc = mods.service.createConsentService(
                    lOpts,
                    mods.schema.buildConsentConfig({ documents: lOpts.documents }),
                )
                const r = await lSvc.getStatusForActor(
                    db.adapter,
                    {
                        userId: 'u_empty',
                        user: actorUser as Parameters<typeof lSvc.getStatusForActor>[1]['user'],
                        session: sess,
                        headers: new Headers(),
                    },
                    new Date(2500),
                )
                const d = r.status.documents[0]!
                return {
                    legacyAccepted: d.legacyAccepted,
                    accepted: d.accepted,
                    acceptedAtMs: d.acceptedAt?.getTime() ?? null,
                    ...(withStrictNull ? { strictNull: Object.is(r.legacyAt, null) } : {}),
                }
            }
            const runFnScopeFilter = async () => {
                const seenDocs: string[] = []
                const sOpts = {
                    documents: {
                        reqApp: { version: 'v1', required: true, effectiveAt: new Date(1000) },
                        optDefault: { version: 'v1', required: false, revocable: true, effectiveAt: new Date(1000) },
                        optLegacy: {
                            version: 'v1',
                            required: false,
                            revocable: true,
                            allowLegacy: true,
                            effectiveAt: new Date(1000),
                        },
                        nonApp: { version: 'v1', required: true, effectiveAt: new Date(1000), when: () => false },
                    },
                    legacyAcceptedAt: ({ document }: { document: string }) => {
                        seenDocs.push(document)
                        return new Date(2000)
                    },
                } as unknown as Parameters<typeof mods.schema.buildConsentConfig>[0]
                const sSvc = mods.service.createConsentService(sOpts, mods.schema.buildConsentConfig(sOpts))
                const r = await sSvc.getStatusForActor(
                    db.adapter,
                    {
                        userId: 'u_empty',
                        user: { id: 'u_empty', createdAt: new Date(500) },
                        session: sess,
                        headers: new Headers(),
                    },
                    new Date(2500),
                )
                return {
                    seenDocs,
                    accepted: Object.fromEntries(r.status.documents.map((doc) => [doc.document, doc.accepted])),
                }
            }
            observe(
                'legacyCases',
                await settledDetailed(async () => ({
                    staticEqual: await runLegacy(new Date(2000)),
                    staticUserEqualCutoff: await runLegacy(new Date(2000), {
                        id: 'u_empty',
                        createdAt: new Date(2000),
                    }),
                    staticUserStringCreatedAt: await runLegacy(new Date(2000), {
                        id: 'u_empty',
                        createdAt: '1970-01-01T00:00:01.000Z',
                    }),
                    staticUserAfterCutoff: await runLegacy(
                        new Date(2000),
                        { id: 'u_empty', createdAt: new Date(2001) },
                        true,
                    ),
                    staticUserMissingCreatedAt: await runLegacy(new Date(2000), { id: 'u_empty' }, true),
                    staticUserNull: await runLegacy(new Date(2000), null, true),
                    staticUserInvalidCreatedAt: await runLegacy(
                        new Date(2000),
                        { id: 'u_empty', createdAt: 'not-a-date' },
                        true,
                    ),
                    staticBefore: await runLegacy(new Date(1999)),
                    staticInvalid: await runLegacy(
                        new Date(Number.NaN),
                        { id: 'u_empty', createdAt: new Date(500) },
                        true,
                    ),
                    fnNull: await runLegacy(() => null),
                    fnUndefined: await runLegacy(() => undefined),
                    fnNonDate: await runLegacy(() => '2026-01-01T00:00:00.000Z'),
                    fnInvalidDate: await runLegacy(() => new Date(Number.NaN)),
                    fnScopeFilter: await runFnScopeFilter(),
                    fnApiError: await settledDetailed(() =>
                        runLegacy(() => {
                            throw new APIError('FORBIDDEN', { code: 'LEGACY_DENIED', message: 'Legacy blocked' })
                        }),
                    ),
                    fnGenericError: await settledDetailed(() =>
                        runLegacy(() => {
                            throw new Error('legacy lookup boom')
                        }),
                    ),
                })),
            )
            return
        }

        if (h.op === 'upgrade-revision') {
            if (h.kind === 'legacy-accept-flow') {
                const db1 = createMemoryDb()
                const opts1 = {
                    documents: {
                        terms: { version: 'v1', revision: 'r1', effectiveAt: new Date(1000) },
                        siblingLegacy: { version: 'v1', effectiveAt: new Date(1000) },
                    },
                    legacyAcceptedAt: new Date(2000),
                } as unknown as Parameters<typeof mods.schema.buildConsentConfig>[0]
                const svc1 = mods.service.createConsentService(opts1, mods.schema.buildConsentConfig(opts1))
                observe(
                    'legacyBeforeAccept',
                    await settledDetailed(async () => {
                        const r = await svc1.getStatusForActor(
                            db1.adapter,
                            { userId: 'alice', user: sess.user, session: sess, headers: new Headers() },
                            new Date(2500),
                        )
                        const d = r.status.documents[0]!
                        return {
                            legacyAccepted: d.legacyAccepted,
                            accepted: d.accepted,
                            acceptedVersion: d.acceptedVersion,
                            acceptedAtMs: d.acceptedAt?.getTime() ?? null,
                            acceptedRevision: d.acceptedRevision,
                        }
                    }),
                )
                observe(
                    'acceptOnLegacy',
                    await settledDetailed(async () => {
                        const r = await svc1.acceptConsent(
                            db1.adapter,
                            logger,
                            sess,
                            new Headers(),
                            { documents: [{ document: 'terms', version: 'v1', revision: 'r1' }] },
                            new Date(3000),
                        )
                        const d = r.status!.documents[0]!
                        const sib = r.status!.documents.find((doc) => doc.document === 'siblingLegacy')!
                        return {
                            changed: r.changed,
                            appended: r.records!.length,
                            legacyAccepted: d.legacyAccepted,
                            acceptedAtMs: d.acceptedAt?.getTime() ?? null,
                            acceptedRevision: d.acceptedRevision,
                            siblingLegacyAccepted: sib.legacyAccepted,
                        }
                    }),
                )
                observe(
                    'repeatAfterLegacyAccept',
                    await settledDetailed(async () => {
                        const r = await svc1.acceptConsent(
                            db1.adapter,
                            logger,
                            sess,
                            new Headers(),
                            { documents: [{ document: 'terms', version: 'v1', revision: 'r1' }] },
                            new Date(3500),
                        )
                        return { changed: r.changed, appended: r.records!.length }
                    }),
                )
                return
            }

            if (h.kind === 'stale-upgrade-and-monotonic') {
                const db2 = createMemoryDb()
                await db2.adapter.create({
                    model: 'consent',
                    data: {
                        id: 'seed_1',
                        userId: 'u_up',
                        document: 'marketing',
                        version: 'v1',
                        action: 'accept',
                        variant: 'en',
                        revision: 'rev-old',
                        createdAt: new Date(5000),
                    },
                })
                let staleRevokeHooks = 0
                const opts2 = {
                    documents: {
                        marketing: {
                            version: 'v2',
                            revision: 'rev-new',
                            required: false,
                            revocable: true,
                            effectiveAt: new Date(1000),
                        },
                    },
                    hooks: {
                        revoke: {
                            after: () => {
                                staleRevokeHooks++
                            },
                        },
                    },
                } as unknown as Parameters<typeof mods.schema.buildConsentConfig>[0]
                const svc2 = mods.service.createConsentService(opts2, mods.schema.buildConsentConfig(opts2))
                const sess2 = {
                    user: { id: 'u_up', email: 'up@example.com' },
                    session: { id: 'sess_up', userId: 'u_up' },
                }
                observe(
                    'beforeUpgradeStatus',
                    await settledDetailed(async () => {
                        const r = await svc2.getStatusForActor(
                            db2.adapter,
                            { userId: 'u_up', user: sess2.user, session: sess2, headers: new Headers() },
                            new Date(5000),
                        )
                        const d = r.status.documents[0]!
                        return {
                            accepted: d.accepted,
                            acceptedVersion: d.acceptedVersion,
                            acceptedRevision: d.acceptedRevision,
                            acceptedAtMs: d.acceptedAt?.getTime() ?? null,
                            variant: d.variant,
                        }
                    }),
                )
                observe(
                    'revokeBadVer',
                    await settledDetailed(() =>
                        svc2.revokeConsent(
                            db2.adapter,
                            logger,
                            sess2,
                            new Headers(),
                            { documents: [{ document: 'marketing', version: 'v999' }] },
                            new Date(5000),
                        ),
                    ),
                )
                observe(
                    'revokeOldVer',
                    await settledDetailed(async () => {
                        const r = await svc2.revokeConsent(
                            db2.adapter,
                            logger,
                            sess2,
                            new Headers(),
                            { documents: [{ document: 'marketing', version: 'v1' }] },
                            new Date(5000),
                        )
                        return {
                            changed: r.changed,
                            appended: r.records!.length,
                            version: r.records![0]!.version,
                            createdAtMs: r.records![0]!.createdAt.getTime(),
                            revokeHooks: staleRevokeHooks,
                        }
                    }),
                )
                observe(
                    'revokeNewVer',
                    await settledDetailed(async () => {
                        const r = await svc2.revokeConsent(
                            db2.adapter,
                            logger,
                            sess2,
                            new Headers(),
                            { documents: [{ document: 'marketing', version: 'v2' }] },
                            new Date(5000),
                        )
                        return { changed: r.changed, appended: r.records!.length }
                    }),
                )
                observe(
                    'acceptOlderNow',
                    await settledDetailed(async () => {
                        const r = await svc2.acceptConsent(
                            db2.adapter,
                            logger,
                            sess2,
                            new Headers(),
                            {
                                documents: [
                                    {
                                        document: 'marketing',
                                        version: 'v2',
                                        variant: 'v'.repeat(64),
                                        revision: 'rev-new',
                                    },
                                ],
                            },
                            new Date(4000),
                        )
                        return {
                            changed: r.changed,
                            createdAtMs: r.records![0]!.createdAt.getTime(),
                            variantLen: r.records![0]!.variant?.length ?? 0,
                            revision: r.records![0]!.revision,
                        }
                    }),
                )
                observe(
                    'revokeEqualNow',
                    await settledDetailed(async () => {
                        const r = await svc2.revokeConsent(
                            db2.adapter,
                            logger,
                            sess2,
                            new Headers(),
                            { documents: [{ document: 'marketing' }] },
                            new Date(5001),
                        )
                        return {
                            changed: r.changed,
                            createdAtMs: r.records![0]!.createdAt.getTime(),
                            revision: r.records![0]!.revision,
                        }
                    }),
                )
                return
            }

            if (h.kind === 'revoke-fallbacks-and-variant') {
                const db3 = createMemoryDb()
                const opts3 = {
                    documents: {
                        docWithRev: {
                            version: 'v1',
                            revision: 'doc-rev',
                            required: false,
                            revocable: true,
                            allowLegacy: true,
                            effectiveAt: new Date(1000),
                        },
                        docNoRev: {
                            version: 'v1',
                            required: false,
                            revocable: true,
                            allowLegacy: true,
                            effectiveAt: new Date(1000),
                        },
                    },
                    legacyAcceptedAt: new Date(1000),
                } as unknown as Parameters<typeof mods.schema.buildConsentConfig>[0]
                const svc3 = mods.service.createConsentService(opts3, mods.schema.buildConsentConfig(opts3))
                observe(
                    'revokeRevisionFallbacks',
                    await settledDetailed(async () => {
                        const rDocRev = await svc3.revokeConsent(
                            db3.adapter,
                            logger,
                            sess,
                            new Headers(),
                            { documents: [{ document: 'docWithRev' }] },
                            new Date(2000),
                        )
                        const rNull = await svc3.revokeConsent(
                            db3.adapter,
                            logger,
                            sess,
                            new Headers(),
                            { documents: [{ document: 'docNoRev' }] },
                            new Date(2000),
                        )
                        await svc3.acceptConsent(
                            db3.adapter,
                            logger,
                            sess,
                            new Headers(),
                            { documents: [{ document: 'docWithRev', version: 'v1', revision: 'doc-rev' }] },
                            new Date(2500),
                        )
                        const rExplicit = await svc3.revokeConsent(
                            db3.adapter,
                            logger,
                            sess,
                            new Headers(),
                            { documents: [{ document: 'docWithRev', revision: 'r-override' }] },
                            new Date(3000),
                        )
                        return {
                            siblingLegacyAcceptedDuringRevoke: rDocRev.status!.documents[1]!.legacyAccepted,
                            fromDocRevision: rDocRev.records![0]!.revision,
                            fromNullChain: rNull.records![0]!.revision,
                            fromExplicitOverride: rExplicit.records![0]!.revision,
                        }
                    }),
                )
                observe(
                    'variantEmpty',
                    await settledDetailed(() =>
                        svc3.acceptConsent(
                            db3.adapter,
                            logger,
                            sess,
                            new Headers(),
                            { documents: [{ document: 'docNoRev', version: 'v1', variant: '' }] },
                            new Date(4000),
                        ),
                    ),
                )
                observe(
                    'variantTooLong',
                    await settledDetailed(() =>
                        svc3.acceptConsent(
                            db3.adapter,
                            logger,
                            sess,
                            new Headers(),
                            { documents: [{ document: 'docNoRev', version: 'v1', variant: 'a'.repeat(65) }] },
                            new Date(4000),
                        ),
                    ),
                )
                const probeRevokeRev = (revision: unknown) =>
                    settledDetailed(async () => {
                        const out = await svc3.revokeConsent(
                            db3.adapter,
                            logger,
                            sess,
                            new Headers(),
                            {
                                documents: [{ document: 'docNoRev', revision: revision as string }],
                            },
                            new Date(4500),
                        )
                        return out.records![0]!.revision?.length ?? 0
                    })
                const emptyRev = await probeRevokeRev('')
                const rev513 = await probeRevokeRev('r'.repeat(513))
                const revCtrl = await probeRevokeRev('bad\nrev')
                const revNonStr = await probeRevokeRev(123)
                await svc3.acceptConsent(
                    db3.adapter,
                    logger,
                    sess,
                    new Headers(),
                    { documents: [{ document: 'docNoRev', version: 'v1' }] },
                    new Date(4400),
                )
                observe('revokeRevisionValidation', {
                    returned: {
                        emptyRev,
                        rev513,
                        revCtrl,
                        revNonStr,
                        rev512Ok: await probeRevokeRev('r'.repeat(512)),
                    },
                })
                const banSession = (
                    banned: boolean,
                    banExpires?: Date | string | number | null,
                ): Parameters<typeof svc3.acceptConsent>[2] => ({
                    ...sess,
                    user: {
                        ...sess.user,
                        banned,
                        ...(banExpires !== undefined ? { banExpires } : {}),
                    },
                })
                const acceptWithBan = (doc: string, s: Parameters<typeof svc3.acceptConsent>[2]) =>
                    settledDetailed(async () => {
                        const out = await svc3.acceptConsent(
                            db3.adapter,
                            logger,
                            s,
                            new Headers(),
                            {
                                documents: [
                                    {
                                        document: doc,
                                        version: 'v1',
                                        ...(doc === 'docWithRev' ? { revision: 'doc-rev' } : {}),
                                    },
                                ],
                            },
                            new Date(5000),
                        )
                        return { changed: out.changed }
                    })
                observe('bannedUserPolicy', {
                    returned: {
                        bannedFalse: await acceptWithBan('docNoRev', banSession(false)),
                        bannedPermanent: await acceptWithBan('docNoRev', banSession(true)),
                        bannedNullExpiry: await acceptWithBan('docNoRev', banSession(true, null)),
                        bannedFutureExpiry: await acceptWithBan('docNoRev', banSession(true, new Date(5001))),
                        bannedInvalidExpiry: await acceptWithBan('docNoRev', banSession(true, 'not-a-date')),
                        bannedNanExpiry: await acceptWithBan('docNoRev', banSession(true, new Date(Number.NaN))),
                        bannedEqualExpiryDate: await acceptWithBan('docNoRev', banSession(true, new Date(5000))),
                        bannedPastExpiryString: await acceptWithBan(
                            'docWithRev',
                            banSession(true, new Date(4999).toISOString()),
                        ),
                        bannedPastExpiryNumber: await acceptWithBan('docWithRev', banSession(true, 4999)),
                        revokeAllowedWhileBanned: await settledDetailed(async () => {
                            const out = await svc3.revokeConsent(
                                db3.adapter,
                                logger,
                                banSession(true),
                                new Headers(),
                                { documents: [{ document: 'docNoRev' }] },
                                new Date(5002),
                            )
                            return { changed: out.changed }
                        }),
                    },
                })
                return
            }

            const mapDoc = {
                id: 'm',
                version: 'v1',
                required: true,
                revocable: false,
                applicable: true,
                effectiveAt: null,
                enforceAt: null,
                path: null,
                scopes: [],
                revision: null,
                revisions: { en: 'shared', fr: 'shared', de: 'rev-de' },
                upcoming: null,
            }
            const singleDoc = { ...mapDoc, id: 's', revision: 'r1', revisions: null }
            const noRevDoc = { ...mapDoc, id: 'n', revision: null, revisions: null }
            observe(
                'resolveRevisionDirect',
                await settledDetailed(async () => ({
                    mapMissingRev: await settledDetailed(async () =>
                        mods.service.resolveRevisionAndVariant(mapDoc, undefined, null),
                    ),
                    mapMissingVariant: await settledDetailed(async () =>
                        mods.service.resolveRevisionAndVariant(mapDoc, 'missing', 'shared'),
                    ),
                    mapProtoVariant: await settledDetailed(async () =>
                        mods.service.resolveRevisionAndVariant(mapDoc, 'toString', 'shared'),
                    ),
                    mapWrongRevForVariant: await settledDetailed(async () =>
                        mods.service.resolveRevisionAndVariant(mapDoc, 'de', 'wrong'),
                    ),
                    mapExactVariant: await settledDetailed(async () =>
                        mods.service.resolveRevisionAndVariant(mapDoc, 'en', 'shared'),
                    ),
                    mapUniqueRevInferredVariant: await settledDetailed(async () =>
                        mods.service.resolveRevisionAndVariant(mapDoc, undefined, 'rev-de'),
                    ),
                    mapAmbiguousRevVariantNull: await settledDetailed(async () =>
                        mods.service.resolveRevisionAndVariant(mapDoc, undefined, 'shared'),
                    ),
                    mapUnknownRevNoVariant: await settledDetailed(async () =>
                        mods.service.resolveRevisionAndVariant(mapDoc, undefined, 'unknown'),
                    ),
                    singleMissingRev: await settledDetailed(async () =>
                        mods.service.resolveRevisionAndVariant(singleDoc, undefined, null),
                    ),
                    singleWrongRev: await settledDetailed(async () =>
                        mods.service.resolveRevisionAndVariant(singleDoc, 'en', 'wrong'),
                    ),
                    singleOk: await settledDetailed(async () =>
                        mods.service.resolveRevisionAndVariant(singleDoc, 'en', 'r1'),
                    ),
                    nonePassThrough: await settledDetailed(async () =>
                        mods.service.resolveRevisionAndVariant(noRevDoc, 'en', 'custom'),
                    ),
                    noneDefaults: await settledDetailed(async () =>
                        mods.service.resolveRevisionAndVariant(noRevDoc, undefined, undefined),
                    ),
                })),
            )
            return
        }

        if (h.op === 'assert-list') {
            const db = createMemoryDb()
            const opts = {
                documents: {
                    terms: {
                        version: 'v1',
                        required: true,
                        effectiveAt: new Date(1000),
                        enforceAt: new Date(1000),
                        scopes: ['s1'],
                    },
                    optS2: {
                        version: 'v1',
                        required: false,
                        effectiveAt: new Date(1000),
                        enforceAt: new Date(1000),
                        scopes: ['s2'],
                    },
                    optS3: {
                        version: 'v1',
                        required: false,
                        effectiveAt: new Date(1000),
                        enforceAt: new Date(1000),
                        scopes: ['s3'],
                    },
                    grace: {
                        version: 'v1',
                        required: true,
                        effectiveAt: new Date(1000),
                        enforceAt: new Date(5000),
                        scopes: ['grace'],
                    },
                    future: {
                        version: 'v1',
                        required: true,
                        effectiveAt: new Date(8000),
                        enforceAt: new Date(9000),
                        scopes: ['future'],
                    },
                },
            } as unknown as Parameters<typeof mods.schema.buildConsentConfig>[0]
            const svc = mods.service.createConsentService(opts, mods.schema.buildConsentConfig(opts))

            if (h.kind === 'assert-scopes-grace') {
                await svc.acceptConsent(
                    db.adapter,
                    logger,
                    sess,
                    new Headers(),
                    { documents: [{ document: 'terms', version: 'v1' }] },
                    new Date(1500),
                )
                observe(
                    'assertUnknown',
                    await settledDetailed(() =>
                        svc.assertConsentForActor(
                            db.adapter,
                            {
                                userId: 'alice',
                                user: sess.user,
                                session: sess,
                                headers: new Headers(),
                                documents: ['terms', 'missing'],
                            },
                            new Date(2000),
                        ),
                    ),
                )
                observe(
                    'assertMultiScopes',
                    await settledDetailed(() =>
                        svc.assertConsentForActor(
                            db.adapter,
                            {
                                userId: 'alice',
                                user: sess.user,
                                session: sess,
                                headers: new Headers(),
                                scopes: ['s1', 's2'],
                            },
                            new Date(2000),
                        ),
                    ),
                )
                observe(
                    'assertGraceExcluded',
                    await settledDetailed(async () => {
                        const status = await svc.assertConsentForActor(
                            db.adapter,
                            {
                                userId: 'alice',
                                user: sess.user,
                                session: sess,
                                headers: new Headers(),
                                documents: ['grace'],
                                includeGracePeriod: false,
                            },
                            new Date(2000),
                        )
                        return {
                            ok: true,
                            pendingCount: status.pendingDocuments.length,
                            needsConsent: status.needsConsent,
                        }
                    }),
                )
                observe(
                    'assertGraceIncluded',
                    await settledDetailed(() =>
                        svc.assertConsentForActor(
                            db.adapter,
                            {
                                userId: 'alice',
                                user: sess.user,
                                session: sess,
                                headers: new Headers(),
                                documents: ['grace'],
                                includeGracePeriod: true,
                            },
                            new Date(2000),
                        ),
                    ),
                )
                observe(
                    'assertFutureNotActive',
                    await settledDetailed(async () => {
                        const status = await svc.assertConsentForActor(
                            db.adapter,
                            {
                                userId: 'alice',
                                user: sess.user,
                                session: sess,
                                headers: new Headers(),
                                documents: ['future'],
                                includeGracePeriod: true,
                            },
                            new Date(2000),
                        )
                        return {
                            ok: true,
                            pendingCount: status.pendingDocuments.length,
                            needsConsent: status.needsConsent,
                        }
                    }),
                )
                return
            }

            for (let i = 0; i < 51; i++) {
                await db.adapter.create({
                    model: 'consent',
                    data: {
                        id: `l_${String(i).padStart(3, '0')}`,
                        userId: 'u_list',
                        document: i % 2 === 0 ? 'terms' : 'optS2',
                        version: 'v1',
                        action: i % 3 === 0 ? 'revoke' : 'accept',
                        variant: null,
                        revision: null,
                        createdAt: new Date(1000 + i * 10),
                    },
                })
            }
            observe(
                'listUnknownDoc',
                await settledDetailed(() =>
                    svc.listUserConsents(db.adapter, { userId: 'u_list', document: 'nope' }, false),
                ),
            )
            observe(
                'listDefaultLimitPages',
                await settledDetailed(async () => {
                    const page1 = await svc.listUserConsents(db.adapter, { userId: 'u_list' }, false)
                    const page2 = await svc.listUserConsents(
                        db.adapter,
                        { userId: 'u_list', cursor: page1.nextCursor ?? undefined },
                        false,
                    )
                    return {
                        page1Count: page1.records.length,
                        page1HasMore: page1.hasMore,
                        page1HasCursor: page1.nextCursor !== null,
                        page1FirstMs: page1.records[0]!.createdAt.getTime(),
                        page1LastMs: page1.records.at(-1)!.createdAt.getTime(),
                        page2Count: page2.records.length,
                        page2HasMore: page2.hasMore,
                        page2HasCursor: page2.nextCursor !== null,
                        page2FirstMs: page2.records[0]!.createdAt.getTime(),
                    }
                }),
            )
            observe(
                'listFilteredDocAndAction',
                await settledDetailed(async () => {
                    const p = await svc.listUserConsents(
                        db.adapter,
                        { userId: 'u_list', document: 'optS2', action: 'revoke' },
                        false,
                    )
                    return {
                        count: p.records.length,
                        allMatch: p.records.every((r) => r.document === 'optS2' && r.action === 'revoke'),
                        hasMore: p.hasMore,
                    }
                }),
            )
            observe(
                'listInvalidCursor',
                await settledDetailed(() =>
                    svc.listUserConsents(db.adapter, { userId: 'u_list', cursor: 'not-base64-cursor!' }, false),
                ),
            )
            return
        }

        if (h.op === 'transfer-edges') {
            const db = createMemoryDb()
            let findManyCalls = 0
            const createdPayloads: {
                document: string
                variant: unknown
                revision: unknown
                createdAtMs: number
                hasTag: boolean
                hasNote: boolean
                hasSecret: boolean
            }[] = []
            const spiedAdapter: DBAdapter = {
                ...db.adapter,
                async findMany(args) {
                    findManyCalls++
                    return db.adapter.findMany(args)
                },
                create: (async (args: Parameters<DBAdapter['create']>[0]) => {
                    const res = await db.adapter.create(args)
                    const d = args.data as Record<string, unknown>
                    if (args.model === 'consent' && d['userId'] === 'u_dst' && createdPayloads.length < 10) {
                        createdPayloads.push({
                            document: String(d['document']),
                            variant: d['variant'],
                            revision: d['revision'],
                            createdAtMs: (d['createdAt'] as Date).getTime(),
                            hasTag: Object.hasOwn(d, 'tag'),
                            hasNote: Object.hasOwn(d, 'note'),
                            hasSecret: Object.hasOwn(d, 'secret'),
                        })
                    }
                    return res
                }) as DBAdapter['create'],
            }
            const transferCtxArgs: unknown[] = []
            let afterHookCount = 0
            const opts = {
                documents: {
                    terms: { version: 'v1', effectiveAt: new Date(1000) },
                    marketing: { version: 'v1', required: false, revocable: true, effectiveAt: new Date(1000) },
                    other: { version: 'v1', required: false, revocable: true, effectiveAt: new Date(1000) },
                },
                fields: {
                    tag: { type: 'string', required: false },
                    note: { type: 'string', required: false },
                    secret: { type: 'string', input: false, required: false, returned: false },
                },
                context: (input: { user: { id?: string } | null; session: unknown; headers: Headers }) => {
                    transferCtxArgs.push({
                        hasUser: input.user !== null,
                        userId: input.user?.id ?? null,
                        hasSession: input.session !== null,
                        xTr: input.headers.get('x-tr'),
                    })
                    return {}
                },
                hooks: {
                    transfer: {
                        after: () => {
                            afterHookCount++
                        },
                    },
                },
            } as unknown as Parameters<typeof mods.schema.buildConsentConfig>[0]
            const svc = mods.service.createConsentService(opts, mods.schema.buildConsentConfig(opts))

            if (h.kind === 'fast-paths') {
                findManyCalls = 0
                const rUnknown = await settledDetailed(() =>
                    svc.transferUserConsents(spiedAdapter, logger, {
                        fromUserId: 'u1',
                        toUserId: 'u1',
                        headers: new Headers(),
                        documents: ['unknown'],
                    }),
                )
                observe('unknownBeforeSameUser', { outcome: rUnknown, findManyCalls })
                findManyCalls = 0
                const rSame = await settledDetailed(async () => {
                    const tr = await svc.transferUserConsents(spiedAdapter, logger, {
                        fromUserId: 'u1',
                        toUserId: 'u1',
                        headers: new Headers(),
                        documents: ['terms'],
                    })
                    return {
                        transferred: tr.transferred,
                        recordsLength: tr.records!.length,
                        output: tr.output,
                        hooks: tr.hooks,
                    }
                })
                observe('sameUserFastReturn', { outcome: rSame, findManyCalls })
                findManyCalls = 0
                const rEmpty = await settledDetailed(async () => {
                    const tr = await svc.transferUserConsents(spiedAdapter, logger, {
                        fromUserId: 'empty_src',
                        toUserId: 'u2',
                        headers: new Headers(),
                    })
                    return {
                        transferred: tr.transferred,
                        recordsLength: tr.records!.length,
                        output: tr.output,
                        hooks: tr.hooks,
                    }
                })
                observe('emptySourceSingleQuery', { outcome: rEmpty, findManyCalls })
                return
            }

            db.seedRow('user', { id: 'u_other_first', email: 'other@example.com', name: 'OtherFirst' })
            db.seedRow('user', { id: 'u_dst', email: 'dst@example.com', name: 'Dst' })
            await db.adapter.create({
                model: 'consent',
                data: {
                    id: 'src_1',
                    userId: 'u_src',
                    document: 'terms',
                    version: 'v1',
                    action: 'accept',
                    variant: 'en',
                    revision: 'r1',
                    createdAt: new Date(1000),
                    tag: 't1',
                    secret: 's1',
                },
            })
            await db.adapter.create({
                model: 'consent',
                data: {
                    id: 'src_2_dup',
                    userId: 'u_src',
                    document: 'terms',
                    version: 'v1',
                    action: 'accept',
                    variant: 'en',
                    revision: 'r1',
                    createdAt: new Date(1000),
                    tag: 't1-dup',
                },
            })
            await db.adapter.create({
                model: 'consent',
                data: {
                    id: 'src_3_var',
                    userId: 'u_src',
                    document: 'terms',
                    version: 'v1',
                    action: 'accept',
                    variant: 'fr',
                    revision: 'r1',
                    createdAt: new Date(1000),
                },
            })
            await db.adapter.create({
                model: 'consent',
                data: {
                    id: 'src_4_dst_existing',
                    userId: 'u_src',
                    document: 'terms',
                    version: 'v1',
                    action: 'accept',
                    variant: 'en',
                    revision: 'r2',
                    createdAt: new Date(1000),
                },
            })
            await db.adapter.create({
                model: 'consent',
                data: {
                    id: 'src_5_mkt',
                    userId: 'u_src',
                    document: 'marketing',
                    version: 'v1',
                    action: 'accept',
                    variant: null,
                    revision: null,
                    createdAt: new Date(2000),
                    note: 'n5',
                },
            })
            await db.adapter.create({
                model: 'consent',
                data: {
                    id: 'src_5b_time',
                    userId: 'u_src',
                    document: 'marketing',
                    version: 'v1',
                    action: 'accept',
                    variant: null,
                    revision: null,
                    createdAt: new Date(2500),
                },
            })
            await db.adapter.create({
                model: 'consent',
                data: {
                    id: 'src_6_filtered',
                    userId: 'u_src',
                    document: 'other',
                    version: 'v1',
                    action: 'accept',
                    variant: null,
                    revision: null,
                    createdAt: new Date(3000),
                },
            })
            await db.adapter.create({
                model: 'consent',
                data: {
                    id: 'dst_existing',
                    userId: 'u_dst',
                    document: 'terms',
                    version: 'v1',
                    action: 'accept',
                    variant: 'en',
                    revision: 'r2',
                    createdAt: new Date(1000),
                },
            })

            transferCtxArgs.length = 0
            afterHookCount = 0
            createdPayloads.length = 0
            observe(
                'transferPartialAndDedupe',
                await settledDetailed(async () => {
                    const tr = await svc.transferUserConsents(spiedAdapter, logger, {
                        fromUserId: 'u_src',
                        toUserId: 'u_dst',
                        documents: ['terms', 'marketing'],
                        headers: new Headers({ 'x-tr': '1' }),
                    })
                    return {
                        transferred: tr.transferred,
                        output: tr.output,
                        hooks: tr.hooks,
                        transferCtxArgs: [...transferCtxArgs],
                        afterHookCount,
                        secretLeaked: tr.records!.some((r) => Object.hasOwn(r, 'secret')),
                        createdPayloads: [...createdPayloads],
                    }
                }),
            )
            observe(
                'transferSecondRunAllExisting',
                await settledDetailed(async () => {
                    const tr = await svc.transferUserConsents(spiedAdapter, logger, {
                        fromUserId: 'u_src',
                        toUserId: 'u_dst',
                        documents: ['terms', 'marketing'],
                        headers: new Headers({ 'x-tr': '2' }),
                    })
                    return {
                        transferred: tr.transferred,
                        hooks: tr.hooks,
                        afterHookCountAfterSecondRun: afterHookCount,
                    }
                }),
            )
            observe(
                'transferSameMsSerialAndReverseRandomTarget',
                await settledDetailed(async () => {
                    const dbS = createMemoryDb()
                    let insertIdx = 0
                    const reverseAdapter: DBAdapter = {
                        ...dbS.adapter,
                        create: async (args) => {
                            if (args.model === 'consent' && args.data['userId'] === 't_dst') {
                                const assignedId = insertIdx++ === 0 ? 'z_rand_first' : 'a_rand_second'
                                return dbS.adapter.create({
                                    ...args,
                                    data: { ...args.data, id: assignedId },
                                })
                            }
                            return dbS.adapter.create(args)
                        },
                    }
                    // Source has same-ms accept (serial id '9') then revoke (serial id '10')
                    await reverseAdapter.create({
                        model: 'consent',
                        data: {
                            id: '10',
                            userId: 's_src',
                            document: 'marketing',
                            version: 'v1',
                            action: 'revoke',
                            variant: null,
                            revision: null,
                            createdAt: new Date(4000),
                        },
                    })
                    await reverseAdapter.create({
                        model: 'consent',
                        data: {
                            id: '9',
                            userId: 's_src',
                            document: 'marketing',
                            version: 'v1',
                            action: 'accept',
                            variant: null,
                            revision: null,
                            createdAt: new Date(4000),
                        },
                    })
                    const tr1 = await svc.transferUserConsents(reverseAdapter, logger, {
                        fromUserId: 's_src',
                        toUserId: 't_dst',
                        headers: new Headers(),
                        documents: ['marketing'],
                        serial: true,
                    })
                    const statusAfter = await svc.getStatusForActor(
                        reverseAdapter,
                        { userId: 't_dst', user: null, session: null, headers: new Headers() },
                        new Date(5000),
                    )
                    const mktStatus = statusAfter.status.documents.find((d) => d.document === 'marketing')!
                    const tr2 = await svc.transferUserConsents(reverseAdapter, logger, {
                        fromUserId: 's_src',
                        toUserId: 't_dst',
                        headers: new Headers(),
                        documents: ['marketing'],
                        serial: true,
                    })
                    await reverseAdapter.create({
                        model: 'consent',
                        data: {
                            id: '9',
                            userId: 'u_utf8',
                            document: 'marketing',
                            version: 'v1',
                            action: 'accept',
                            variant: null,
                            revision: null,
                            createdAt: new Date(4000),
                        },
                    })
                    await reverseAdapter.create({
                        model: 'consent',
                        data: {
                            id: '10',
                            userId: 'u_utf8',
                            document: 'marketing',
                            version: 'v1',
                            action: 'revoke',
                            variant: null,
                            revision: null,
                            createdAt: new Date(4000),
                        },
                    })
                    await reverseAdapter.create({
                        model: 'consent',
                        data: {
                            id: '9',
                            userId: 's_src_acc',
                            document: 'marketing',
                            version: 'v1',
                            action: 'accept',
                            variant: null,
                            revision: null,
                            createdAt: new Date(4000),
                        },
                    })
                    await reverseAdapter.create({
                        model: 'consent',
                        data: {
                            id: '10',
                            userId: 's_src_acc',
                            document: 'marketing',
                            version: 'v1',
                            action: 'revoke',
                            variant: null,
                            revision: null,
                            createdAt: new Date(4000),
                        },
                    })
                    await reverseAdapter.create({
                        model: 'consent',
                        data: {
                            id: '9',
                            userId: 's_src_rev',
                            document: 'marketing',
                            version: 'v1',
                            action: 'revoke',
                            variant: null,
                            revision: null,
                            createdAt: new Date(4000),
                        },
                    })
                    await reverseAdapter.create({
                        model: 'consent',
                        data: {
                            id: '10',
                            userId: 's_src_rev',
                            document: 'marketing',
                            version: 'v1',
                            action: 'accept',
                            variant: null,
                            revision: null,
                            createdAt: new Date(4000),
                        },
                    })
                    const srcAcceptOther = await svc.acceptConsent(
                        reverseAdapter,
                        logger,
                        mkSess('s_src'),
                        new Headers(),
                        { documents: [{ document: 'other', version: 'v1' }] },
                        new Date(5000),
                        true,
                    )
                    const srcRevokeOther = await svc.revokeConsent(
                        reverseAdapter,
                        logger,
                        mkSess('s_src'),
                        new Headers(),
                        { documents: [{ document: 'other' }] },
                        new Date(5001),
                        true,
                    )
                    const utf8DefaultAccept = await svc.acceptConsent(
                        reverseAdapter,
                        logger,
                        mkSess('u_utf8'),
                        new Headers(),
                        { documents: [{ document: 'marketing', version: 'v1' }] },
                        new Date(5000),
                    )
                    const serialAccept = await svc.acceptConsent(
                        reverseAdapter,
                        logger,
                        mkSess('s_src_acc'),
                        new Headers(),
                        { documents: [{ document: 'marketing', version: 'v1' }] },
                        new Date(5000),
                        true,
                    )
                    const utf8DefaultRevoke = await svc.revokeConsent(
                        reverseAdapter,
                        logger,
                        mkSess('u_utf8'),
                        new Headers(),
                        { documents: [{ document: 'marketing' }] },
                        new Date(5001),
                    )
                    const serialRevoke = await svc.revokeConsent(
                        reverseAdapter,
                        logger,
                        mkSess('s_src_rev'),
                        new Headers(),
                        { documents: [{ document: 'marketing' }] },
                        new Date(5001),
                        true,
                    )

                    const relDb = createMemoryDb()
                    relDb.seedRow('consentRelease', {
                        id: '9',
                        document: 'marketing',
                        version: 'v9',
                        revision: null,
                        revisions: null,
                        effectiveAt: new Date(1000),
                        createdAt: new Date(100),
                    })
                    relDb.seedRow('consentRelease', {
                        id: '10',
                        document: 'marketing',
                        version: 'v10',
                        revision: null,
                        revisions: null,
                        effectiveAt: new Date(1000),
                        createdAt: new Date(100),
                    })
                    relDb.seedRow('consent', {
                        id: '9',
                        userId: 'rel_u',
                        document: 'marketing',
                        version: 'v10',
                        action: 'accept',
                        variant: null,
                        revision: null,
                        createdAt: new Date(4000),
                    })
                    relDb.seedRow('consent', {
                        id: '10',
                        userId: 'rel_u',
                        document: 'marketing',
                        version: 'v10',
                        action: 'revoke',
                        variant: null,
                        revision: null,
                        createdAt: new Date(4000),
                    })
                    const relOpts = {
                        releases: { enabled: true },
                        documents: { marketing: { version: 'v1', required: false, revocable: true } },
                    } as unknown as Parameters<typeof mods.schema.buildConsentConfig>[0]
                    const relSvc = mods.service.createConsentService(relOpts, mods.schema.buildConsentConfig(relOpts))
                    const relSerialStatus = await relSvc.getStatusForActor(
                        relDb.adapter,
                        { userId: 'rel_u', user: null, session: null, headers: new Headers(), serial: true },
                        new Date(5000),
                    )
                    const relUtf8Status = await relSvc.getStatusForActor(
                        relDb.adapter,
                        { userId: 'rel_u', user: null, session: null, headers: new Headers() },
                        new Date(5000),
                    )
                    const relSerialMkt = relSerialStatus.status.documents.find((d) => d.document === 'marketing')!
                    const relUtf8Mkt = relUtf8Status.status.documents.find((d) => d.document === 'marketing')!
                    const rawLedgerEvents = mods.service.toLedgerEvents([
                        {
                            id: '10',
                            userId: 'x',
                            document: 'marketing',
                            version: 'v1',
                            action: 'revoke',
                            variant: null,
                            revision: null,
                            createdAt: new Date(4000),
                        },
                        {
                            id: '9',
                            userId: 'x',
                            document: 'marketing',
                            version: 'v1',
                            action: 'accept',
                            variant: null,
                            revision: null,
                            createdAt: new Date(4000),
                        },
                    ])
                    return {
                        firstTransferred: tr1.transferred,
                        targetAcceptedAfterTransfer: mktStatus.accepted,
                        targetLastActionAfterTransfer: mktStatus.lastAction,
                        targetCreatedAtMs: (tr1.records ?? []).map((r) => r.createdAt.getTime()),
                        secondTransferred: tr2.transferred,
                        srcAcceptBatchMktRevoked: srcAcceptOther.status!.documents.find(
                            (d) => d.document === 'marketing',
                        )!.accepted,
                        srcRevokeBatchMktRevoked: srcRevokeOther.status!.documents.find(
                            (d) => d.document === 'marketing',
                        )!.accepted,
                        utf8DefaultAcceptChanged: utf8DefaultAccept.changed,
                        serialAcceptChanged: serialAccept.changed,
                        utf8DefaultRevokeChanged: utf8DefaultRevoke.changed,
                        serialRevokeChanged: serialRevoke.changed,
                        relSerialVersion: relSerialMkt.version,
                        relSerialLastAction: relSerialMkt.lastAction,
                        relUtf8Version: relUtf8Mkt.version,
                        relUtf8LastAction: relUtf8Mkt.lastAction,
                        toLedgerEventIds: rawLedgerEvents.map((e) => e.id ?? null),
                    }
                }),
            )
            observe(
                'transferTransformAndPostCommitFailure',
                await settledDetailed(async () => {
                    const dbT = createMemoryDb()
                    let inCount = 0
                    let outCount = 0
                    let throwContext = false
                    let failOut = false
                    const seenUserFlags: boolean[] = []
                    const afterSeen: { output: string; recordsIsNull: boolean; hasContext: boolean }[] = []
                    const optsT = {
                        documents: { terms: { version: 'v1', effectiveAt: new Date(1000) } },
                        context: (input: { user: unknown }) => {
                            if (throwContext) throw new Error('ctx boom')
                            seenUserFlags.push(input.user !== null)
                            return { ok: true }
                        },
                        fields: {
                            enc: {
                                type: 'string',
                                transform: {
                                    input: (val: unknown) => {
                                        inCount++
                                        return `enc:${typeof val === 'string' ? val : ''}`
                                    },
                                    output: (val: unknown) => {
                                        outCount++
                                        return typeof val === 'string' && val.startsWith('enc:') ? val.slice(4) : val
                                    },
                                },
                                validator: {
                                    output: {
                                        '~standard': {
                                            version: 1,
                                            vendor: 'test',
                                            validate: (val: unknown) =>
                                                failOut ? { issues: [{ message: 'bad out' }] } : { value: val },
                                        },
                                    },
                                },
                            },
                        },
                        hooks: {
                            transfer: {
                                after: (ev: { output: string; records: unknown[] | null; context: unknown }) => {
                                    afterSeen.push({
                                        output: ev.output,
                                        recordsIsNull: ev.records === null,
                                        hasContext: ev.context !== undefined,
                                    })
                                },
                            },
                        },
                    } as unknown as Parameters<typeof mods.schema.buildConsentConfig>[0]
                    const svcT = mods.service.createConsentService(optsT, mods.schema.buildConsentConfig(optsT))
                    await svcT.acceptConsent(
                        dbT.adapter,
                        logger,
                        mkSess('src_t'),
                        new Headers(),
                        { documents: [{ document: 'terms', version: 'v1', fields: { enc: 'raw-note' } }] },
                        new Date(2000),
                    )
                    throwContext = true
                    const contextErrorThrew = await settledDetailed(() =>
                        svcT.transferUserConsents(dbT.adapter, logger, {
                            fromUserId: 'src_t',
                            toUserId: 'missing_dst',
                            headers: new Headers(),
                        }),
                    )
                    throwContext = false
                    const consentCountAfterContextErr = (await dbT.adapter.findMany({ model: 'consent', limit: 50 }))
                        .length

                    seenUserFlags.length = 0
                    const okTr = await svcT.transferUserConsents(dbT.adapter, logger, {
                        fromUserId: 'src_t',
                        toUserId: 'missing_dst',
                        headers: new Headers(),
                    })
                    failOut = true
                    const failTr = await svcT.transferUserConsents(dbT.adapter, logger, {
                        fromUserId: 'src_t',
                        toUserId: 'dst_fail_out',
                        headers: new Headers(),
                    })
                    failOut = false
                    const retryTr = await svcT.transferUserConsents(dbT.adapter, logger, {
                        fromUserId: 'src_t',
                        toUserId: 'dst_fail_out',
                        headers: new Headers(),
                    })

                    const dbTx = createMemoryDb()
                    let txFailSecond = false
                    let txWriteSeq = 0
                    let batchFailOut = false
                    const txAfterHooks: { op: string; output: string; recordsIsNull: boolean }[] = []
                    const optsTx = {
                        documents: {
                            terms: { version: 'v1', required: false, revocable: true, effectiveAt: new Date(1000) },
                            marketing: { version: 'v1', required: false, revocable: true, effectiveAt: new Date(1000) },
                        },
                        fields: {
                            tag: {
                                type: 'string',
                                required: false,
                                validator: {
                                    output: {
                                        '~standard': {
                                            version: 1,
                                            vendor: 'test',
                                            validate: (val: unknown) =>
                                                batchFailOut
                                                    ? { issues: [{ message: 'batch out fail' }] }
                                                    : { value: val },
                                        },
                                    },
                                },
                            },
                        },
                        hooks: {
                            accept: {
                                after: (ev: { output: string; records: unknown[] | null }) => {
                                    txAfterHooks.push({
                                        op: 'accept',
                                        output: ev.output,
                                        recordsIsNull: ev.records === null,
                                    })
                                },
                            },
                            revoke: {
                                after: (ev: { output: string; records: unknown[] | null }) => {
                                    txAfterHooks.push({
                                        op: 'revoke',
                                        output: ev.output,
                                        recordsIsNull: ev.records === null,
                                    })
                                },
                            },
                        },
                    } as unknown as Parameters<typeof mods.schema.buildConsentConfig>[0]
                    const svcTx = mods.service.createConsentService(optsTx, mods.schema.buildConsentConfig(optsTx))
                    const txInnerAdapter: DBAdapter = {
                        ...dbTx.adapter,
                        create: async (args) => {
                            if (txFailSecond && ++txWriteSeq === 2) {
                                throw new Error('mid-batch insert abort')
                            }
                            return dbTx.adapter.create(args)
                        },
                    }
                    const wrapperTxAdapter: DBAdapter = {
                        ...dbTx.adapter,
                        create: async () => {
                            throw new Error('OUTER_ADAPTER_USED')
                        },
                        transaction: (callback) => dbTx.adapter.transaction(() => callback(txInnerAdapter)),
                    }
                    txFailSecond = true
                    const acceptRollbackRes = await settledDetailed(() =>
                        svcTx.acceptConsent(
                            wrapperTxAdapter,
                            logger,
                            mkSess('src_tx'),
                            new Headers(),
                            {
                                documents: [
                                    { document: 'terms', version: 'v1', fields: { tag: 'a' } },
                                    { document: 'marketing', version: 'v1', fields: { tag: 'b' } },
                                ],
                            },
                            new Date(2000),
                        ),
                    )
                    const acceptCountAfterRollback = dbTx.snapshot('consent').length
                    txFailSecond = false
                    await svcTx.acceptConsent(
                        wrapperTxAdapter,
                        logger,
                        mkSess('src_tx'),
                        new Headers(),
                        {
                            documents: [
                                { document: 'terms', version: 'v1', fields: { tag: 'a' } },
                                { document: 'marketing', version: 'v1', fields: { tag: 'b' } },
                            ],
                        },
                        new Date(2000),
                    )
                    txFailSecond = true
                    txWriteSeq = 0
                    const transferRollbackRes = await settledDetailed(() =>
                        svcTx.transferUserConsents(wrapperTxAdapter, logger, {
                            fromUserId: 'src_tx',
                            toUserId: 'dst_tx',
                            headers: new Headers(),
                        }),
                    )
                    const transferDstCountAfterRollback = dbTx
                        .snapshot('consent')
                        .filter((r) => r['userId'] === 'dst_tx').length
                    txFailSecond = false

                    batchFailOut = true
                    const acceptFailOutRes = await svcTx.acceptConsent(
                        wrapperTxAdapter,
                        logger,
                        mkSess('out_tx'),
                        new Headers(),
                        { documents: [{ document: 'marketing', version: 'v1', fields: { tag: 'x' } }] },
                        new Date(3000),
                    )
                    const revokeFailOutRes = await svcTx.revokeConsent(
                        wrapperTxAdapter,
                        logger,
                        mkSess('out_tx'),
                        new Headers(),
                        { documents: [{ document: 'marketing' }] },
                        new Date(3100),
                    )
                    batchFailOut = false

                    return {
                        contextErrorThrew,
                        consentCountAfterContextErr,
                        missingTargetUserCtxSawUser: seenUserFlags[0] ?? null,
                        okTransferOutput: okTr.output,
                        okTransferVal: (okTr.records?.[0] as unknown as Record<string, unknown>)?.['enc'],
                        failedOutputTransfer: {
                            transferred: failTr.transferred,
                            recordsIsNull: failTr.records === null,
                            output: failTr.output,
                            hooks: failTr.hooks,
                        },
                        retryTransferredAfterFailedOutput: retryTr.transferred,
                        afterEvents: afterSeen,
                        inputCalls: inCount,
                        outputCalls: outCount,
                        txRollbackAndOutputDegraded: {
                            acceptRollbackThrew: 'threw' in acceptRollbackRes,
                            acceptCountAfterRollback,
                            transferRollbackThrew: 'threw' in transferRollbackRes,
                            transferDstCountAfterRollback,
                            acceptFailOut: {
                                changed: acceptFailOutRes.changed,
                                output: acceptFailOutRes.output,
                                recordsIsNull: acceptFailOutRes.records === null,
                                hooks: acceptFailOutRes.hooks,
                            },
                            revokeFailOut: {
                                changed: revokeFailOutRes.changed,
                                output: revokeFailOutRes.output,
                                recordsIsNull: revokeFailOutRes.records === null,
                                hooks: revokeFailOutRes.hooks,
                            },
                            txAfterHooks,
                        },
                    }
                }),
            )
            return
        }

        // op === 'load-rows'
        const baseAdapter = createMemoryDb().adapter
        const runLoadMock = async (
            handler: (pageIdx: number) => readonly Record<string, unknown>[],
            serial?: boolean,
        ) => {
            const calls: { where: readonly Where[] | undefined; limit: number | undefined; sortBy: unknown }[] = []
            const adapter: DBAdapter = {
                ...baseAdapter,
                findMany: (async (args: Parameters<DBAdapter['findMany']>[0]) => {
                    const pageIdx = calls.length
                    calls.push({ where: args.where, limit: args.limit, sortBy: args.sortBy })
                    return handler(pageIdx)
                }) as DBAdapter['findMany'],
            }
            const loaded =
                serial === undefined
                    ? await mods.service.loadUserConsentRows(adapter, 'u1')
                    : await mods.service.loadUserConsentRows(adapter, 'u1', serial)
            return { calls, loaded }
        }

        if (h.kind === 'two-pages-501') {
            observe(
                'twoPages501Rows',
                await settledDetailed(async () => {
                    const { calls, loaded } = await runLoadMock((pageIdx) => {
                        if (pageIdx === 0)
                            return Array.from({ length: 500 }, (_, i) =>
                                makeLoadMockRow(`r${String(i + 1).padStart(3, '0')}`, 10_000 + i),
                            )
                        if (pageIdx === 1) return [makeLoadMockRow('r501', 5000)]
                        return []
                    })
                    return {
                        calls: calls.length,
                        firstLimit: calls[0]!.limit,
                        firstSortBy: calls[0]!.sortBy,
                        firstWhere: calls[0]!.where,
                        secondWhere: calls[1]!.where,
                        total: loaded.length,
                        firstId: loaded[0]!.id,
                        lastId: loaded.at(-1)!.id,
                    }
                }),
            )
            return
        }
        if (h.kind === 'tail-empty') {
            observe(
                'tailEmptyIdStops',
                await settledDetailed(async () => {
                    const { calls, loaded } = await runLoadMock(() =>
                        Array.from({ length: 500 }, (_, i) => makeLoadMockRow(i === 499 ? '' : `e${i}`, 1000 + i)),
                    )
                    return { calls: calls.length, total: loaded.length }
                }),
            )
            return
        }
        if (h.kind === 'stuck-cursor') {
            observe(
                'stuckCursorStops',
                await settledDetailed(async () => {
                    const { calls, loaded } = await runLoadMock((pageIdx) =>
                        pageIdx === 0
                            ? Array.from({ length: 500 }, (_, i) =>
                                  makeLoadMockRow(i === 499 ? 'c500' : `a${i}`, 1000 + i),
                              )
                            : Array.from({ length: 500 }, (_, i) =>
                                  makeLoadMockRow(i === 499 ? 'c500' : `b${i}`, 2000 + i),
                              ),
                    )
                    return { calls: calls.length, total: loaded.length }
                }),
            )
            return
        }
        if (h.kind === 'cap-200') {
            observe(
                'cap200PagesStops',
                await settledDetailed(async () => {
                    const { calls, loaded } = await runLoadMock((pageIdx) =>
                        Array.from({ length: 500 }, (_, i) => makeLoadMockRow(`p${pageIdx}-${i}`, pageIdx * 1000 + i)),
                    )
                    return { calls: calls.length, total: loaded.length }
                }),
            )
            return
        }
        observe(
            'equalCreatedAtUtf8Tiebreak',
            await settledDetailed(async () => {
                const { loaded: utf8 } = await runLoadMock(() => [
                    makeLoadMockRow('2', 1000),
                    makeLoadMockRow('10', 1000),
                    makeLoadMockRow('3', 900),
                ])
                const { loaded: serial } = await runLoadMock(
                    () => [makeLoadMockRow('2', 1000), makeLoadMockRow('10', 1000), makeLoadMockRow('3', 900)],
                    true,
                )
                return { utf8: utf8.map((r) => r.id), serial: serial.map((r) => r.id) }
            }),
        )
    },
    check: traceCheck('service/boundaries-and-legacy'),
    calibrations: [
        {
            name: 'loadUserConsentRows uses numeric sort instead of UTF-8 tiebreak',
            law: 'service/boundaries-and-legacy',
            history: { constructed: 'load-rows-utf8-tiebreak' },
            corrupt: (trace) =>
                replaceAt(trace, 'equalCreatedAtUtf8Tiebreak', () => ({
                    returned: { utf8: ['3', '2', '10'], serial: ['3', '2', '10'] },
                })),
        },
        {
            name: 'transferUserConsents queries source when fromUserId === toUserId',
            law: 'service/boundaries-and-legacy',
            history: { constructed: 'transfer-fast-paths' },
            corrupt: (trace) =>
                replaceAt(trace, 'sameUserFastReturn', (cur) => ({
                    ...(cur as Record<string, unknown>),
                    findManyCalls: 1,
                })),
        },
    ],
})

// Hoist static Zod schemas and 10k-node budget templates out of fast-check drivers.
const Z_STR = z.string()
const Z_NUM = z.number()
const Z_ENUM_OK = z.enum(['OK'])
const Z_ENUM_ONLY_OK = z.enum(['only-ok'])
const Z_UPPER_TRANSFORM = z.string().transform((s) => s.toUpperCase())
const Z_PREPROCESS_REQ = z.preprocess((val) => val ?? 'from-val', z.string())

function makeBudget10k(val: unknown, extra: boolean): Record<string, unknown> {
    const out: Record<string, unknown> = {}
    for (let i = 0; i < 9999; i++) out[`k${i}`] = val
    if (extra) out.extra = val
    return out
}

const BUDGET_NUM_OK = makeBudget10k(1, false)
const BUDGET_NUM_OVER = makeBudget10k(1, true)
const BUDGET_UNDEF_OK = makeBudget10k(undefined, false)
const BUDGET_UNDEF_OVER = makeBudget10k(undefined, true)

type JsonFieldShape =
    | 'valid-json-iso'
    | 'null-optional-json'
    | 'number-array-ok'
    | 'cyclic-json'
    | 'proto-json'
    | 'nan-json'
    | 'deep-json'
    | 'bad-output-validator'
    | 'resolve-throws'
    | 'transform-invalid'

type FieldsHistory =
    | { readonly op: 'json-field'; readonly shape: JsonFieldShape }
    | { readonly op: 'node-budget'; readonly withUndefined: boolean; readonly exceed: boolean }
    | {
          readonly op: 'normalize-primitives-and-revs'
          readonly mode: 'plain-prim-containers' | 'arrays-objects-depth' | 'revisions-map'
      }
    | { readonly op: 'validate-wrap-config'; readonly mode: 'key-collisions' | 'storage-resolvers-transforms' }
    | {
          readonly op: 'prepare-present'
          readonly mode: 'matches-and-limits' | 'defaults-and-validators' | 'resolve-and-present'
      }
    | { readonly op: 'wrap-json-and-transforms'; readonly mode: 'wrap-json-output' | 'transform-inputs' }

const FIELD_STATES = [
    'json-field-ok',
    'json-field-rejected',
    'node-budget-ok',
    'node-budget-exceeded',
    'normalize-revs',
    'validate-config-errors',
    'prepare-present-matrix',
    'wrap-json-transforms',
] as const

type FieldState = (typeof FIELD_STATES)[number]

const fieldsHistoryArb: fc.Arbitrary<FieldsHistory> = weighted(
    [
        4,
        fc.record({
            op: fc.constant('json-field' as const),
            shape: fc.constantFrom<JsonFieldShape>(
                'valid-json-iso',
                'null-optional-json',
                'number-array-ok',
                'cyclic-json',
                'proto-json',
                'nan-json',
                'deep-json',
                'bad-output-validator',
                'resolve-throws',
                'transform-invalid',
            ),
        }),
    ],
    [
        1,
        fc.record({
            op: fc.constant('node-budget' as const),
            withUndefined: fc.boolean(),
            exceed: fc.boolean(),
        }),
    ],
    [
        3,
        fc.record({
            op: fc.constant('normalize-primitives-and-revs' as const),
            mode: fc.constantFrom<'plain-prim-containers' | 'arrays-objects-depth' | 'revisions-map'>(
                'plain-prim-containers',
                'arrays-objects-depth',
                'revisions-map',
            ),
        }),
    ],
    [
        3,
        fc.record({
            op: fc.constant('validate-wrap-config' as const),
            mode: fc.constantFrom<'key-collisions' | 'storage-resolvers-transforms'>(
                'key-collisions',
                'storage-resolvers-transforms',
            ),
        }),
    ],
    [
        4,
        fc.record({
            op: fc.constant('prepare-present' as const),
            mode: fc.constantFrom<'matches-and-limits' | 'defaults-and-validators' | 'resolve-and-present'>(
                'matches-and-limits',
                'defaults-and-validators',
                'resolve-and-present',
            ),
        }),
    ],
    [
        3,
        fc.record({
            op: fc.constant('wrap-json-and-transforms' as const),
            mode: fc.constantFrom<'wrap-json-output' | 'transform-inputs'>('wrap-json-output', 'transform-inputs'),
        }),
    ],
)

function invalidFields400(message: string) {
    return {
        threw: 'APIError',
        statusCode: 400,
        code: 'CONSENT_INVALID_FIELDS',
        message,
    }
}

function modelFields(h: FieldsHistory): readonly Entry[] {
    if (h.op === 'json-field') {
        if (h.shape === 'valid-json-iso')
            return [['res', { returned: { payload: { at: '2026-01-01T00:00:00.000Z' } } }]]
        if (h.shape === 'null-optional-json') return [['res', { returned: { wrappedNull: null } }]]
        if (h.shape === 'number-array-ok') return [['res', { returned: { nums: [1, 2, 3] } }]]
        if (h.shape === 'cyclic-json') {
            return [['res', invalidFields400('Consent fields payload is not serializable or exceeds size limit')]]
        }
        if (h.shape === 'proto-json' || h.shape === 'nan-json' || h.shape === 'deep-json') {
            return [['res', invalidFields400('Invalid JSON consent field: payload')]]
        }
        if (h.shape === 'transform-invalid')
            return [['res', invalidFields400('Invalid transformed consent field: count')]]
        if (h.shape === 'bad-output-validator') {
            return [
                [
                    'res',
                    {
                        threw: 'APIError',
                        statusCode: 500,
                        code: 'CONSENT_OUTPUT_ERROR',
                        message: 'Stored consent field failed output validation: tag',
                    },
                ],
            ]
        }
        return [
            [
                'res',
                {
                    threw: 'APIError',
                    statusCode: 500,
                    code: 'CONSENT_RESOLVE_FAILED',
                    message: 'Failed to resolve managed consent field: computed',
                },
            ],
        ]
    }
    if (h.op === 'node-budget') {
        return [['res', { ok: !h.exceed }]]
    }
    if (h.op === 'normalize-primitives-and-revs') {
        if (h.mode === 'plain-prim-containers') {
            return [
                [
                    'res',
                    {
                        plainChecks: [false, false, false, false, false, false, true, true],
                        nonPlainJsonValChecks: [{ ok: false }, { ok: false }],
                        rootDepth21Ok: { ok: false },
                        primitives: [
                            { ok: true, value: null },
                            { ok: true, value: 'str' },
                            { ok: true, value: false },
                            { ok: true, value: 42 },
                            { ok: false },
                            { ok: false },
                            { ok: false },
                            { ok: false },
                        ],
                        dagOk: { ok: true, value: { a: { x: 1 }, b: { x: 1 } } },
                        containerChecks: [undefined, undefined, { x: 1 }, [1]],
                    },
                ],
            ]
        }
        if (h.mode === 'arrays-objects-depth') {
            return [
                [
                    'res',
                    {
                        cyclicArrayOk: false,
                        cyclicObjectOk: false,
                        arrayBadCases: [false, false, false, false, false, false, false],
                        arrayOkDense: { ok: true, value: [1, 'a', true, null, [2]] },
                        objectBadCases: [false, false, false, false, false, false],
                        objectWithUndefinedProp: { ok: true, value: { kept: 1 } },
                        depth20Ok: true,
                        depth21Fail: false,
                    },
                ],
            ]
        }
        return [
            [
                'res',
                {
                    revisionsValid: [null, null, { en: 'r1', ['k'.repeat(64)]: 'v'.repeat(512) }],
                    revisionsErrors: [
                        'Invalid revisions map: expected a plain object',
                        'Invalid revisions map: expected a plain object',
                        'Invalid revisions map: cannot be empty',
                        'Invalid revisions variant key: __proto__',
                        'Invalid revisions variant key: ',
                        `Invalid revisions variant key: ${'k'.repeat(65)}`,
                        'Invalid revision value for variant: en',
                        'Invalid revision value for variant: en',
                        'Invalid revision value for variant: en',
                    ],
                },
            ],
        ]
    }
    if (h.op === 'validate-wrap-config') {
        if (h.mode === 'key-collisions') {
            return [
                [
                    'res',
                    {
                        baseCollisionErr: 'Colliding consent base column mappings',
                        undefFieldsEmpty: { logicalKeys: [], schemaKeys: [] },
                        nonPlainFieldsErr: 'Invalid consent fields configuration',
                        nonPlainDefErr: 'Invalid consent field definition: bad',
                        unsafeKeyErrors: [
                            'Unsafe or colliding consent field: id',
                            'Unsafe or colliding consent field: document',
                            'Unsafe or colliding consent field: toString',
                            'Unsafe or colliding consent field: prototype',
                            'Unsafe or colliding consent field: 1bad',
                            `Unsafe or colliding consent field: ${'a'.repeat(49)}`,
                            'Unsafe or colliding consent field: badCol',
                            'Unsafe or colliding consent field: sameCol',
                            'Unsafe or colliding consent field: myProp',
                            'Unsafe or colliding consent field: myPropSnake',
                            'Unsafe or colliding consent field: customTwo',
                            'Unsafe or colliding consent field: f2',
                            'Unsafe or colliding consent field: CustomCol',
                        ],
                        max48KeyOk: true,
                    },
                ],
            ]
        }
        return [
            [
                'res',
                {
                    validatedSchemaMeta: { requiredIsTrue: true, hasValidatorInput: true, hasValidatorOutput: true },
                    storageTypeErrors: [
                        'Unsupported consent field storage type: big',
                        'Unsupported consent field storage type: emptyEnum',
                        'Unsupported consent field storage type: badEnum',
                        'Unsupported consent field storage type: objType',
                    ],
                    validEnumOk: true,
                    conflictingValidatorsErr: 'Conflicting consent input validators on field: clash',
                    invalidResolveErr: 'Invalid resolve handler on consent field: badRes',
                    resolveNeedsInputFalseErr: 'consent resolve requires input: false on field: clientRes',
                    disallowedResolveErr: 'consentRelease fields do not support resolve: relRes',
                    missingDefaultOrResolveErr:
                        'Required non-input consent field needs a defaultValue or resolve: orphan',
                    optionalNonInputNoDefaultOk: true,
                    nonJsonOptionalOutputNullSkipsTransform: null,
                    nonJsonOptionalOutputNonNullRuns: 'HI',
                    schemaFieldsTxtNoTransform: true,
                    validStringArray: true,
                },
            ],
        ]
    }
    if (h.op === 'prepare-present') {
        if (h.mode === 'matches-and-limits') {
            return [
                [
                    'res',
                    {
                        matchesMatrix: {
                            nullRequiredFalse: false,
                            nullOptionalTrue: true,
                            undefOptionalTrue: true,
                            enumValid: true,
                            enumMissing: false,
                            enumNonString: false,
                            strOk: true,
                            strBad: false,
                            numOk: true,
                            numNaN: false,
                            boolOk: true,
                            boolBad: false,
                            dateOk: true,
                            dateInvalid: false,
                            jsonOk: true,
                            jsonScalarBad: false,
                            strArrOk: true,
                            strArrSparseBad: false,
                            strArrBadElem: false,
                            numArrOk: true,
                            numArrNaNBad: false,
                            numArrSparseBad: false,
                            unknownTypeFalse: false,
                        },
                        emptyFieldsEmptyObj: { returned: {} },
                        emptyFieldsUnknownRejected: invalidFields400('Unknown consent field: extra'),
                        nonPlainInputErr: invalidFields400('Expected plain object for consent fields'),
                        symbolInputErr: invalidFields400('Expected plain object for consent fields'),
                        nonSerializableInputErr: invalidFields400(
                            'Consent fields payload is not serializable or exceeds size limit',
                        ),
                        exactMaxBytesOk: { returned: { text: 'aaa' } },
                        overMaxBytesErr: invalidFields400(
                            'Consent fields payload is not serializable or exceeds size limit',
                        ),
                        utf8OverMaxBytesErr: invalidFields400(
                            'Consent fields payload is not serializable or exceeds size limit',
                        ),
                    },
                ],
            ]
        }
        if (h.mode === 'defaults-and-validators') {
            return [
                [
                    'res',
                    {
                        spoofManagedRejected: invalidFields400(
                            'Managed consent field cannot be supplied by client: secret',
                        ),
                        allowManagedAccepted: { returned: { secret: 'manual' } },
                        defaultsAndValidators: {
                            returned: {
                                staticDef: 'INVALID_STATIC',
                                explicitUndefDef: 'INVALID_STATIC',
                                fnDef: 'fn-ok',
                                optValidated: null,
                                dateFieldIsDate: true,
                                plainJson: { ok: 1 },
                                plainJsonHasDropped: false,
                                jsonTransformed: { a: 1 },
                                skippedResolve: false,
                            },
                        },
                        onlyValidatorInputRejected: invalidFields400('Consent field failed validation'),
                        reqValidatorOnUndef: { returned: { reqPre: 'from-val' } },
                        missingRequiredErr: invalidFields400('Required consent field is missing: reqStr'),
                        validatorThrowsSchemaErr: {
                            threw: 'APIError',
                            statusCode: 500,
                            code: 'CONSENT_SCHEMA_ERROR',
                            message: 'Consent field validator failed',
                        },
                        validatorIssuesErr: invalidFields400('Consent field failed validation'),
                        invalidDateStringErr: invalidFields400('Invalid value for consent field: dateField'),
                        invalidScalarJsonErr: invalidFields400('Invalid JSON consent field: plainJson'),
                        invalidNumberTypeErr: invalidFields400('Invalid value for consent field: optNum'),
                    },
                ],
            ]
        }
        return [
            [
                'res',
                {
                    resolveExecution: {
                        returned: {
                            base: 'in',
                            seenFrozen: true,
                            seenBaseInChanges: 'in',
                            optNull: null,
                            resDateOk: true,
                            resJson: { tag: 'ok' },
                            resTf: 'tf:r',
                        },
                    },
                    resolveApiErrPassthrough: {
                        threw: 'APIError',
                        statusCode: 403,
                        code: 'RES_DENY',
                        message: 'denied in resolve',
                    },
                    resolveRequiredEmptyErr: invalidFields400('Resolved consent field cannot be empty: reqRes'),
                    resolveInvalidJsonErr: invalidFields400('Invalid resolved JSON consent field: resJson'),
                    resolveInvalidScalarErr: invalidFields400('Invalid resolved value for consent field: resNum'),
                    resolveExceedsMaxBytesErr: invalidFields400(
                        'Consent fields payload is not serializable or exceeds size limit',
                    ),
                    presentOk: {
                        returned: {
                            shown: 'VAL',
                            missingCol: null,
                            undefToNull: null,
                            tfOut: 'RAW:DEC',
                            tfOnly: 'raw!',
                            valInOnly: 'v',
                            hasHidden: false,
                        },
                    },
                    presentTransformApiErrPassthrough: {
                        threw: 'APIError',
                        statusCode: 422,
                        code: 'TF_OUT_API',
                        message: 'custom transform output api err',
                    },
                    presentTransformGenericErr: {
                        threw: 'APIError',
                        statusCode: 500,
                        code: 'CONSENT_OUTPUT_ERROR',
                        message: 'Stored consent field failed output validation: tag',
                    },
                    presentApiErrPassthrough: {
                        threw: 'APIError',
                        statusCode: 422,
                        code: 'OUT_API',
                        message: 'custom output api err',
                    },
                    presentThrownGenericErr: {
                        threw: 'APIError',
                        statusCode: 500,
                        code: 'CONSENT_OUTPUT_ERROR',
                        message: 'Stored consent field failed output validation: tag',
                    },
                },
            ],
        ]
    }
    if (h.mode === 'wrap-json-output') {
        return [
            [
                'res',
                {
                    stringUntouchedSameRef: true,
                    reqJsonNullStringKept: 'null',
                    reqJsonNullKept: null,
                    optJsonExistingSkippedOnNullStr: null,
                    optJsonWhitespaceNull: null,
                    optJsonBadJsonRetained: '{bad',
                    optJsonStringArrayParsed: ['a', 'b'],
                    requiredArrNullStrRetained: 'null',
                    requiredJsonExistingNullTransformed: 'null',
                    optJsonExistingReturnsUndef: undefined,
                    optJsonExistingReturnsObject: { k: 1 },
                    existingObjWithToStringKept: 'keep',
                },
            ],
        ]
    }
    return [
        [
            'res',
            {
                optTransformInputNull: { returned: null },
                optTransformInputNonNull: { returned: 'ran-hi' },
                strTransformOk: { returned: 'trimmed' },
                optJsonTransformNull: { returned: null },
                jsonTransformStripsUndefined: { returned: { ok: true, hasDropMe: false } },
                transformJsonValid: { returned: { ok: true } },
                transformJsonInvalid: invalidFields400('Invalid transformed consent field: j'),
                transformNumInvalid: invalidFields400('Invalid transformed consent field: n'),
            },
        ],
    ]
}

function reachFields(h: FieldsHistory): readonly FieldState[] {
    if (h.op === 'json-field') {
        const isOk = h.shape === 'valid-json-iso' || h.shape === 'null-optional-json' || h.shape === 'number-array-ok'
        return [isOk ? 'json-field-ok' : 'json-field-rejected']
    }
    if (h.op === 'node-budget') return [h.exceed ? 'node-budget-exceeded' : 'node-budget-ok']
    if (h.op === 'normalize-primitives-and-revs') return ['normalize-revs']
    if (h.op === 'validate-wrap-config') return ['validate-config-errors']
    if (h.op === 'prepare-present') return ['prepare-present-matrix']
    return ['wrap-json-transforms']
}

oracleProperty<FieldsHistory, readonly Entry[]>({
    id: 'fields/validation-and-normalization',
    owns: ['packages/better-consent/src/fields.ts', 'packages/better-consent/src/lifecycle.ts'],
    law: {
        statement:
            'Field normalization rejects cyclic, prototype-polluting, non-finite, sparse/expando/accessor, overly deep (>20), oversized (>10000 nodes or >maxBytes), and transform-corrupted payloads with exact 400/500 errors, preserves DAG sharing, enforces schema config collision/naming invariants, applies defaults/validators/resolvers deterministically without executing managed resolvers client-side, hides returned: false columns, and preserves ISO strings inside JSON columns.',
        authority: 'Spec §1.2 Standard Schema field validation & JSON safety.',
        limits: 'DB persistence is tested in ledger/mutations-and-idempotency.',
    },
    histories: {
        arbitrary: fieldsHistoryArb,
        runs: 100,
        fixedSeeds: SEEDS,
        states: FIELD_STATES,
        constructed: [
            {
                name: 'valid-json-iso',
                enters: ['json-field-ok'],
                build: (): FieldsHistory => ({ op: 'json-field', shape: 'valid-json-iso' }),
            },
            {
                name: 'cyclic-json',
                enters: ['json-field-rejected'],
                build: (): FieldsHistory => ({ op: 'json-field', shape: 'cyclic-json' }),
            },
            {
                name: 'node-budget-ok',
                enters: ['node-budget-ok'],
                build: (): FieldsHistory => ({ op: 'node-budget', withUndefined: false, exceed: false }),
            },
            {
                name: 'node-budget-exceeded',
                enters: ['node-budget-exceeded'],
                build: (): FieldsHistory => ({ op: 'node-budget', withUndefined: true, exceed: true }),
            },
            {
                name: 'normalize-revs',
                enters: ['normalize-revs'],
                build: (): FieldsHistory => ({ op: 'normalize-primitives-and-revs', mode: 'revisions-map' }),
            },
            {
                name: 'validate-config-errors',
                enters: ['validate-config-errors'],
                build: (): FieldsHistory => ({ op: 'validate-wrap-config', mode: 'key-collisions' }),
            },
            {
                name: 'prepare-present-matrix',
                enters: ['prepare-present-matrix'],
                build: (): FieldsHistory => ({ op: 'prepare-present', mode: 'resolve-and-present' }),
            },
            {
                name: 'wrap-json-transforms',
                enters: ['wrap-json-transforms'],
                build: (): FieldsHistory => ({ op: 'wrap-json-and-transforms', mode: 'wrap-json-output' }),
            },
        ],
    },
    reached: reachFields,
    model: modelFields,
    driver: async (h, observe) => {
        const mods = await loadModules(observe)
        if (!mods) return
        const { fields } = mods

        try {
            if (h.op === 'json-field') {
                if (h.shape === 'valid-json-iso') {
                    const wrapped = fields.wrapJsonFieldOutput({ type: 'json', required: false })
                    observe(
                        'res',
                        await settledField(async () => ({
                            payload: await wrapped.transform!.output!(
                                JSON.stringify({ at: '2026-01-01T00:00:00.000Z' }),
                            ),
                        })),
                    )
                    return
                }
                if (h.shape === 'null-optional-json') {
                    const wrapped = fields.wrapJsonFieldOutput({ type: 'json', required: false })
                    observe(
                        'res',
                        await settledField(async () => ({ wrappedNull: await wrapped.transform!.output!('null') })),
                    )
                    return
                }
                if (h.shape === 'number-array-ok') {
                    const built = fields.validateAndWrapCustomFields({ nums: { type: 'number[]' } }, {}, 'consent')
                    observe('res', await settledField(() => fields.prepareFields(built.logical, { nums: [1, 2, 3] })))
                    return
                }
                if (
                    h.shape === 'cyclic-json' ||
                    h.shape === 'proto-json' ||
                    h.shape === 'nan-json' ||
                    h.shape === 'deep-json'
                ) {
                    const built = fields.validateAndWrapCustomFields({ payload: { type: 'json' } }, {}, 'consent')
                    let badPayload: unknown
                    if (h.shape === 'cyclic-json') {
                        const c: Record<string, unknown> = {}
                        c.self = c
                        badPayload = c
                    } else if (h.shape === 'proto-json') {
                        badPayload = JSON.parse('{"__proto__":{"admin":true}}')
                    } else if (h.shape === 'nan-json') {
                        badPayload = { n: Number.NaN }
                    } else {
                        let d: Record<string, unknown> = {}
                        for (let i = 0; i < 25; i++) d = { nested: d }
                        badPayload = d
                    }
                    observe(
                        'res',
                        await settledField(() => fields.prepareFields(built.logical, { payload: badPayload })),
                    )
                    return
                }
                if (h.shape === 'bad-output-validator') {
                    const built = fields.validateAndWrapCustomFields(
                        { tag: { type: 'string', validator: { output: Z_NUM } } },
                        {},
                        'consent',
                    )
                    observe(
                        'res',
                        await settledField(() => fields.presentFields(built.logical, { tag: 'not-a-number' })),
                    )
                    return
                }
                if (h.shape === 'resolve-throws') {
                    const built = fields.validateAndWrapCustomFields(
                        {
                            computed: {
                                type: 'string',
                                input: false,
                                resolve: () => {
                                    throw new Error('resolver failed')
                                },
                            },
                        },
                        {},
                        'consent',
                    )
                    observe(
                        'res',
                        await settledField(() =>
                            fields.prepareFields(
                                built.logical,
                                {},
                                {
                                    document: 'terms',
                                    version: 'v1',
                                    action: 'accept',
                                    variant: null,
                                    revision: null,
                                    userId: 'u1',
                                    session: null,
                                    headers: new Headers(),
                                    context: undefined,
                                },
                            ),
                        ),
                    )
                    return
                }
                const built = fields.validateAndWrapCustomFields(
                    {
                        count: {
                            type: 'number',
                            transform: { input: () => 'wrong-type', output: (val) => val },
                        },
                    },
                    {},
                    'consent',
                )
                observe('res', await settledField(() => fields.prepareFields(built.logical, { count: 1 })))
                return
            }

            if (h.op === 'node-budget') {
                const target = h.withUndefined
                    ? h.exceed
                        ? BUDGET_UNDEF_OVER
                        : BUDGET_UNDEF_OK
                    : h.exceed
                      ? BUDGET_NUM_OVER
                      : BUDGET_NUM_OK
                observe('res', { ok: fields.normalizeJsonValue(target).ok })
                return
            }

            if (h.op === 'normalize-primitives-and-revs') {
                if (h.mode === 'plain-prim-containers') {
                    const shared = { x: 1 }
                    observe('res', {
                        plainChecks: [
                            fields.isPlainObject(null),
                            fields.isPlainObject('abc'),
                            fields.isPlainObject(123),
                            fields.isPlainObject([]),
                            fields.isPlainObject(Object.setPrototypeOf([], Object.prototype)),
                            fields.isPlainObject(new Date()),
                            fields.isPlainObject(Object.create(null)),
                            fields.isPlainObject({}),
                        ],
                        nonPlainJsonValChecks: [
                            fields.normalizeJsonValue(new Date()),
                            fields.normalizeJsonValue(Object.assign(new Date(), { x: 1 })),
                        ],
                        rootDepth21Ok: fields.normalizeJsonValue(1, new Set(), 21),
                        primitives: [
                            null,
                            'str',
                            false,
                            42,
                            Number.NaN,
                            Number.POSITIVE_INFINITY,
                            undefined,
                            () => 1,
                        ].map((val) => fields.normalizeJsonValue(val)),
                        dagOk: fields.normalizeJsonValue({ a: shared, b: shared }),
                        containerChecks: [
                            fields.normalizeJsonContainer(null),
                            fields.normalizeJsonContainer('scalar'),
                            fields.normalizeJsonContainer({ x: 1 }),
                            fields.normalizeJsonContainer([1]),
                        ],
                    })
                    return
                }
                if (h.mode === 'arrays-objects-depth') {
                    const cycArr: unknown[] = []
                    cycArr.push(cycArr)
                    const cycObj: Record<string, unknown> = {}
                    cycObj.self = cycObj
                    const sparse: unknown[] = []
                    sparse[1] = 1
                    const expando = Object.assign([1], { extra: 1 })
                    const symArr = [1]
                    Object.defineProperty(symArr, Symbol('s'), { value: 1, enumerable: true })
                    const holeArr: unknown[] = []
                    holeArr.length = 1
                    const holeExpando = Object.assign(holeArr, { foo: 1 })
                    const nonEnumArr = [1]
                    Object.defineProperty(nonEnumArr, '0', { value: 1, enumerable: false, configurable: true })
                    const getterArr = [1]
                    Object.defineProperty(getterArr, '0', { get: () => 1, enumerable: true, configurable: true })
                    const nonProtoArr = Object.setPrototypeOf([1], Object.prototype)
                    const nonEnumObj = {}
                    Object.defineProperty(nonEnumObj, 'k', { value: 1, enumerable: false })
                    const getterObj = {
                        get k() {
                            return 1
                        },
                    }
                    const symObj = { [Symbol('s')]: 1 }
                    const proxyMissingDesc = new Proxy(
                        {},
                        { ownKeys: () => ['ghost'], getOwnPropertyDescriptor: () => undefined },
                    )
                    const ctorObj: Record<string, unknown> = {}
                    Object.defineProperty(ctorObj, 'constructor', { value: 1, enumerable: true })
                    const protoObj: Record<string, unknown> = {}
                    Object.defineProperty(protoObj, 'prototype', { value: 1, enumerable: true })
                    let nested20: unknown = 1
                    for (let i = 0; i < 20; i++) nested20 = i % 2 === 0 ? [nested20] : { n: nested20 }
                    observe('res', {
                        cyclicArrayOk: fields.normalizeJsonValue(cycArr).ok,
                        cyclicObjectOk: fields.normalizeJsonValue(cycObj).ok,
                        arrayBadCases: [sparse, expando, symArr, holeExpando, nonEnumArr, getterArr, nonProtoArr].map(
                            (val) => fields.normalizeJsonValue(val).ok,
                        ),
                        arrayOkDense: fields.normalizeJsonValue([1, 'a', true, null, [2]]),
                        objectBadCases: [nonEnumObj, getterObj, symObj, proxyMissingDesc, ctorObj, protoObj].map(
                            (val) => fields.normalizeJsonValue(val).ok,
                        ),
                        objectWithUndefinedProp: fields.normalizeJsonValue({ kept: 1, skipped: undefined }),
                        depth20Ok: fields.normalizeJsonValue(nested20).ok,
                        depth21Fail: fields.normalizeJsonValue([nested20]).ok,
                    })
                    return
                }
                const protoRev = JSON.parse('{"__proto__":"r1"}') as unknown
                observe('res', {
                    revisionsValid: [
                        fields.normalizeRevisionsMap(undefined),
                        fields.normalizeRevisionsMap(null),
                        fields.normalizeRevisionsMap({ en: 'r1', ['k'.repeat(64)]: 'v'.repeat(512) }),
                    ],
                    revisionsErrors: [
                        'not-obj',
                        { [Symbol('s')]: 'r1' },
                        {},
                        protoRev,
                        { '': 'r1' },
                        { ['k'.repeat(65)]: 'r1' },
                        { en: 123 },
                        { en: '' },
                        { en: 'v'.repeat(513) },
                    ].map((bad) => captureSyncError(() => fields.normalizeRevisionsMap(bad))),
                })
                return
            }

            if (h.op === 'validate-wrap-config') {
                if (h.mode === 'key-collisions') {
                    const undefRes = fields.validateAndWrapCustomFields(
                        undefined,
                        { document: { type: 'string' } },
                        'consent',
                    )
                    const max48 = fields.validateAndWrapCustomFields(
                        { ['a'.repeat(48)]: { type: 'string' } },
                        {},
                        'consent',
                    )
                    observe('res', {
                        baseCollisionErr: captureSyncError(() =>
                            fields.validateAndWrapCustomFields(
                                {},
                                { fooBar: { type: 'string' }, foo_bar: { type: 'string' } },
                                'consent',
                            ),
                        ),
                        undefFieldsEmpty: {
                            logicalKeys: Object.keys(undefRes.logical),
                            schemaKeys: Object.keys(undefRes.schemaFields),
                        },
                        nonPlainFieldsErr: captureSyncError(() =>
                            fields.validateAndWrapCustomFields('bad' as never, {}, 'consent'),
                        ),
                        nonPlainDefErr: captureSyncError(() =>
                            fields.validateAndWrapCustomFields({ bad: 'bad' as never }, {}, 'consent'),
                        ),
                        unsafeKeyErrors: [
                            captureSyncError(() =>
                                fields.validateAndWrapCustomFields({ id: { type: 'string' } }, {}, 'consent'),
                            ),
                            captureSyncError(() =>
                                fields.validateAndWrapCustomFields(
                                    { document: { type: 'string' } },
                                    { document: { type: 'string' } },
                                    'consent',
                                ),
                            ),
                            captureSyncError(() =>
                                fields.validateAndWrapCustomFields(
                                    JSON.parse('{"toString":{"type":"string"}}') as never,
                                    {},
                                    'consent',
                                ),
                            ),
                            captureSyncError(() =>
                                fields.validateAndWrapCustomFields({ prototype: { type: 'string' } }, {}, 'consent'),
                            ),
                            captureSyncError(() =>
                                fields.validateAndWrapCustomFields({ '1bad': { type: 'string' } }, {}, 'consent'),
                            ),
                            captureSyncError(() =>
                                fields.validateAndWrapCustomFields(
                                    { ['a'.repeat(49)]: { type: 'string' } },
                                    {},
                                    'consent',
                                ),
                            ),
                            captureSyncError(() =>
                                fields.validateAndWrapCustomFields(
                                    { badCol: { type: 'string', fieldName: 'bad-col' } },
                                    {},
                                    'consent',
                                ),
                            ),
                            captureSyncError(() =>
                                fields.validateAndWrapCustomFields(
                                    { sameCol: { type: 'string', fieldName: 'DOCUMENT' } },
                                    { document: { type: 'string' } },
                                    'consent',
                                ),
                            ),
                            captureSyncError(() =>
                                fields.validateAndWrapCustomFields(
                                    { myProp: { type: 'string', fieldName: 'myCol' } },
                                    { my_col: { type: 'string' } },
                                    'consent',
                                ),
                            ),
                            captureSyncError(() =>
                                fields.validateAndWrapCustomFields(
                                    { aOne: { type: 'string' }, myPropSnake: { type: 'string', fieldName: 'a_one' } },
                                    {},
                                    'consent',
                                ),
                            ),
                            captureSyncError(() =>
                                fields.validateAndWrapCustomFields(
                                    { customTwo: { type: 'string', fieldName: 'ab' } },
                                    { colOne: { type: 'string', fieldName: 'aB' } },
                                    'consent',
                                ),
                            ),
                            captureSyncError(() =>
                                fields.validateAndWrapCustomFields(
                                    {
                                        f1: { type: 'string', fieldName: 'cD' },
                                        f2: { type: 'string', fieldName: 'cd' },
                                    },
                                    {},
                                    'consent',
                                ),
                            ),
                            captureSyncError(() =>
                                fields.validateAndWrapCustomFields(
                                    {
                                        customCol: { type: 'string', fieldName: 'c1' },
                                        CustomCol: { type: 'string', fieldName: 'c2' },
                                    },
                                    {},
                                    'consent',
                                ),
                            ),
                        ],
                        max48KeyOk: Object.hasOwn(max48.logical, 'a'.repeat(48)),
                    })
                    return
                }
                const validatedSchemaRes = fields.validateAndWrapCustomFields(
                    { f: { type: 'string', validate: Z_STR, validator: { output: Z_STR } } },
                    {},
                    'consent',
                )
                const validEnum = fields.validateAndWrapCustomFields({ kind: { type: ['a', 'b'] } }, {}, 'consent')
                const optNonInput = fields.validateAndWrapCustomFields(
                    {
                        opt: { type: 'string', input: false, required: false },
                        txt: {
                            type: 'string',
                            required: false,
                            transform: {
                                input: (val) => val,
                                output: (val) => (typeof val === 'string' ? val.toUpperCase() : ''),
                            },
                        },
                        tags: { type: 'string[]' },
                    },
                    {},
                    'consent',
                )
                observe('res', {
                    validatedSchemaMeta: {
                        requiredIsTrue: validatedSchemaRes.schemaFields.f!.required === true,
                        hasValidatorInput: Boolean(validatedSchemaRes.schemaFields.f!.validator?.input),
                        hasValidatorOutput: Boolean(validatedSchemaRes.schemaFields.f!.validator?.output),
                    },
                    storageTypeErrors: [
                        captureSyncError(() =>
                            fields.validateAndWrapCustomFields(
                                { big: { type: 'number', bigint: true } },
                                {},
                                'consent',
                            ),
                        ),
                        captureSyncError(() =>
                            fields.validateAndWrapCustomFields({ emptyEnum: { type: [] } }, {}, 'consent'),
                        ),
                        captureSyncError(() =>
                            fields.validateAndWrapCustomFields({ badEnum: { type: [123 as never] } }, {}, 'consent'),
                        ),
                        captureSyncError(() =>
                            fields.validateAndWrapCustomFields({ objType: { type: 'weird' as never } }, {}, 'consent'),
                        ),
                    ],
                    validEnumOk: Object.hasOwn(validEnum.logical, 'kind'),
                    conflictingValidatorsErr: captureSyncError(() =>
                        fields.validateAndWrapCustomFields(
                            { clash: { type: 'string', validate: Z_STR, validator: { input: Z_STR } } },
                            {},
                            'consent',
                        ),
                    ),
                    invalidResolveErr: captureSyncError(() =>
                        fields.validateAndWrapCustomFields(
                            { badRes: { type: 'string', input: false, resolve: 'nope' as never } },
                            {},
                            'consent',
                        ),
                    ),
                    resolveNeedsInputFalseErr: captureSyncError(() =>
                        fields.validateAndWrapCustomFields(
                            { clientRes: { type: 'string', resolve: () => 'x' } },
                            {},
                            'consent',
                        ),
                    ),
                    disallowedResolveErr: captureSyncError(() =>
                        fields.validateAndWrapCustomFields(
                            { relRes: { type: 'string', input: false, resolve: () => 'x' } },
                            {},
                            'consentRelease',
                            false,
                        ),
                    ),
                    missingDefaultOrResolveErr: captureSyncError(() =>
                        fields.validateAndWrapCustomFields({ orphan: { type: 'string', input: false } }, {}, 'consent'),
                    ),
                    optionalNonInputNoDefaultOk: Object.hasOwn(optNonInput.logical, 'opt'),
                    nonJsonOptionalOutputNullSkipsTransform: await optNonInput.logical.txt!.transform!.output!(null),
                    nonJsonOptionalOutputNonNullRuns: await optNonInput.logical.txt!.transform!.output!('hi'),
                    schemaFieldsTxtNoTransform: optNonInput.schemaFields.txt!.transform === undefined,
                    validStringArray: Object.hasOwn(optNonInput.logical, 'tags'),
                })
                return
            }

            if (h.op === 'prepare-present') {
                if (h.mode === 'matches-and-limits') {
                    const simple = fields.validateAndWrapCustomFields(
                        { text: { type: 'string' } },
                        {},
                        'consent',
                    ).logical
                    const cyc: Record<string, unknown> = {}
                    cyc.self = cyc
                    const exactMax = JSON.stringify({ text: 'aaa' }).length
                    observe('res', {
                        matchesMatrix: {
                            nullRequiredFalse: fields.matchesFieldType(null, { type: 'string', required: true }),
                            nullOptionalTrue: fields.matchesFieldType(null, { type: 'string', required: false }),
                            undefOptionalTrue: fields.matchesFieldType(undefined, { type: 'string', required: false }),
                            enumValid: fields.matchesFieldType('a', { type: ['a', 'b'] }),
                            enumMissing: fields.matchesFieldType('c', { type: ['a', 'b'] }),
                            enumNonString: fields.matchesFieldType(123, { type: ['a', 'b'] }),
                            strOk: fields.matchesFieldType('hi', { type: 'string' }),
                            strBad: fields.matchesFieldType(123, { type: 'string' }),
                            numOk: fields.matchesFieldType(42, { type: 'number' }),
                            numNaN: fields.matchesFieldType(Number.NaN, { type: 'number' }),
                            boolOk: fields.matchesFieldType(true, { type: 'boolean' }),
                            boolBad: fields.matchesFieldType('true', { type: 'boolean' }),
                            dateOk: fields.matchesFieldType(new Date(1000), { type: 'date' }),
                            dateInvalid: fields.matchesFieldType(new Date(Number.NaN), { type: 'date' }),
                            jsonOk: fields.matchesFieldType({ k: 1 }, { type: 'json' }),
                            jsonScalarBad: fields.matchesFieldType('scalar', { type: 'json' }),
                            strArrOk: fields.matchesFieldType(['x'], { type: 'string[]' }),
                            strArrSparseBad: fields.matchesFieldType(Object.assign(['x'], { p: 1 }), {
                                type: 'string[]',
                            }),
                            strArrBadElem: fields.matchesFieldType([1], { type: 'string[]' }),
                            numArrOk: fields.matchesFieldType([1, 2], { type: 'number[]' }),
                            numArrNaNBad: fields.matchesFieldType([1, Number.NaN], { type: 'number[]' }),
                            numArrSparseBad: fields.matchesFieldType(Object.assign([1], { p: 1 }), {
                                type: 'number[]',
                            }),
                            unknownTypeFalse: fields.matchesFieldType('x', { type: 'weird' as never }),
                        },
                        emptyFieldsEmptyObj: await settledField(() => fields.prepareFields({}, undefined)),
                        emptyFieldsUnknownRejected: await settledField(() => fields.prepareFields({}, { extra: 1 })),
                        nonPlainInputErr: await settledField(() => fields.prepareFields(simple, ['bad'])),
                        symbolInputErr: await settledField(() => fields.prepareFields(simple, { [Symbol('k')]: 'v' })),
                        nonSerializableInputErr: await settledField(() =>
                            fields.prepareFields({ j: { type: 'json' } }, { j: cyc }),
                        ),
                        exactMaxBytesOk: await settledField(() =>
                            fields.prepareFields(simple, { text: 'aaa' }, undefined, { maxBytes: exactMax }),
                        ),
                        overMaxBytesErr: await settledField(() =>
                            fields.prepareFields(simple, { text: 'aaaa' }, undefined, { maxBytes: exactMax }),
                        ),
                        utf8OverMaxBytesErr: await settledField(() =>
                            fields.prepareFields(simple, { text: 'あ'.repeat(5) }, undefined, { maxBytes: 15 }),
                        ),
                    })
                    return
                }
                if (h.mode === 'defaults-and-validators') {
                    const managed = fields.validateAndWrapCustomFields(
                        { secret: { type: 'string', input: false, defaultValue: 'def' } },
                        {},
                        'consent',
                    ).logical
                    const rich = fields.validateAndWrapCustomFields(
                        {
                            staticDef: { type: 'string', defaultValue: 'INVALID_STATIC', validate: Z_ENUM_OK },
                            explicitUndefDef: { type: 'string', defaultValue: 'INVALID_STATIC' },
                            fnDef: { type: 'string', defaultValue: () => 'fn-ok' },
                            optValidated: { type: 'string', required: false, validator: { input: Z_STR } },
                            dateField: { type: 'date' },
                            plainJson: { type: 'json' },
                            jsonTransformed: { type: 'json', transform: { input: (val) => val, output: (val) => val } },
                            resField: { type: 'string', input: false, resolve: () => 'resolved' },
                        },
                        {},
                        'consent',
                    ).logical
                    const reqCheck = fields.validateAndWrapCustomFields(
                        {
                            reqStr: { type: 'string' },
                            throwsSchema: {
                                type: 'string',
                                required: false,
                                validate: {
                                    '~standard': {
                                        version: 1,
                                        vendor: 'test',
                                        validate: () => {
                                            throw new Error('validator crashed')
                                        },
                                    },
                                },
                            },
                            issueSchema: { type: 'string', required: false, validate: Z_ENUM_ONLY_OK },
                            dateField: { type: 'date', required: false },
                            plainJson: { type: 'json', required: false },
                            optNum: { type: 'number', required: false },
                        },
                        {},
                        'consent',
                    ).logical
                    observe('res', {
                        spoofManagedRejected: await settledField(() =>
                            fields.prepareFields(managed, { secret: 'manual' }),
                        ),
                        allowManagedAccepted: await settledField(() =>
                            fields.prepareFields(managed, { secret: 'manual' }, undefined, { allowManaged: true }),
                        ),
                        defaultsAndValidators: await settledField(async () => {
                            const out = await fields.prepareFields(rich, {
                                explicitUndefDef: undefined,
                                optValidated: null,
                                dateField: '2026-01-01T00:00:00.000Z',
                                plainJson: { ok: 1, dropped: undefined },
                                jsonTransformed: { a: 1 },
                            })
                            return {
                                staticDef: out.staticDef,
                                explicitUndefDef: out.explicitUndefDef,
                                fnDef: out.fnDef,
                                optValidated: out.optValidated,
                                dateFieldIsDate:
                                    out.dateField instanceof Date &&
                                    out.dateField.toISOString() === '2026-01-01T00:00:00.000Z',
                                plainJson: out.plainJson,
                                plainJsonHasDropped: Object.hasOwn(out.plainJson as Record<string, unknown>, 'dropped'),
                                jsonTransformed: out.jsonTransformed,
                                skippedResolve: Object.hasOwn(out, 'resField'),
                            }
                        }),
                        onlyValidatorInputRejected: await settledField(() =>
                            fields.prepareFields(
                                { vOnly: { type: 'string', validator: { input: Z_ENUM_OK } } },
                                { vOnly: 'BAD' },
                            ),
                        ),
                        reqValidatorOnUndef: await settledField(() =>
                            fields.prepareFields(
                                { reqPre: { type: 'string', validator: { input: Z_PREPROCESS_REQ } } },
                                {},
                            ),
                        ),
                        missingRequiredErr: await settledField(() => fields.prepareFields(reqCheck, {})),
                        validatorThrowsSchemaErr: await settledField(() =>
                            fields.prepareFields(reqCheck, { reqStr: 'ok', throwsSchema: 'x' }),
                        ),
                        validatorIssuesErr: await settledField(() =>
                            fields.prepareFields(reqCheck, { reqStr: 'ok', issueSchema: 'bad' }),
                        ),
                        invalidDateStringErr: await settledField(() =>
                            fields.prepareFields(reqCheck, { reqStr: 'ok', dateField: 'not-a-date' }),
                        ),
                        invalidScalarJsonErr: await settledField(() =>
                            fields.prepareFields(reqCheck, { reqStr: 'ok', plainJson: 'not-an-obj' }),
                        ),
                        invalidNumberTypeErr: await settledField(() =>
                            fields.prepareFields(reqCheck, { reqStr: 'ok', optNum: Number.NaN }),
                        ),
                    })
                    return
                }
                const baseResolveCtx = {
                    document: 'terms',
                    version: 'v1',
                    action: 'accept' as const,
                    variant: null,
                    revision: null,
                    userId: 'u1',
                    session: null,
                    headers: new Headers(),
                    context: undefined,
                }
                const resFields = fields.validateAndWrapCustomFields(
                    {
                        base: { type: 'string' },
                        seenInfo: {
                            type: 'json',
                            input: false,
                            resolve: ({ changes }) => ({ frozen: Object.isFrozen(changes), baseVal: changes.base }),
                        },
                        optNull: { type: 'string', input: false, required: false, resolve: () => undefined },
                        resDate: { type: 'date', input: false, resolve: () => '2026-02-02T00:00:00.000Z' },
                        resJson: { type: 'json', input: false, resolve: () => ({ tag: 'ok' }) },
                        resTf: {
                            type: 'string',
                            input: false,
                            resolve: () => 'r',
                            transform: {
                                input: (val) => `tf:${typeof val === 'string' ? val : ''}`,
                                output: (val) => val,
                            },
                        },
                    },
                    {},
                    'consent',
                ).logical
                const presentCfg = fields.validateAndWrapCustomFields(
                    {
                        shown: { type: 'string', validator: { output: Z_UPPER_TRANSFORM } },
                        missingCol: { type: 'string', required: false },
                        undefToNull: {
                            type: 'string',
                            required: false,
                            validator: {
                                output: {
                                    '~standard': { version: 1, vendor: 'test', validate: () => ({ value: undefined }) },
                                },
                            },
                        },
                        tfOut: {
                            type: 'string',
                            transform: {
                                input: (val) => val,
                                output: (val) => `${typeof val === 'string' ? val : ''}:dec`,
                            },
                            validator: { output: Z_UPPER_TRANSFORM },
                        },
                        tfOnly: {
                            type: 'string',
                            transform: {
                                input: (val) => val,
                                output: (val) => `${typeof val === 'string' ? val : ''}!`,
                            },
                        },
                        valInOnly: {
                            type: 'string',
                            validator: { input: Z_STR },
                        },
                        hidden: { type: 'string', returned: false },
                    },
                    {},
                    'consent',
                ).logical
                observe('res', {
                    resolveExecution: await settledField(async () => {
                        const out = await fields.prepareFields(resFields, { base: 'in' }, baseResolveCtx)
                        const info = out.seenInfo as { frozen: boolean; baseVal: unknown }
                        return {
                            base: out.base,
                            seenFrozen: info.frozen,
                            seenBaseInChanges: info.baseVal,
                            optNull: out.optNull,
                            resDateOk:
                                out.resDate instanceof Date && out.resDate.toISOString() === '2026-02-02T00:00:00.000Z',
                            resJson: out.resJson,
                            resTf: out.resTf,
                        }
                    }),
                    resolveApiErrPassthrough: await settledField(() =>
                        fields.prepareFields(
                            {
                                r: {
                                    type: 'string',
                                    input: false,
                                    resolve: () => {
                                        throw new APIError('FORBIDDEN', {
                                            code: 'RES_DENY',
                                            message: 'denied in resolve',
                                        })
                                    },
                                },
                            },
                            {},
                            baseResolveCtx,
                        ),
                    ),
                    resolveRequiredEmptyErr: await settledField(() =>
                        fields.prepareFields(
                            { reqRes: { type: 'string', input: false, resolve: () => null } },
                            {},
                            baseResolveCtx,
                        ),
                    ),
                    resolveInvalidJsonErr: await settledField(() =>
                        fields.prepareFields(
                            { resJson: { type: 'json', input: false, resolve: () => 'scalar' } },
                            {},
                            baseResolveCtx,
                        ),
                    ),
                    resolveInvalidScalarErr: await settledField(() =>
                        fields.prepareFields(
                            { resNum: { type: 'number', input: false, resolve: () => Number.NaN } },
                            {},
                            baseResolveCtx,
                        ),
                    ),
                    resolveExceedsMaxBytesErr: await settledField(() =>
                        fields.prepareFields(
                            { bigRes: { type: 'string', input: false, resolve: () => 'x'.repeat(100) } },
                            {},
                            baseResolveCtx,
                            { maxBytes: 20 },
                        ),
                    ),
                    presentOk: await settledField(async () => {
                        const row = await fields.presentFields(presentCfg, {
                            shown: 'val',
                            tfOut: 'raw',
                            tfOnly: 'raw',
                            valInOnly: 'v',
                            hidden: 'h',
                        })
                        return {
                            shown: row.shown,
                            missingCol: row.missingCol,
                            undefToNull: row.undefToNull,
                            tfOut: row.tfOut,
                            tfOnly: row.tfOnly,
                            valInOnly: row.valInOnly,
                            hasHidden: Object.hasOwn(row, 'hidden'),
                        }
                    }),
                    presentTransformApiErrPassthrough: await settledField(() =>
                        fields.presentFields(
                            {
                                tag: {
                                    type: 'string',
                                    transform: {
                                        output: () => {
                                            throw new APIError('UNPROCESSABLE_ENTITY', {
                                                code: 'TF_OUT_API',
                                                message: 'custom transform output api err',
                                            })
                                        },
                                    },
                                },
                            },
                            { tag: 'x' },
                        ),
                    ),
                    presentTransformGenericErr: await settledField(() =>
                        fields.presentFields(
                            {
                                tag: {
                                    type: 'string',
                                    transform: {
                                        output: () => {
                                            throw new Error('tf output crashed')
                                        },
                                    },
                                },
                            },
                            { tag: 'x' },
                        ),
                    ),
                    presentApiErrPassthrough: await settledField(() =>
                        fields.presentFields(
                            {
                                tag: {
                                    type: 'string',
                                    validator: {
                                        output: {
                                            '~standard': {
                                                version: 1,
                                                vendor: 'test',
                                                validate: () => {
                                                    throw new APIError('UNPROCESSABLE_ENTITY', {
                                                        code: 'OUT_API',
                                                        message: 'custom output api err',
                                                    })
                                                },
                                            },
                                        },
                                    },
                                },
                            },
                            { tag: 'x' },
                        ),
                    ),
                    presentThrownGenericErr: await settledField(() =>
                        fields.presentFields(
                            {
                                tag: {
                                    type: 'string',
                                    validator: {
                                        output: {
                                            '~standard': {
                                                version: 1,
                                                vendor: 'test',
                                                validate: () => {
                                                    throw new Error('output crashed')
                                                },
                                            },
                                        },
                                    },
                                },
                            },
                            { tag: 'x' },
                        ),
                    ),
                })
                return
            }

            if (h.mode === 'wrap-json-output') {
                const plainStringAttr = { type: 'string' as const }
                const reqJson = fields.wrapJsonFieldOutput({ type: 'json', required: true })
                let existingSawNullStr = false
                const optJsonExisting = fields.wrapJsonFieldOutput({
                    type: 'json',
                    required: false,
                    transform: {
                        input: (val) => val,
                        output: (val) => {
                            if (val === 'null') existingSawNullStr = true
                            return val === 'null' ? null : ' null '
                        },
                    },
                })
                const optJsonSimple = fields.wrapJsonFieldOutput({ type: 'json', required: false })
                const strArrWrapped = fields.wrapJsonFieldOutput({ type: 'string[]', required: false })
                const reqJsonWithExisting = fields.wrapJsonFieldOutput({
                    type: 'json',
                    required: true,
                    transform: { input: (val) => val, output: (val) => val },
                })
                const optJsonReturnsUndef = fields.wrapJsonFieldOutput({
                    type: 'json',
                    required: false,
                    transform: { input: (val) => val, output: () => undefined },
                })
                const optJsonReturnsObj = fields.wrapJsonFieldOutput({
                    type: 'json',
                    required: false,
                    transform: { input: (val) => val, output: () => ({ k: 1 }) },
                })
                const objWithCustomToString = fields.wrapJsonFieldOutput({
                    type: 'json',
                    required: false,
                    transform: {
                        input: (val) => val,
                        output: () => ({ marker: 'keep', toString: () => '{"corrupt":1}' }),
                    },
                })
                const keptCustomObj = await objWithCustomToString.transform!.output!('anything')
                observe('res', {
                    stringUntouchedSameRef: fields.wrapJsonFieldOutput(plainStringAttr) === plainStringAttr,
                    reqJsonNullStringKept: await reqJson.transform!.output!('null'),
                    reqJsonNullKept: await reqJson.transform!.output!(null),
                    optJsonExistingSkippedOnNullStr:
                        (await optJsonExisting.transform!.output!('null')) === null && !existingSawNullStr
                            ? null
                            : 'RAN',
                    optJsonWhitespaceNull: await optJsonExisting.transform!.output!('something'),
                    optJsonBadJsonRetained: await optJsonSimple.transform!.output!('{bad'),
                    optJsonStringArrayParsed: await strArrWrapped.transform!.output!('["a","b"]'),
                    requiredArrNullStrRetained: await fields.wrapJsonFieldOutput({ type: 'string[]', required: true })
                        .transform!.output!('null'),
                    requiredJsonExistingNullTransformed: await reqJsonWithExisting.transform!.output!('null'),
                    optJsonExistingReturnsUndef: await optJsonReturnsUndef.transform!.output!('anything'),
                    optJsonExistingReturnsObject: await optJsonReturnsObj.transform!.output!('anything'),
                    existingObjWithToStringKept:
                        typeof keptCustomObj === 'object' &&
                        keptCustomObj !== null &&
                        Reflect.get(keptCustomObj, 'marker') === 'keep'
                            ? 'keep'
                            : 'CORRUPTED',
                })
                return
            }

            const tfBuilt = fields.validateAndWrapCustomFields(
                {
                    opt: {
                        type: 'string',
                        required: false,
                        transform: {
                            input: (val) => {
                                if (val === null) throw new Error('must not run on null')
                                return `ran-${typeof val === 'string' ? val : ''}`
                            },
                            output: (val) => val,
                        },
                    },
                    sOk: {
                        type: 'string',
                        transform: {
                            input: (val) => (typeof val === 'string' ? val.trim() : val),
                            output: (val) => val,
                        },
                    },
                    jOpt: { type: 'json', required: false, transform: { input: (val) => val, output: (val) => val } },
                    jOk: { type: 'json', transform: { input: (val) => val, output: (val) => val } },
                    j: { type: 'json', transform: { input: () => 'bad-json', output: (val) => val } },
                    n: { type: 'number', transform: { input: () => Number.NaN, output: (val) => val } },
                },
                {},
                'consent',
            )
            observe('res', {
                optTransformInputNull: await settledField(() => tfBuilt.logical.opt!.transform!.input!(null)),
                optTransformInputNonNull: await settledField(() => tfBuilt.logical.opt!.transform!.input!('hi')),
                strTransformOk: await settledField(() => tfBuilt.logical.sOk!.transform!.input!(' trimmed ')),
                optJsonTransformNull: await settledField(() => tfBuilt.logical.jOpt!.transform!.input!(null)),
                jsonTransformStripsUndefined: await settledField(async () => {
                    const res = await tfBuilt.logical.jOk!.transform!.input!({ ok: true, dropMe: undefined })
                    const obj = res as unknown as Record<string, unknown>
                    return { ok: obj.ok, hasDropMe: Object.hasOwn(obj, 'dropMe') }
                }),
                transformJsonValid: await settledField(() => tfBuilt.logical.jOk!.transform!.input!({ ok: true })),
                transformJsonInvalid: await settledField(() => tfBuilt.logical.j!.transform!.input!('{}')),
                transformNumInvalid: await settledField(() => tfBuilt.logical.n!.transform!.input!(1)),
            })
        } catch (error) {
            observe('res', { unexpectedError: errorClass(error) })
        }
    },
    check: traceCheck('fields/validation-and-normalization'),
    calibrations: [
        {
            name: 'cyclic json silently passes validation',
            law: 'fields/validation-and-normalization',
            history: { constructed: 'cyclic-json' },
            corrupt: (trace) => replaceAt(trace, 'res', () => ({ returned: {} })),
        },
        {
            name: 'ISO string inside JSON revived to Date',
            law: 'fields/validation-and-normalization',
            history: { constructed: 'valid-json-iso' },
            corrupt: (trace) =>
                replaceAt(trace, 'res', () => ({
                    returned: { payload: { at: { dateIso: '2026-01-01T00:00:00.000Z' } } },
                })),
        },
    ],
})

interface CycleGuardHistory {
    readonly variant: 'wide-cycle' | 'dag-shared'
}

oracleProperty<CycleGuardHistory, readonly Entry[]>({
    id: 'fields/cycle-guard-work',
    owns: ['packages/better-consent/src/fields.ts'],
    law: {
        statement:
            'normalizeJsonValue detects direct object cycles immediately on revisit rather than walking the full depth budget, while unrolling diamond-shared references cleanly.',
        authority: 'Spec §1.2 JSON cycle protection.',
        limits: 'Pure structural check with tight deterministic work bound to detect cycle-guard bypasses.',
    },
    work: { ratio: 1.5 },
    histories: {
        arbitrary: fc.record({
            variant: fc.constantFrom<'wide-cycle' | 'dag-shared'>('wide-cycle', 'dag-shared'),
        }),
        runs: 2,
        fixedSeeds: [20261208],
        states: ['wide-cycle', 'dag-shared'] as const,
        constructed: [
            { name: 'wide-cycle', enters: ['wide-cycle'], build: () => ({ variant: 'wide-cycle' }) },
            { name: 'dag-shared', enters: ['dag-shared'], build: () => ({ variant: 'dag-shared' }) },
        ],
    },
    reached: (h) => [h.variant],
    model: (h) => [
        ['cycle', h.variant === 'wide-cycle' ? { ok: false } : { ok: true, value: { a: { x: 1 }, b: { x: 1 } } }],
    ],
    driver: async (h, observe) => {
        const mods = await loadModules(observe)
        if (!mods) return
        if (h.variant === 'wide-cycle') {
            const wide: Record<string, unknown> = {}
            for (let i = 0; i < 300; i++) wide[`k${i}`] = i
            wide.self = wide
            observe('cycle', mods.fields.normalizeJsonValue(wide))
        } else {
            const shared = { x: 1 }
            observe('cycle', mods.fields.normalizeJsonValue({ a: shared, b: shared }))
        }
    },
    check: traceCheck('fields/cycle-guard-work'),
    calibrations: [
        {
            name: 'cycle passes as ok: true',
            law: 'fields/cycle-guard-work',
            history: { constructed: 'wide-cycle' },
            corrupt: (trace) => replaceAt(trace, 'cycle', () => ({ ok: true, value: {} })),
        },
        {
            name: 'dag shared reference rejected as cycle',
            law: 'fields/cycle-guard-work',
            history: { constructed: 'dag-shared' },
            corrupt: (trace) => replaceAt(trace, 'cycle', () => ({ ok: false })),
        },
    ],
})

type ContextKind = 'absent' | 'cloneable' | 'non-cloneable'
type BeforeHookBehavior = 'none' | 'ok-mutate' | 'return-bool' | 'throw-error' | 'throw-api'
type AfterHookBehavior = 'none' | 'ok-mutate' | 'return-bool' | 'throw-error' | 'throw-non-error'
type OnHookErrorBehavior = 'none' | 'ok' | 'throw-error' | 'throw-non-error'

interface LifecycleHistory {
    readonly contextKind: ContextKind
    readonly beforeHook: BeforeHookBehavior
    readonly afterHook: AfterHookBehavior
    readonly onHookError: OnHookErrorBehavior
    readonly operation: ConsentAction | 'transfer'
    readonly hookName: ConsentAfterHook
}

const lifecycleHistoryArb: fc.Arbitrary<LifecycleHistory> = fc.record({
    contextKind: fc.constantFrom<ContextKind>('absent', 'cloneable', 'non-cloneable'),
    beforeHook: fc.constantFrom<BeforeHookBehavior>('none', 'ok-mutate', 'return-bool', 'throw-error', 'throw-api'),
    afterHook: fc.constantFrom<AfterHookBehavior>('none', 'ok-mutate', 'return-bool', 'throw-error', 'throw-non-error'),
    onHookError: fc.constantFrom<OnHookErrorBehavior>('none', 'ok', 'throw-error', 'throw-non-error'),
    operation: fc.constantFrom<ConsentAction | 'transfer'>('accept', 'revoke', 'transfer'),
    hookName: fc.constantFrom<ConsentAfterHook>('accept.after', 'revoke.after', 'transfer.after'),
})

function modelLifecycle(h: LifecycleHistory): readonly Entry[] {
    const isolatedSummary = {
        hasOwnContext: h.contextKind !== 'absent',
        origContextRegionAfterCloneMut:
            h.contextKind === 'absent' ? null : h.contextKind === 'cloneable' ? 'EU' : 'mutated',
        sameContextRef: h.contextKind === 'non-cloneable',
        origTagPreserved: 'initial',
        origHeaderPreserved: 'v1',
        clonedHeaderCopied: 'v1',
    }

    let beforeOutcome: unknown
    if (h.beforeHook === 'none' || h.beforeHook === 'ok-mutate') {
        beforeOutcome = { returned: null, origTag: 'initial', origHeader: 'v1' }
    } else if (h.beforeHook === 'throw-api') {
        beforeOutcome = { threw: 'APIError', statusCode: 403, code: 'CUSTOM_DENY', message: 'denied' }
    } else {
        beforeOutcome = {
            threw: 'APIError',
            statusCode: 500,
            code: 'CONSENT_HOOK_FAILED',
            message: 'Consent before hook failed',
        }
    }

    const afterFails = h.afterHook !== 'none' && h.afterHook !== 'ok-mutate'
    const afterResult =
        h.afterHook === 'none'
            ? { status: 'skipped', failed: [] }
            : afterFails
              ? { status: 'failed', failed: [h.hookName] }
              : { status: 'completed', failed: [] }

    const expectedErrorMessage =
        h.afterHook === 'return-bool'
            ? 'Consent after hooks must not return a boolean'
            : h.afterHook === 'throw-error'
              ? 'after-boom'
              : 'Unknown error'

    const expectedLogErrors: unknown[] = []
    const expectedCallbacks: unknown[] = []
    if (afterFails) {
        expectedLogErrors.push({
            message: 'Consent after hook failed; committed consent records are not rolled back',
            meta: { operation: h.operation, hook: h.hookName, error: expectedErrorMessage },
        })
        if (h.onHookError !== 'none') {
            expectedCallbacks.push({
                operation: h.operation,
                userId: 'u_lifecycle',
                hook: h.hookName,
                errorKind: h.afterHook === 'throw-non-error' ? 'string' : 'Error',
            })
            if (h.onHookError !== 'ok') {
                expectedLogErrors.push({
                    message: 'Consent hook error callback failed',
                    meta: {
                        operation: h.operation,
                        hook: h.hookName,
                        error: h.onHookError === 'throw-error' ? 'callback-boom' : 'Unknown error',
                    },
                })
            }
        }
    }

    return [
        ['isolated', isolatedSummary],
        ['before', beforeOutcome],
        ['after', { result: afterResult, origTag: 'initial', origHeader: 'v1' }],
        ['logErrors', expectedLogErrors],
        ['callbacks', expectedCallbacks],
    ]
}

const LIFECYCLE_STATES = [
    'context-absent',
    'context-cloneable',
    'context-non-cloneable',
    'before-none',
    'before-bool',
    'before-error',
    'before-api-error',
    'after-none',
    'after-bool',
    'after-non-error',
    'callback-throws-error',
    'callback-throws-non-error',
] as const

oracleProperty<LifecycleHistory, readonly Entry[]>({
    id: 'lifecycle/hooks-and-isolation',
    owns: ['packages/better-consent/src/lifecycle.ts'],
    law: {
        statement:
            'isolated omits missing context keys, deeply clones structured data and cloneable context, preserves non-cloneable context references, and clones Headers; runBeforeHook wraps non-APIError failures/boolean returns as 500 CONSENT_HOOK_FAILED while rethrowing APIError; runAfterHook isolates hook inputs, logs structured metadata, invokes shielded onHookError, and never throws.',
        authority: 'Spec §1.2, §5.1, and AGENTS.md hook isolation & non-rollback contract.',
        limits: 'Full accept/revoke ledger orchestration is covered by ledger/mutations-and-idempotency.',
    },
    histories: {
        arbitrary: lifecycleHistoryArb,
        runs: 120,
        fixedSeeds: SEEDS,
        states: LIFECYCLE_STATES,
        constructed: [
            {
                name: 'absent-context-and-none-hooks',
                enters: ['context-absent', 'before-none', 'after-none'],
                build: (b) => ({
                    ...b,
                    contextKind: 'absent',
                    beforeHook: 'none',
                    afterHook: 'none',
                    onHookError: 'none',
                }),
            },
            {
                name: 'cloneable-context-bool-hooks',
                enters: ['context-cloneable', 'before-bool', 'after-bool'],
                build: (b) => ({
                    ...b,
                    contextKind: 'cloneable',
                    beforeHook: 'return-bool',
                    afterHook: 'return-bool',
                    onHookError: 'ok',
                }),
            },
            {
                name: 'non-cloneable-error-and-callback-error',
                enters: ['context-non-cloneable', 'before-error', 'callback-throws-error'],
                build: (b) => ({
                    ...b,
                    contextKind: 'non-cloneable',
                    beforeHook: 'throw-error',
                    afterHook: 'throw-error',
                    onHookError: 'throw-error',
                }),
            },
            {
                name: 'api-error-and-callback-non-error',
                enters: ['before-api-error', 'after-non-error', 'callback-throws-non-error'],
                build: (b) => ({
                    ...b,
                    beforeHook: 'throw-api',
                    afterHook: 'throw-non-error',
                    onHookError: 'throw-non-error',
                }),
            },
        ],
    },
    reached: (h) => {
        const states: string[] = []
        if (h.contextKind === 'absent') states.push('context-absent')
        if (h.contextKind === 'cloneable') states.push('context-cloneable')
        if (h.contextKind === 'non-cloneable') states.push('context-non-cloneable')
        if (h.beforeHook === 'none') states.push('before-none')
        if (h.beforeHook === 'return-bool') states.push('before-bool')
        if (h.beforeHook === 'throw-error') states.push('before-error')
        if (h.beforeHook === 'throw-api') states.push('before-api-error')
        if (h.afterHook === 'none') states.push('after-none')
        if (h.afterHook === 'return-bool') states.push('after-bool')
        if (h.afterHook === 'throw-non-error') states.push('after-non-error')
        if (h.afterHook !== 'none' && h.afterHook !== 'ok-mutate' && h.onHookError === 'throw-error') {
            states.push('callback-throws-error')
        }
        if (h.afterHook !== 'none' && h.afterHook !== 'ok-mutate' && h.onHookError === 'throw-non-error') {
            states.push('callback-throws-non-error')
        }
        return states
    },
    model: modelLifecycle,
    driver: async (h, observe) => {
        const mods = await loadModules(observe)
        if (!mods) return
        const { lifecycle } = mods

        interface TestEvent {
            headers: Headers
            nested: { tag: string }
            context?: { region: string; fn?: () => number }
        }

        const makeEvent = (): TestEvent => {
            const headers = new Headers({ 'x-req': 'v1' })
            const nested = { tag: 'initial' }
            if (h.contextKind === 'absent') return { headers, nested }
            if (h.contextKind === 'cloneable') return { headers, nested, context: { region: 'EU' } }
            return { headers, nested, context: { region: 'EU', fn: () => 42 } }
        }

        const orig = makeEvent()
        const isoOutcome = (() => {
            try {
                const cloned = lifecycle.isolated(orig)
                const hasOwnContext = Object.hasOwn(cloned, 'context')
                const sameContextRef = h.contextKind !== 'absent' && cloned.context === orig.context
                if (cloned.context) cloned.context.region = 'mutated'
                cloned.nested.tag = 'mutated'
                const copiedHeader = cloned.headers.get('x-req')
                cloned.headers.set('x-req', 'mutated')
                return {
                    hasOwnContext,
                    origContextRegionAfterCloneMut: orig.context?.region ?? null,
                    sameContextRef,
                    origTagPreserved: orig.nested.tag,
                    origHeaderPreserved: orig.headers.get('x-req'),
                    clonedHeaderCopied: copiedHeader,
                }
            } catch (error) {
                return { threw: error instanceof Error ? error.constructor.name : typeof error }
            }
        })()
        observe('isolated', isoOutcome)

        const beforeTarget = makeEvent()
        const beforeHookFn: ((event: TestEvent) => void) | undefined =
            h.beforeHook === 'none'
                ? undefined
                : h.beforeHook === 'ok-mutate'
                  ? (ev) => {
                        ev.nested.tag = 'mutated'
                        ev.headers.set('x-req', 'mutated')
                    }
                  : h.beforeHook === 'return-bool'
                    ? () => true
                    : h.beforeHook === 'throw-error'
                      ? () => {
                            throw new Error('plain')
                        }
                      : () => {
                            throw new APIError('FORBIDDEN', { code: 'CUSTOM_DENY', message: 'denied' })
                        }

        try {
            await lifecycle.runBeforeHook(beforeHookFn, beforeTarget)
            observe('before', {
                returned: null,
                origTag: beforeTarget.nested.tag,
                origHeader: beforeTarget.headers.get('x-req'),
            })
        } catch (error) {
            if (error instanceof APIError) {
                const body = error.body as { code?: string; message?: string } | undefined
                observe('before', {
                    threw: 'APIError',
                    statusCode: error.statusCode,
                    ...(body?.code ? { code: body.code } : {}),
                    ...(error.message ? { message: error.message } : {}),
                })
            } else {
                observe('before', { threw: error instanceof Error ? error.constructor.name : typeof error })
            }
        }

        const afterTarget = makeEvent()
        const { logger, errors } = createTestLogger()
        const callbacks: { operation: string; userId: string; hook: string; errorKind: string }[] = []

        const afterHookFn: ((event: TestEvent) => void) | undefined =
            h.afterHook === 'none'
                ? undefined
                : h.afterHook === 'ok-mutate'
                  ? (ev) => {
                        ev.nested.tag = 'mutated'
                        ev.headers.set('x-req', 'mutated')
                    }
                  : h.afterHook === 'return-bool'
                    ? () => false
                    : h.afterHook === 'throw-error'
                      ? () => {
                            throw new Error('after-boom')
                        }
                      : () => {
                            throw 'raw-string'
                        }

        const onHookErrorFn: ((event: ConsentHookErrorEvent) => void) | undefined =
            h.onHookError === 'none'
                ? undefined
                : (ev) => {
                      callbacks.push({
                          operation: ev.operation,
                          userId: ev.userId,
                          hook: ev.hook,
                          errorKind: ev.error instanceof Error ? 'Error' : typeof ev.error,
                      })
                      if (h.onHookError === 'throw-error') throw new Error('callback-boom')
                      if (h.onHookError === 'throw-non-error') throw 'callback-raw'
                  }

        const afterRes = await settled(() =>
            lifecycle.runAfterHook(
                logger,
                afterHookFn,
                afterTarget,
                h.operation,
                'u_lifecycle',
                h.hookName,
                onHookErrorFn,
            ),
        )
        if ('threw' in afterRes) {
            observe('after', afterRes)
        } else {
            observe('after', {
                result: afterRes.returned,
                origTag: afterTarget.nested.tag,
                origHeader: afterTarget.headers.get('x-req'),
            })
        }
        observe(
            'logErrors',
            errors.map((e) => ({ message: e.message, meta: e.args[0] ?? null })),
        )
        observe('callbacks', callbacks)
    },
    check: traceCheck('lifecycle/hooks-and-isolation'),
    calibrations: [
        {
            name: 'before hook non-APIError leaks unshielded or drops CONSENT_HOOK_FAILED',
            law: 'lifecycle/hooks-and-isolation',
            history: { constructed: 'non-cloneable-error-and-callback-error' },
            corrupt: (trace) => replaceAt(trace, 'before', () => ({ threw: 'Error' })),
        },
        {
            name: 'cloneable context shares reference with original event',
            law: 'lifecycle/hooks-and-isolation',
            history: { constructed: 'cloneable-context-bool-hooks' },
            corrupt: (trace) =>
                replaceAt(trace, 'isolated', (cur) => ({
                    ...(cur as Record<string, unknown>),
                    origContextRegionAfterCloneMut: 'mutated',
                })),
        },
    ],
})
