import { hasRequestState, runWithEndpointContext, runWithRequestState } from '@better-auth/core/context'
/*
This oracle owns simultaneous sign-up consent integration in `packages/better-consent/src/signup.ts`
driven through real Better Auth (`auth.handler` HTTP requests, direct `auth.api.signUpEmail` calls where
`ctx.request === undefined`, `createSignupIntegration`, `internalAdapter.createUser`, and ALS `runWithRequestState`).

```ts
consent({
  documents: { terms: { version: '1.0', revision: 't1' } },
  signup: { mode: 'require', paths: ['/sign-up/email'] },
})
```

The laws.
1. `signup/concurrent-consent`: Across all signup modes (`off` | `accept` | `require`), transports
   (`http` | `direct-api`), and consent payloads, invalid/missing consent payloads under `require` (or malformed
   submitted payloads under `accept`) fail in `hooks.before` with 400/409 BEFORE `createUser` runs, creating
   0 users and 0 consent rows with full error code/message/missingDocuments diagnostics. `resolveUserContext`
   receives sanitized bodies (stripped `password` and consent field), `null` user/session, and request headers.
   When a synthetic duplicate-email response fires (`requireEmailVerification: true`), status matches fresh
   signup (200) with zero email enumeration leak and 0 extra consent rows appended. Valid signups persist full
   consent rows atomically in `databaseHooks.user.create.after` via `defineRequestState` even when
   `ctx.request === undefined`, run before/after hooks with exact isolated context/records/status, and never
   roll back persisted consent when `accept.after` throws (reporting through `onHookError`).
2. `signup/boundaries-and-request-state`: `off` mode and omitted config return `{ beforeHook: null,
   createAfterDatabaseHook: undefined }`; omitted `hooks`/`limits`/`field`/`paths` resolve defaults cleanly and
   never match non-signup or undefined paths; DB releases, header-dependent resolvers, `effectiveAt === now`
   exact timestamps, `activeRequired.length === 0` under `require`, non-object bodies, ALS-absent calls
   (`hasRequestState() === false`), same-request second `createUser` calls, and shared-ALS stale state
   clearing via `requestState.set(null)` all behave strictly as specified.

How the oracle knows.
Independent models predict the HTTP/API outcome status, error code, exact error message, `missingDocuments`,
user count, persisted DB consent row columns, custom field resolution context, sanitized `context` input,
before/after/`onHookError` arguments, and request-state isolation invariants against real `betterAuth` +
`memoryAdapter`.

Limits.
Uses fast deterministic password hashing and in-memory Better Auth storage rather than scrypt + SQLite DDL
(which are covered in `test/integration/signup.test.ts`).
*/
import type { DBAdapter } from '@better-auth/core/db/adapter'
import { oracleProperty } from '@tanstack/oracles'
import { betterAuth } from 'better-auth'
import { memoryAdapter } from 'better-auth/adapters/memory'
import { APIError } from 'better-auth/api'
import * as fc from 'fast-check'
import { vi } from 'vitest'
import * as z from 'zod'

import type { ConsentContextInput, ConsentHookErrorEvent } from '../../packages/better-consent/src/types'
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

async function loadSignupModules(observe: Observe) {
    try {
        const [pluginMod, signupMod, schemaMod, serviceMod] = await Promise.all([
            import('../../packages/better-consent/src/index'),
            import('../../packages/better-consent/src/signup'),
            import('../../packages/better-consent/src/schema'),
            import('../../packages/better-consent/src/service'),
        ])
        return { pluginMod, signupMod, schemaMod, serviceMod }
    } catch (error) {
        observe('module load', { threw: errorClass(error) })
        return undefined
    }
}

type LoadedSignupModules = NonNullable<Awaited<ReturnType<typeof loadSignupModules>>>

async function runIsolatedEndpointCase(
    bindDb: ReturnType<typeof createMemoryDb>,
    bindBeforeFn: (input: unknown) => Promise<unknown>,
    bindDbAfter: (user: { id: string; email?: string; phoneNumber?: string }) => Promise<void>,
    consentList: readonly { document: string; version: string }[],
    prepEndpoint: { context: Record<string, unknown>; path: string | undefined },
    dbEndpoint: { context: Record<string, unknown>; path: string | undefined } | null,
): Promise<number> {
    const beforeLen = bindDb.snapshot('consent').length
    await runWithRequestState(new WeakMap(), async () => {
        await runWithEndpointContext(prepEndpoint as unknown as Parameters<typeof runWithEndpointContext>[0], () =>
            bindBeforeFn({
                path: prepEndpoint.path ?? '/sign-up/email',
                headers: new Headers(),
                body: { email: 'iso@example.com', consent: consentList },
                context: { adapter: bindDb.adapter },
            }),
        )
        const userPayload = { id: `u_${beforeLen}`, email: 'iso@example.com' }
        if (dbEndpoint) {
            await runWithEndpointContext(dbEndpoint as unknown as Parameters<typeof runWithEndpointContext>[0], () =>
                bindDbAfter(userPayload),
            )
        } else {
            await bindDbAfter(userPayload)
        }
    })
    return bindDb.snapshot('consent').length - beforeLen
}

async function runSerialSignupStatusCase(
    mods: LoadedSignupModules,
    authOptions: { advanced?: { database?: { generateId?: unknown } | undefined } | undefined } | undefined,
): Promise<{ lastAction: string | null; accepted: boolean } | null> {
    let captured: { lastAction: string | null; accepted: boolean } | null = null
    const sRt = {
        documents: {
            terms: { version: '1.0', required: true, revocable: true },
            privacy: { version: '1.0', required: false, revocable: true },
        },
        hooks: {
            accept: {
                after: (ev: {
                    status: {
                        documents: {
                            document: string
                            lastAction: string | null
                            accepted: boolean
                        }[]
                    }
                }) => {
                    const d = ev.status.documents.find((x) => x.document === 'terms')!
                    captured = { lastAction: d.lastAction, accepted: d.accepted }
                },
            },
        },
    } as unknown as Parameters<typeof mods.schemaMod.buildConsentConfig>[0]
    const sCfg = mods.schemaMod.buildConsentConfig(sRt)
    const sSvc = mods.serviceMod.createConsentService(sRt, sCfg)
    const sInt = mods.signupMod.createSignupIntegration(sRt, sCfg, sSvc, { mode: 'accept' })
    const sDb = createMemoryDb()
    let seq = 0
    const sStubAdapter: DBAdapter = {
        ...sDb.adapter,
        create: async (args) => {
            if (args.model === 'consent') {
                const idx = seq++
                return sDb.adapter.create({
                    ...args,
                    data: {
                        ...args.data,
                        id: idx === 0 ? '9' : '10',
                        document: 'terms',
                        action: idx === 0 ? 'accept' : 'revoke',
                    },
                })
            }
            return sDb.adapter.create(args)
        },
    }
    const { logger: sLogger } = createTestLogger()
    const sBefore = sInt.beforeHook!.handler as unknown as (input: unknown) => Promise<unknown>
    const sAfterDb = sInt.createAfterDatabaseHook!({
        adapter: sStubAdapter,
        logger: sLogger,
        ...(authOptions !== undefined ? { options: authOptions } : {}),
    })
    await runWithRequestState(new WeakMap(), async () => {
        await sBefore({
            path: '/sign-up/email',
            headers: new Headers(),
            body: {
                email: 'ser@example.com',
                consent: [
                    { document: 'terms', version: '1.0' },
                    { document: 'privacy', version: '1.0' },
                ],
            },
            context: { adapter: sStubAdapter },
        })
        await sAfterDb({ id: 'u_ser', email: 'ser@example.com' })
    })
    return captured
}

function parseStoredJson(value: unknown): unknown {
    if (typeof value !== 'string') return value ?? null
    try {
        return JSON.parse(value) as unknown
    } catch {
        return value
    }
}

type SignupMode = 'off' | 'accept' | 'require'
type Transport = 'http' | 'direct-api'
type EmailState = 'fresh' | 'duplicate-synthetic'
type PayloadKind =
    | 'omitted'
    | 'valid'
    | 'valid-wrapper'
    | 'empty-array'
    | 'variant-privacy'
    | 'missing-required'
    | 'bad-version'
    | 'bad-revision'
    | 'bad-revision-type'
    | 'bad-variant'
    | 'non-applicable'
    | 'inactive'
    | 'duplicate-doc'
    | 'unknown-doc'
    | 'invalid-type'
    | 'item-primitive'
    | 'item-bad-doc'
    | 'item-bad-ver'
    | 'invalid-fields'
    | 'batch-too-large'
    | 'max-bytes-exceeded'
    | 'before-hook-reject'
    | 'after-hook-fail'

interface SignupHistory {
    readonly mode: SignupMode
    readonly transport: Transport
    readonly emailState: EmailState
    readonly payload: PayloadKind
    readonly channel: 'web' | 'ios'
    readonly customFieldName: boolean
}

const ALL_PAYLOADS: readonly PayloadKind[] = [
    'omitted',
    'valid',
    'valid-wrapper',
    'empty-array',
    'variant-privacy',
    'missing-required',
    'bad-version',
    'bad-revision',
    'bad-revision-type',
    'bad-variant',
    'non-applicable',
    'inactive',
    'duplicate-doc',
    'unknown-doc',
    'invalid-type',
    'item-primitive',
    'item-bad-doc',
    'item-bad-ver',
    'invalid-fields',
    'batch-too-large',
    'max-bytes-exceeded',
    'before-hook-reject',
    'after-hook-fail',
]

const signupHistoryArb: fc.Arbitrary<SignupHistory> = fc.record({
    mode: fc.constantFrom<SignupMode>('off', 'accept', 'require'),
    transport: fc.constantFrom<Transport>('http', 'direct-api'),
    emailState: fc.constantFrom<EmailState>('fresh', 'duplicate-synthetic'),
    payload: weighted(
        [4, fc.constantFrom<PayloadKind>('valid', 'valid-wrapper', 'variant-privacy', 'omitted')],
        [6, fc.constantFrom<PayloadKind>(...ALL_PAYLOADS)],
    ),
    channel: fc.constantFrom<'web' | 'ios'>('web', 'ios'),
    customFieldName: fc.boolean(),
})

function buildPayloadValue(kind: PayloadKind, channel: string): unknown {
    switch (kind) {
        case 'omitted':
            return undefined
        case 'valid':
        case 'before-hook-reject':
        case 'after-hook-fail':
            return [{ document: 'terms', version: '1.0', revision: 't1', fields: { source: 'signup' } }]
        case 'valid-wrapper':
            return { documents: [{ document: 'terms', version: '1.0', revision: 't1', fields: { source: 'signup' } }] }
        case 'empty-array':
            return []
        case 'variant-privacy':
            return [
                { document: 'terms', version: '1.0', variant: null, revision: 't1', fields: { source: 'signup' } },
                {
                    document: 'privacy',
                    version: '1.0',
                    variant: 'ja',
                    revision: 'priv-ja',
                    fields: { source: 'signup' },
                },
            ]
        case 'missing-required':
            return [
                { document: 'marketing', version: '1.0', variant: null, revision: null, fields: { source: 'signup' } },
            ]
        case 'bad-version':
            return [{ document: 'terms', version: '9.9', revision: 't1', fields: { source: 'signup' } }]
        case 'bad-variant':
            return [
                { document: 'terms', version: '1.0', variant: ['en'], revision: 't1', fields: { source: 'signup' } },
            ]
        case 'bad-revision':
            return [{ document: 'terms', version: '1.0', revision: 'wrong', fields: { source: 'signup' } }]
        case 'bad-revision-type':
            return [
                {
                    document: channel === 'ios' ? 'terms' : 'marketing',
                    version: '1.0',
                    revision: 123,
                    fields: { source: 'signup' },
                },
            ]
        case 'non-applicable':
            return [
                { document: 'terms', version: '1.0', revision: 't1', fields: { source: 'signup' } },
                { document: 'iosOnly', version: '1.0', fields: { source: 'signup' } },
            ]
        case 'inactive':
            return [
                { document: 'terms', version: '1.0', revision: 't1', fields: { source: 'signup' } },
                { document: 'upcoming', version: '1.0', fields: { source: 'signup' } },
            ]
        case 'duplicate-doc':
            return [
                { document: 'terms', version: '1.0', revision: 't1', fields: { source: 'signup' } },
                { document: 'terms', version: '1.0', revision: 't1', fields: { source: 'signup' } },
            ]
        case 'unknown-doc':
            return [
                { document: 'terms', version: '1.0', revision: 't1', fields: { source: 'signup' } },
                { document: 'ghost', version: '1.0', fields: { source: 'signup' } },
            ]
        case 'invalid-type':
            return channel === 'ios'
                ? {
                      documents: [{ document: 'terms', version: '1.0', revision: 't1', fields: { source: 'signup' } }],
                      extra: 1,
                  }
                : { bad: channel }
        case 'item-primitive':
            return [123]
        case 'item-bad-doc':
            return [{ document: 123, version: '1.0' }]
        case 'item-bad-ver':
            return [{ document: 'terms', version: 123 }]
        case 'invalid-fields':
            return [{ document: 'terms', version: '1.0', revision: 't1', fields: { source: 'not-allowed' } }]
        case 'batch-too-large':
            return [
                { document: 'terms', version: '1.0', revision: 't1', fields: { source: 'signup' } },
                { document: 'marketing', version: '1.0', fields: { source: 'signup' } },
                {
                    document: 'privacy',
                    version: '1.0',
                    variant: 'ja',
                    revision: 'priv-ja',
                    fields: { source: 'signup' },
                },
            ]
        case 'max-bytes-exceeded':
            return [
                {
                    document: 'terms',
                    version: '1.0',
                    revision: 't1',
                    fields: { source: 'signup', bigNote: 'x'.repeat(300) },
                },
            ]
        default: {
            const impossible: never = kind
            throw new Error(`Unhandled payload: ${String(impossible)}`)
        }
    }
}

interface ExpectedDocItem {
    readonly document: string
    readonly version: string
    readonly variant: string | null
    readonly revision: string | null
}

function predictOutcome(h: SignupHistory): {
    status: number
    code: string | null
    message: string | null
    missingDocuments: string[] | null
    plannedDocs: ExpectedDocItem[]
    beforeHookRuns: boolean
} {
    if (h.mode === 'off') {
        return {
            status: 200,
            code: null,
            message: null,
            missingDocuments: null,
            plannedDocs: [],
            beforeHookRuns: false,
        }
    }
    if (h.payload === 'omitted') {
        if (h.mode === 'require') {
            return {
                status: 400,
                code: 'CONSENT_REQUIRED',
                message: 'Consent required for: terms',
                missingDocuments: ['terms'],
                plannedDocs: [],
                beforeHookRuns: false,
            }
        }
        return {
            status: 200,
            code: null,
            message: null,
            missingDocuments: null,
            plannedDocs: [],
            beforeHookRuns: false,
        }
    }
    switch (h.payload) {
        case 'invalid-type':
            return {
                status: 400,
                code: 'CONSENT_INVALID_BATCH',
                message: 'Signup consent payload must be an array of consent items',
                missingDocuments: null,
                plannedDocs: [],
                beforeHookRuns: false,
            }
        case 'batch-too-large':
            return {
                status: 400,
                code: 'CONSENT_INVALID_BATCH',
                message: 'Signup consent batch cannot exceed 2 documents',
                missingDocuments: null,
                plannedDocs: [],
                beforeHookRuns: false,
            }
        case 'item-primitive':
        case 'item-bad-doc':
        case 'item-bad-ver':
            return {
                status: 400,
                code: 'CONSENT_INVALID_BATCH',
                message: 'Each signup consent item must specify document and version',
                missingDocuments: null,
                plannedDocs: [],
                beforeHookRuns: false,
            }
        case 'unknown-doc':
            return {
                status: 400,
                code: 'CONSENT_UNKNOWN_DOCUMENT',
                message: 'Unknown consent document: ghost',
                missingDocuments: null,
                plannedDocs: [],
                beforeHookRuns: false,
            }
        case 'duplicate-doc':
            return {
                status: 400,
                code: 'CONSENT_DUPLICATE_DOCUMENT',
                message: 'Duplicate consent document in signup batch: terms',
                missingDocuments: null,
                plannedDocs: [],
                beforeHookRuns: false,
            }
        case 'non-applicable':
            return h.channel === 'web'
                ? {
                      status: 400,
                      code: 'CONSENT_NOT_APPLICABLE',
                      message: 'Document "iosOnly" is not applicable to this user context',
                      missingDocuments: null,
                      plannedDocs: [],
                      beforeHookRuns: false,
                  }
                : {
                      status: 200,
                      code: null,
                      message: null,
                      missingDocuments: null,
                      plannedDocs: [
                          { document: 'terms', version: '1.0', variant: null, revision: 't1' },
                          { document: 'iosOnly', version: '1.0', variant: null, revision: null },
                      ],
                      beforeHookRuns: true,
                  }
        case 'inactive':
            return {
                status: 409,
                code: 'CONSENT_NOT_ACTIVE',
                message: 'Document "upcoming" is not yet effective',
                missingDocuments: null,
                plannedDocs: [],
                beforeHookRuns: false,
            }
        case 'bad-version':
            return {
                status: 409,
                code: 'CONSENT_VERSION_MISMATCH',
                message: 'Expected version "1.0" for document "terms"',
                missingDocuments: null,
                plannedDocs: [],
                beforeHookRuns: false,
            }
        case 'bad-variant':
            return {
                status: 400,
                code: 'CONSENT_INVALID_VARIANT',
                message: 'Invalid consent variant for document "terms"',
                missingDocuments: null,
                plannedDocs: [],
                beforeHookRuns: false,
            }
        case 'bad-revision':
            return {
                status: 409,
                code: 'CONSENT_REVISION_MISMATCH',
                message: 'Revision mismatch for document "terms"',
                missingDocuments: null,
                plannedDocs: [],
                beforeHookRuns: false,
            }
        case 'bad-revision-type': {
            const docId = h.channel === 'ios' ? 'terms' : 'marketing'
            return {
                status: 400,
                code: 'CONSENT_INVALID_REVISION',
                message: `Invalid consent revision for document "${docId}"`,
                missingDocuments: null,
                plannedDocs: [],
                beforeHookRuns: false,
            }
        }
        case 'invalid-fields':
        case 'max-bytes-exceeded':
            return {
                status: 400,
                code: 'CONSENT_INVALID_FIELDS',
                message: null,
                missingDocuments: null,
                plannedDocs: [],
                beforeHookRuns: false,
            }
        case 'empty-array':
            if (h.mode === 'require') {
                return {
                    status: 400,
                    code: 'CONSENT_REQUIRED',
                    message: 'Consent required for: terms',
                    missingDocuments: ['terms'],
                    plannedDocs: [],
                    beforeHookRuns: false,
                }
            }
            return {
                status: 200,
                code: null,
                message: null,
                missingDocuments: null,
                plannedDocs: [],
                beforeHookRuns: false,
            }
        case 'missing-required':
            if (h.mode === 'require') {
                return {
                    status: 400,
                    code: 'CONSENT_REQUIRED',
                    message: 'Consent required for: terms',
                    missingDocuments: ['terms'],
                    plannedDocs: [],
                    beforeHookRuns: false,
                }
            }
            return {
                status: 200,
                code: null,
                message: null,
                missingDocuments: null,
                plannedDocs: [{ document: 'marketing', version: '1.0', variant: null, revision: null }],
                beforeHookRuns: true,
            }
        case 'before-hook-reject':
            return {
                status: 400,
                code: 'BEFORE_ABORT',
                message: 'aborted',
                missingDocuments: null,
                plannedDocs: [],
                beforeHookRuns: true,
            }
        case 'variant-privacy':
            return {
                status: 200,
                code: null,
                message: null,
                missingDocuments: null,
                plannedDocs: [
                    { document: 'terms', version: '1.0', variant: null, revision: 't1' },
                    { document: 'privacy', version: '1.0', variant: 'ja', revision: 'priv-ja' },
                ],
                beforeHookRuns: true,
            }
        case 'valid':
        case 'valid-wrapper':
        case 'after-hook-fail':
            return {
                status: 200,
                code: null,
                message: null,
                missingDocuments: null,
                plannedDocs: [{ document: 'terms', version: '1.0', variant: null, revision: 't1' }],
                beforeHookRuns: true,
            }
        default: {
            const impossible: never = h.payload
            throw new Error(`Unhandled outcome payload: ${String(impossible)}`)
        }
    }
}

function modelSignup(h: SignupHistory): readonly Entry[] {
    const predicted = predictOutcome(h)
    const initialUsers = h.emailState === 'duplicate-synthetic' ? 1 : 0
    const userCreated = h.emailState === 'fresh' && predicted.status === 200
    const finalUsers = userCreated ? 1 : initialUsers
    const createdConsents = userCreated ? predicted.plannedDocs : []
    const afterHookRuns = userCreated && predicted.plannedDocs.length > 0
    const termsAccepted = createdConsents.some((item) => item.document === 'terms')

    return [
        [
            'signup',
            {
                status: predicted.status,
                code: predicted.code,
                messageMatch:
                    predicted.message !== null ? predicted.message : predicted.code === null ? null : 'non-empty',
                missingDocuments: predicted.missingDocuments,
                userCount: finalUsers,
                consentCount: createdConsents.length,
                ctxChecked:
                    h.mode !== 'off'
                        ? {
                              userIsNull: true,
                              sessionIsNull: true,
                              xChannel: h.channel,
                              bodyChannel: h.channel,
                              strippedPassword: true,
                              strippedConsent: true,
                          }
                        : null,
                rows: createdConsents.map((item) => ({
                    userIdMatchesCreated: true,
                    document: item.document,
                    version: item.version,
                    action: 'accept',
                    variant: item.variant,
                    revision: item.revision,
                    createdAtIsDate: true,
                    source: 'signup',
                    resolvedChannel: h.channel,
                    auditMeta: {
                        doc: item.document,
                        ver: item.version,
                        act: 'accept',
                        var: item.variant,
                        rev: item.revision,
                        uid: '',
                        sesNull: true,
                        hdr: h.channel,
                        ch: h.channel,
                    },
                })),
                beforeHook: predicted.beforeHookRuns
                    ? {
                          operation: 'accept',
                          userId: '',
                          sessionNull: true,
                          xChannel: h.channel,
                          ctxChannel: h.channel,
                          items:
                              h.payload === 'before-hook-reject'
                                  ? [
                                        {
                                            document: 'terms',
                                            version: '1.0',
                                            action: 'accept',
                                            variant: null,
                                            revision: 't1',
                                            source: 'signup',
                                        },
                                    ]
                                  : predicted.plannedDocs.map((item) => ({
                                        document: item.document,
                                        version: item.version,
                                        action: 'accept',
                                        variant: item.variant,
                                        revision: item.revision,
                                        source: 'signup',
                                    })),
                      }
                    : null,
                afterHook: afterHookRuns
                    ? {
                          operation: 'accept',
                          userIdMatchesCreated: true,
                          sessionNull: true,
                          xChannel: h.channel,
                          ctxChannel: h.channel,
                          output: 'ok',
                          records: createdConsents.map((item) => ({
                              idPresent: true,
                              userIdMatchesCreated: true,
                              document: item.document,
                              version: item.version,
                              action: 'accept',
                              variant: item.variant,
                              revision: item.revision,
                              presentedSource: 'SIGNUP',
                              resolvedChannel: h.channel,
                              createdAtIsDate: true,
                          })),
                          statusHasPending: !termsAccepted,
                          statusEnforcedCount: termsAccepted ? 0 : 1,
                          statusAcceptedDocs: createdConsents.map((item) => item.document),
                      }
                    : null,
                hookError:
                    afterHookRuns && h.payload === 'after-hook-fail'
                        ? {
                              operation: 'accept',
                              userIdMatchesCreated: true,
                              hook: 'accept.after',
                              message: 'after hook failed',
                          }
                        : null,
            },
        ],
    ]
}

const SIGNUP_STATES = [
    'require-valid-http',
    'require-valid-direct-api',
    'require-omitted-rejected',
    'synthetic-duplicate-zero-consent',
    'accept-mode-omitted-allowed',
    'off-mode-ignores-consent',
    'bad-revision-before-create-user',
    'after-hook-non-rollback',
    'empty-array-accept',
    'variant-privacy-batch',
    'invalid-items-and-batch',
    'bad-variant-and-revision-type',
    'max-bytes-exceeded',
    'before-hook-reject',
    'non-applicable-rejected',
    'invalid-wrapper-extra-key',
    'invalid-single-key-object',
] as const

oracleProperty<SignupHistory, readonly Entry[]>({
    id: 'signup/concurrent-consent',
    owns: ['packages/better-consent/src/signup.ts'],
    law: {
        statement:
            'For every signup mode, HTTP vs direct server API transport, fresh vs synthetic duplicate email, and consent payload, signup validation prevents orphan user creation on invalid consent, leaves duplicate synthetic responses free of email enumeration and extra consent rows, resolves custom fields via defineRequestState even when ctx.request is undefined, forwards exact hook payloads, and never rolls back persisted consent when after-hooks throw.',
        authority: 'Spec §5.2 defineRequestState signup integration & AGENTS.md syntheticUser / append-only rules.',
        limits: 'Password verification and database constraints use fast in-memory fixtures.',
    },
    histories: {
        arbitrary: signupHistoryArb,
        runs: 150,
        fixedSeeds: SEEDS,
        states: SIGNUP_STATES,
        constructed: [
            {
                name: 'require-valid-http',
                enters: ['require-valid-http'],
                build: () => ({
                    mode: 'require',
                    transport: 'http',
                    emailState: 'fresh',
                    payload: 'valid',
                    channel: 'web',
                    customFieldName: false,
                }),
            },
            {
                name: 'require-valid-direct-api',
                enters: ['require-valid-direct-api'],
                build: () => ({
                    mode: 'require',
                    transport: 'direct-api',
                    emailState: 'fresh',
                    payload: 'valid-wrapper',
                    channel: 'ios',
                    customFieldName: true,
                }),
            },
            {
                name: 'require-omitted-rejected',
                enters: ['require-omitted-rejected'],
                build: () => ({
                    mode: 'require',
                    transport: 'http',
                    emailState: 'fresh',
                    payload: 'omitted',
                    channel: 'web',
                    customFieldName: false,
                }),
            },
            {
                name: 'synthetic-duplicate-zero-consent',
                enters: ['synthetic-duplicate-zero-consent'],
                build: () => ({
                    mode: 'require',
                    transport: 'http',
                    emailState: 'duplicate-synthetic',
                    payload: 'valid',
                    channel: 'web',
                    customFieldName: false,
                }),
            },
            {
                name: 'accept-mode-omitted-allowed',
                enters: ['accept-mode-omitted-allowed'],
                build: () => ({
                    mode: 'accept',
                    transport: 'direct-api',
                    emailState: 'fresh',
                    payload: 'omitted',
                    channel: 'web',
                    customFieldName: true,
                }),
            },
            {
                name: 'off-mode-ignores-consent',
                enters: ['off-mode-ignores-consent'],
                build: () => ({
                    mode: 'off',
                    transport: 'http',
                    emailState: 'fresh',
                    payload: 'bad-revision',
                    channel: 'web',
                    customFieldName: false,
                }),
            },
            {
                name: 'bad-revision-before-create-user',
                enters: ['bad-revision-before-create-user'],
                build: () => ({
                    mode: 'accept',
                    transport: 'http',
                    emailState: 'fresh',
                    payload: 'bad-revision',
                    channel: 'web',
                    customFieldName: false,
                }),
            },
            {
                name: 'after-hook-non-rollback',
                enters: ['after-hook-non-rollback'],
                build: () => ({
                    mode: 'require',
                    transport: 'direct-api',
                    emailState: 'fresh',
                    payload: 'after-hook-fail',
                    channel: 'ios',
                    customFieldName: false,
                }),
            },
            {
                name: 'empty-array-accept',
                enters: ['empty-array-accept'],
                build: () => ({
                    mode: 'accept',
                    transport: 'direct-api',
                    emailState: 'fresh',
                    payload: 'empty-array',
                    channel: 'web',
                    customFieldName: false,
                }),
            },
            {
                name: 'variant-privacy-batch',
                enters: ['variant-privacy-batch'],
                build: () => ({
                    mode: 'require',
                    transport: 'http',
                    emailState: 'fresh',
                    payload: 'variant-privacy',
                    channel: 'ios',
                    customFieldName: true,
                }),
            },
            {
                name: 'invalid-items-and-batch',
                enters: ['invalid-items-and-batch'],
                build: () => ({
                    mode: 'require',
                    transport: 'http',
                    emailState: 'fresh',
                    payload: 'batch-too-large',
                    channel: 'web',
                    customFieldName: false,
                }),
            },
            {
                name: 'item-primitive-batch',
                enters: ['invalid-items-and-batch'],
                build: () => ({
                    mode: 'accept',
                    transport: 'direct-api',
                    emailState: 'fresh',
                    payload: 'item-primitive',
                    channel: 'web',
                    customFieldName: false,
                }),
            },
            {
                name: 'item-bad-doc-batch',
                enters: ['invalid-items-and-batch'],
                build: () => ({
                    mode: 'accept',
                    transport: 'direct-api',
                    emailState: 'fresh',
                    payload: 'item-bad-doc',
                    channel: 'web',
                    customFieldName: false,
                }),
            },
            {
                name: 'item-bad-ver-batch',
                enters: ['invalid-items-and-batch'],
                build: () => ({
                    mode: 'accept',
                    transport: 'direct-api',
                    emailState: 'fresh',
                    payload: 'item-bad-ver',
                    channel: 'web',
                    customFieldName: false,
                }),
            },
            {
                name: 'bad-variant-case',
                enters: ['bad-variant-and-revision-type'],
                build: () => ({
                    mode: 'accept',
                    transport: 'direct-api',
                    emailState: 'fresh',
                    payload: 'bad-variant',
                    channel: 'web',
                    customFieldName: false,
                }),
            },
            {
                name: 'bad-revision-type-case',
                enters: ['bad-variant-and-revision-type'],
                build: () => ({
                    mode: 'accept',
                    transport: 'direct-api',
                    emailState: 'fresh',
                    payload: 'bad-revision-type',
                    channel: 'web',
                    customFieldName: false,
                }),
            },
            {
                name: 'bad-revision-type-hashed-case',
                enters: ['bad-variant-and-revision-type'],
                build: () => ({
                    mode: 'accept',
                    transport: 'direct-api',
                    emailState: 'fresh',
                    payload: 'bad-revision-type',
                    channel: 'ios',
                    customFieldName: false,
                }),
            },
            {
                name: 'max-bytes-exceeded-case',
                enters: ['max-bytes-exceeded'],
                build: () => ({
                    mode: 'require',
                    transport: 'http',
                    emailState: 'fresh',
                    payload: 'max-bytes-exceeded',
                    channel: 'web',
                    customFieldName: false,
                }),
            },
            {
                name: 'before-hook-reject-case',
                enters: ['before-hook-reject'],
                build: () => ({
                    mode: 'require',
                    transport: 'http',
                    emailState: 'fresh',
                    payload: 'before-hook-reject',
                    channel: 'ios',
                    customFieldName: false,
                }),
            },
            {
                name: 'non-applicable-rejected-case',
                enters: ['non-applicable-rejected'],
                build: () => ({
                    mode: 'accept',
                    transport: 'direct-api',
                    emailState: 'fresh',
                    payload: 'non-applicable',
                    channel: 'web',
                    customFieldName: false,
                }),
            },
            {
                name: 'invalid-wrapper-extra-key-case',
                enters: ['invalid-wrapper-extra-key'],
                build: () => ({
                    mode: 'accept',
                    transport: 'direct-api',
                    emailState: 'fresh',
                    payload: 'invalid-type',
                    channel: 'ios',
                    customFieldName: false,
                }),
            },
            {
                name: 'invalid-single-key-object-case',
                enters: ['invalid-single-key-object'],
                build: () => ({
                    mode: 'accept',
                    transport: 'direct-api',
                    emailState: 'fresh',
                    payload: 'invalid-type',
                    channel: 'web',
                    customFieldName: false,
                }),
            },
        ],
    },
    reached: (h) => {
        const states: string[] = []
        if (h.mode === 'require' && h.transport === 'http' && h.emailState === 'fresh' && h.payload === 'valid') {
            states.push('require-valid-http')
        }
        if (
            h.mode === 'require' &&
            h.transport === 'direct-api' &&
            h.emailState === 'fresh' &&
            (h.payload === 'valid' || h.payload === 'valid-wrapper')
        ) {
            states.push('require-valid-direct-api')
        }
        if (h.mode === 'require' && h.payload === 'omitted') states.push('require-omitted-rejected')
        if (
            h.mode === 'require' &&
            h.emailState === 'duplicate-synthetic' &&
            (h.payload === 'valid' || h.payload === 'valid-wrapper')
        ) {
            states.push('synthetic-duplicate-zero-consent')
        }
        if (h.mode === 'accept' && h.payload === 'omitted') states.push('accept-mode-omitted-allowed')
        if (h.mode === 'off') states.push('off-mode-ignores-consent')
        if (h.mode !== 'off' && h.payload === 'bad-revision') states.push('bad-revision-before-create-user')
        if (h.mode !== 'off' && h.emailState === 'fresh' && h.payload === 'after-hook-fail') {
            states.push('after-hook-non-rollback')
        }
        if (h.mode === 'accept' && h.payload === 'empty-array') states.push('empty-array-accept')
        if (h.mode !== 'off' && h.payload === 'variant-privacy') states.push('variant-privacy-batch')
        if (
            h.mode !== 'off' &&
            (h.payload === 'batch-too-large' ||
                h.payload === 'item-primitive' ||
                h.payload === 'item-bad-doc' ||
                h.payload === 'item-bad-ver')
        ) {
            states.push('invalid-items-and-batch')
        }
        if (h.mode !== 'off' && (h.payload === 'bad-variant' || h.payload === 'bad-revision-type')) {
            states.push('bad-variant-and-revision-type')
        }
        if (h.mode !== 'off' && h.payload === 'max-bytes-exceeded') states.push('max-bytes-exceeded')
        if (h.mode !== 'off' && h.payload === 'before-hook-reject') states.push('before-hook-reject')
        if (h.mode !== 'off' && h.payload === 'non-applicable' && h.channel === 'web') {
            states.push('non-applicable-rejected')
        }
        if (h.mode !== 'off' && h.payload === 'invalid-type' && h.channel === 'ios') {
            states.push('invalid-wrapper-extra-key')
        }
        if (h.mode !== 'off' && h.payload === 'invalid-type' && h.channel === 'web') {
            states.push('invalid-single-key-object')
        }
        return states
    },
    model: modelSignup,
    driver: async (h, observe) => {
        const mods = await loadSignupModules(observe)
        if (!mods) return

        const tables: Record<string, unknown[]> = {
            user:
                h.emailState === 'duplicate-synthetic'
                    ? [
                          {
                              id: 'existing_u1',
                              email: 'alice@example.com',
                              name: 'Existing Alice',
                              emailVerified: false,
                              createdAt: new Date('2026-01-01T00:00:00.000Z'),
                              updatedAt: new Date('2026-01-01T00:00:00.000Z'),
                          },
                      ]
                    : [],
            session: [],
            account: [],
            verification: [],
            consent: [],
        }

        const fieldName = h.customFieldName ? 'agreedPolicies' : 'consent'
        const futureDate = new Date('2099-01-01T00:00:00.000Z')
        let ctxChecked: Record<string, unknown> | null = null
        let capturedBeforeHook: Record<string, unknown> | null = null
        let capturedAfterHook: Record<string, unknown> | null = null
        let capturedHookError: Record<string, unknown> | null = null

        try {
            const auth = betterAuth({
                database: memoryAdapter(tables),
                baseURL: 'http://localhost:3000',
                secret: 'oracle-signup-secret-more-than-thirty-two-chars',
                logger: { disabled: true },
                emailAndPassword: {
                    enabled: true,
                    requireEmailVerification: true,
                    password: {
                        hash: async (password) => `plain:${password}`,
                        verify: async ({ hash, password }) => hash === `plain:${password}`,
                    },
                },
                advanced: { disableOriginCheck: false, disableCSRFCheck: false },
                plugins: [
                    mods.pluginMod.consent({
                        context: ({ user, session, body, headers }: ConsentContextInput) => {
                            const ch =
                                typeof body?.channel === 'string' ? body.channel : (headers.get('x-channel') ?? 'web')
                            ctxChecked = {
                                userIsNull: user === null,
                                sessionIsNull: session === null,
                                xChannel: headers.get('x-channel'),
                                bodyChannel: body?.channel ?? null,
                                strippedPassword: body ? !Object.hasOwn(body, 'password') : false,
                                strippedConsent: body ? !Object.hasOwn(body, fieldName) : false,
                            }
                            return { channel: ch }
                        },
                        documents: {
                            terms: { version: '1.0', revision: 't1' },
                            marketing: { version: '1.0', required: false, revocable: true },
                            privacy: {
                                version: '1.0',
                                required: false,
                                revocable: true,
                                revisions: { ja: 'priv-ja', en: 'priv-en' },
                            },
                            iosOnly: {
                                version: '1.0',
                                required: false,
                                revocable: true,
                                when: (ctx) => ctx.channel === 'ios',
                            },
                            upcoming: { version: '1.0', required: false, revocable: true, effectiveAt: futureDate },
                        },
                        fields: {
                            source: {
                                type: 'string',
                                validator: {
                                    input: z.enum(['signup']),
                                    output: z.string().transform((v) => v.toUpperCase()),
                                },
                            },
                            bigNote: { type: 'string', required: false },
                            resolvedChannel: {
                                type: 'string',
                                input: false,
                                resolve: ({ context }) => context.channel,
                            },
                            auditMeta: {
                                type: 'json',
                                input: false,
                                resolve: (fCtx) => ({
                                    doc: fCtx.document,
                                    ver: fCtx.version,
                                    act: fCtx.action,
                                    var: fCtx.variant,
                                    rev: fCtx.revision,
                                    uid: Object.hasOwn(fCtx, 'userId') ? fCtx.userId : 'MISSING',
                                    sesNull: Object.hasOwn(fCtx, 'session') && fCtx.session === null,
                                    hdr: fCtx.headers.get('x-channel'),
                                    ch: fCtx.context.channel,
                                }),
                            },
                        },
                        limits: { maxBytes: 256, maxBatch: 2 },
                        signup: {
                            mode: h.mode,
                            field: fieldName,
                        },
                        hooks: {
                            accept: {
                                before: (ev) => {
                                    capturedBeforeHook = {
                                        operation: Object.hasOwn(ev, 'operation') ? ev.operation : null,
                                        userId: Object.hasOwn(ev, 'userId') ? ev.userId : 'MISSING',
                                        sessionNull: Object.hasOwn(ev, 'session') && ev.session === null,
                                        xChannel: ev.headers.get('x-channel'),
                                        ctxChannel: ev.context.channel,
                                        items: ev.items.map((it) => ({
                                            document: Object.hasOwn(it, 'document') ? it.document : null,
                                            version: Object.hasOwn(it, 'version') ? it.version : null,
                                            action: Object.hasOwn(it, 'action') ? it.action : null,
                                            variant: Object.hasOwn(it, 'variant') ? it.variant : 'MISSING',
                                            revision: Object.hasOwn(it, 'revision') ? it.revision : 'MISSING',
                                            source: Object.hasOwn(it, 'fields') ? it.fields.source : 'MISSING',
                                        })),
                                    }
                                    if (h.payload === 'before-hook-reject') {
                                        throw new APIError('BAD_REQUEST', { code: 'BEFORE_ABORT', message: 'aborted' })
                                    }
                                },
                                after: (ev) => {
                                    const newUser = (tables.user as { id: string }[]).find(
                                        (u) => u.id !== 'existing_u1',
                                    )
                                    capturedAfterHook = {
                                        operation: Object.hasOwn(ev, 'operation') ? ev.operation : null,
                                        userIdMatchesCreated:
                                            Boolean(newUser) &&
                                            Object.hasOwn(ev, 'userId') &&
                                            ev.userId === newUser?.id,
                                        sessionNull: Object.hasOwn(ev, 'session') && ev.session === null,
                                        xChannel: ev.headers.get('x-channel'),
                                        ctxChannel: ev.context.channel,
                                        output: ev.output,
                                        records: Array.isArray(ev.records)
                                            ? ev.records.map((rec) => ({
                                                  idPresent: typeof rec.id === 'string' && rec.id.length > 0,
                                                  userIdMatchesCreated: Boolean(newUser) && rec.userId === newUser?.id,
                                                  document: rec.document,
                                                  version: rec.version,
                                                  action: rec.action,
                                                  variant: rec.variant,
                                                  revision: rec.revision,
                                                  presentedSource: rec.source,
                                                  resolvedChannel: rec.resolvedChannel,
                                                  createdAtIsDate: rec.createdAt instanceof Date,
                                              }))
                                            : null,
                                        statusHasPending: ev.status?.hasPendingConsent ?? null,
                                        statusEnforcedCount: ev.status?.enforcedDocuments.length ?? null,
                                        statusAcceptedDocs: ev.status?.documents
                                            .filter((d) => d.accepted)
                                            .map((d) => d.document),
                                    }
                                    if (h.payload === 'after-hook-fail') {
                                        throw new Error('after hook failed')
                                    }
                                },
                            },
                        },
                        onHookError: (ev: ConsentHookErrorEvent) => {
                            const newUser = (tables.user as { id: string }[]).find((u) => u.id !== 'existing_u1')
                            capturedHookError = {
                                operation: ev.operation,
                                userIdMatchesCreated: Boolean(newUser) && ev.userId === newUser?.id,
                                hook: ev.hook,
                                message: ev.error instanceof Error ? ev.error.message : String(ev.error),
                            }
                        },
                    }),
                ],
            })

            const consentValue = buildPayloadValue(h.payload, h.channel)
            const useUndefinedProp =
                h.mode !== 'off' && h.transport === 'direct-api' && h.payload === 'omitted' && h.customFieldName
            const bodyPayload: Record<string, unknown> = {
                name: 'Alice',
                email: 'alice@example.com',
                password: 'password1234',
                channel: h.channel,
                ...(consentValue !== undefined
                    ? { [fieldName]: consentValue }
                    : useUndefinedProp
                      ? { [fieldName]: undefined }
                      : {}),
            }

            let status = 200
            let code: string | null = null
            let rawMessage: string | null = null
            let missingDocuments: string[] | null = null

            if (h.transport === 'http') {
                const response = await auth.handler(
                    new Request('http://localhost:3000/api/auth/sign-up/email', {
                        method: 'POST',
                        headers: {
                            origin: 'http://localhost:3000',
                            'content-type': 'application/json',
                            'x-channel': h.channel,
                        },
                        body: JSON.stringify(bodyPayload),
                    }),
                )
                status = response.status
                if (!response.ok) {
                    const rawText = await response.text()
                    try {
                        const json = JSON.parse(rawText) as {
                            code?: unknown
                            message?: unknown
                            missingDocuments?: unknown
                        }
                        code = typeof json.code === 'string' ? json.code : null
                        rawMessage = typeof json.message === 'string' ? json.message : null
                        missingDocuments = Array.isArray(json.missingDocuments)
                            ? json.missingDocuments.filter((d): d is string => typeof d === 'string')
                            : null
                    } catch {
                        observe('signup', { status, invalidJsonBody: rawText.slice(0, 80) })
                        return
                    }
                }
            } else {
                try {
                    await auth.api.signUpEmail({
                        headers: new Headers({ 'x-channel': h.channel }),
                        body: bodyPayload as unknown as NonNullable<Parameters<typeof auth.api.signUpEmail>[0]>['body'],
                    })
                } catch (error) {
                    if (error instanceof APIError) {
                        status = error.statusCode
                        const errBody = error.body as
                            | {
                                  code?: unknown
                                  message?: unknown
                                  missingDocuments?: unknown
                              }
                            | undefined
                        code = typeof errBody?.code === 'string' ? errBody.code : null
                        rawMessage = typeof errBody?.message === 'string' ? errBody.message : null
                        missingDocuments = Array.isArray(errBody?.missingDocuments)
                            ? errBody.missingDocuments.filter((d): d is string => typeof d === 'string')
                            : null
                    } else {
                        observe('signup', { unexpectedError: errorClass(error) })
                        return
                    }
                }
            }

            const newUser = (tables.user as { id: string }[]).find((u) => u.id !== 'existing_u1')
            const consents = tables.consent as {
                userId?: unknown
                document?: unknown
                version?: unknown
                action?: unknown
                variant?: unknown
                revision?: unknown
                createdAt?: unknown
                source?: unknown
                resolvedChannel?: unknown
                auditMeta?: unknown
            }[]
            const rows = consents.map((r) => ({
                userIdMatchesCreated: Boolean(newUser) && r.userId === newUser?.id,
                document: r.document ?? null,
                version: r.version ?? null,
                action: r.action ?? null,
                variant: r.variant ?? null,
                revision: r.revision ?? null,
                createdAtIsDate: r.createdAt instanceof Date,
                source: r.source ?? null,
                resolvedChannel: r.resolvedChannel ?? null,
                auditMeta: parseStoredJson(r.auditMeta),
            }))

            const messageMatch =
                code === null
                    ? null
                    : code === 'CONSENT_INVALID_FIELDS'
                      ? rawMessage && rawMessage.length > 0
                          ? 'non-empty'
                          : 'empty'
                      : rawMessage

            observe('signup', {
                status,
                code,
                messageMatch,
                missingDocuments,
                userCount: tables.user!.length,
                consentCount: consents.length,
                ctxChecked: h.mode !== 'off' ? ctxChecked : null,
                rows,
                beforeHook: capturedBeforeHook,
                afterHook: capturedAfterHook,
                hookError: capturedHookError,
            })
        } catch (error) {
            observe('signup', { unexpectedError: errorClass(error) })
        }
    },
    check: traceCheck('signup/concurrent-consent'),
    calibrations: [
        {
            name: 'orphan user created on bad revision',
            law: 'signup/concurrent-consent',
            history: { constructed: 'bad-revision-before-create-user' },
            corrupt: (trace) =>
                replaceAt(trace, 'signup', (v) => ({ ...(v as Record<string, unknown>), userCount: 1 })),
        },
        {
            name: 'duplicate email leaks consent write',
            law: 'signup/concurrent-consent',
            history: { constructed: 'synthetic-duplicate-zero-consent' },
            corrupt: (trace) =>
                replaceAt(trace, 'signup', (v) => ({ ...(v as Record<string, unknown>), consentCount: 1 })),
        },
    ],
})

type SignupConfigKind = 'omitted' | 'off' | 'empty-object' | 'require-default'

type SignupBoundaryHistory =
    | {
          readonly op: 'config-surface'
          readonly signupConfigKind: SignupConfigKind
          readonly hasActiveRequired: boolean
          readonly submitConsent: boolean
          readonly checkUnrelatedRoute: boolean
      }
    | {
          readonly op: 'release-boundary'
          readonly atExactBoundary: boolean
          readonly useSerialIds: boolean
          readonly dynHeaderVer: '1.0' | '2.5'
          readonly includeDynHeader: boolean
          readonly attemptOmitFirst: boolean
          readonly runNullBodyAccept: boolean
      }
    | {
          readonly op: 'als-isolation'
          readonly runOutsideCreate: boolean
          readonly runNestedInAfter: boolean
          readonly runSharedAlsDupThenOmit: boolean
          readonly runOutsideHookInvoke: boolean
      }

const BOUNDARY_STATES = [
    'signup-disabled-surface',
    'require-missing-consent',
    'require-zero-active',
    'release-exact-effective-at',
    'null-body-accept',
    'als-isolation-verified',
] as const

type BoundaryState = (typeof BOUNDARY_STATES)[number]

function reachSignupBoundary(h: SignupBoundaryHistory): readonly BoundaryState[] {
    if (h.op === 'config-surface') {
        if (h.signupConfigKind !== 'require-default') return ['signup-disabled-surface']
        if (!h.hasActiveRequired && !h.submitConsent) return ['require-zero-active']
        return h.submitConsent ? [] : ['require-missing-consent']
    }
    if (h.op === 'release-boundary') {
        const out: BoundaryState[] = []
        if (h.atExactBoundary) out.push('release-exact-effective-at')
        if (h.runNullBodyAccept) out.push('null-body-accept')
        return out
    }
    return ['als-isolation-verified']
}

function modelSignupBoundary(h: SignupBoundaryHistory): readonly Entry[] {
    if (h.op === 'config-surface') {
        const hooksActive = h.signupConfigKind === 'require-default'
        const signupShouldFail =
            hooksActive && ((h.hasActiveRequired && !h.submitConsent) || (!h.hasActiveRequired && h.submitConsent))
        const consentCount = hooksActive && h.hasActiveRequired && h.submitConsent ? 1 : 0
        return [
            [
                'boundary',
                {
                    hasBefore: true,
                    beforeNull: !hooksActive,
                    hasAfterHook: true,
                    afterHookNull: !hooksActive,
                    afterMatcher: hooksActive
                        ? { signupMatched: true, otherMatched: false, undefMatched: false, unsafeMatched: false }
                        : null,
                    hasAfter: true,
                    afterUndef: !hooksActive,
                    undefPathMatched: hooksActive ? false : null,
                    unrelatedOkStatus: h.checkUnrelatedRoute ? 200 : null,
                    signupStatus: signupShouldFail ? 400 : 200,
                    consentCount,
                },
            ],
        ]
    }
    if (h.op === 'release-boundary') {
        const managedVer = h.atExactBoundary ? (h.useSerialIds ? '2.0' : '1.5') : '1.0'
        const expectedDocs = [`managedDoc@${managedVer}`, 'pastDoc@1.0']
        if (h.includeDynHeader) expectedDocs.push(`dynHeaderDoc@${h.dynHeaderVer}`)
        return [
            [
                'boundary',
                {
                    omitMissingDocs: h.attemptOmitFirst ? ['managedDoc', 'pastDoc'] : null,
                    omitMissingCount: h.attemptOmitFirst ? 2 : null,
                    acceptedAtBoundaryStatus: 200,
                    acceptedAtBoundaryDocs: expectedDocs,
                    nullBodyAcceptStatus: h.runNullBodyAccept ? 200 : null,
                    nullBodyContextSawUndef: h.runNullBodyAccept ? true : null,
                    nullBodyConsentCount: h.runNullBodyAccept ? 0 : null,
                },
            ],
        ]
    }
    return [
        [
            'boundary',
            {
                outsideAlsCreateUserConsentCount: h.runOutsideCreate ? 0 : null,
                outsideAlsCreateUserThrew: h.runOutsideCreate ? false : null,
                outsideAlsBeforeHookThrew: h.runOutsideHookInvoke ? false : null,
                nestedCreateUserNoDupConsentCount: h.runNestedInAfter ? 1 : null,
                sharedAlsDupThenOmitConsentCount: h.runSharedAlsDupThenOmit ? 0 : null,
                txRollbackAndOutputDegraded: h.runOutsideHookInvoke
                    ? {
                          rollbackThrew: true,
                          consentCountAfterRollback: 0,
                          rollbackAfterHookCount: 0,
                          degradedThrew: false,
                          degradedConsentCount: 2,
                          degradedAfterHook: { output: 'failed', recordsIsNull: true, acceptedCount: 2 },
                      }
                    : null,
                afterHookAndUserBinding: h.runOutsideHookInvoke
                    ? {
                          beforeHookClearsStateCount: 0,
                          afterHookClearsStateCount: 0,
                          afterHookOutsideAlsThrew: false,
                          bindingCounts: {
                              matchedNormalized: 1,
                              wrongEmail: 0,
                              missingEmail: 0,
                              wrongPhone: 0,
                              missingPhone: 0,
                              mismatchThenSameMatch: 0,
                              whitespaceOnly: 1,
                              nonString: 1,
                          },
                          legacyDuringSignup: {
                              inputSeen: {
                                  userId: 'u_leg_1',
                                  hasCreatedAt: true,
                                  sessionIsNull: true,
                                  context: { region: 'EU' },
                                  channel: 'web',
                                  docsCount: 2,
                              },
                              afterEvent: {
                                  oldRequiredAccepted: true,
                                  oldRequiredLegacy: true,
                                  optNoLegacyAccepted: false,
                                  xChannel: 'web',
                                  headerMutatedInLegacyLeaked: false,
                              },
                              throwOutcomeReturned: true,
                              throwAfterStatusLegacy: false,
                              throwLoggedErrors: ['[better-consent] Failed to evaluate legacyAcceptedAt during signup'],
                              variantBeforeRevisionOutcome: {
                                  threw: 'APIError',
                                  statusCode: 400,
                                  code: 'CONSENT_INVALID_VARIANT',
                              },
                          },
                          endpointContextIsolation: {
                              outsideAfterNonApiThrow: 0,
                              differentCtxSameEmail: 0,
                              sameCtxDifferentPath: 0,
                              sameCtxTrailingSlashPath: 1,
                              sameCtxUndefinedPath: 1,
                              realAuthNonApiErrorThenInternalCreate: 0,
                          },
                          serialStatusCheck: {
                              serialTrue: { lastAction: 'revoke', accepted: false },
                              serialUuid: { lastAction: 'accept', accepted: true },
                              noGenerateId: { lastAction: 'accept', accepted: true },
                              noDatabase: { lastAction: 'accept', accepted: true },
                              noAdvanced: { lastAction: 'accept', accepted: true },
                              noOptions: { lastAction: 'accept', accepted: true },
                          },
                      }
                    : null,
            },
        ],
    ]
}

const signupBoundaryArb: fc.Arbitrary<SignupBoundaryHistory> = weighted(
    [
        3,
        fc.record({
            op: fc.constant('config-surface' as const),
            signupConfigKind: fc.constantFrom<SignupConfigKind>('omitted', 'off', 'empty-object', 'require-default'),
            hasActiveRequired: fc.boolean(),
            submitConsent: fc.boolean(),
            checkUnrelatedRoute: fc.boolean(),
        }),
    ],
    [
        3,
        fc.record({
            op: fc.constant('release-boundary' as const),
            atExactBoundary: fc.boolean(),
            useSerialIds: fc.boolean(),
            dynHeaderVer: fc.constantFrom<'1.0' | '2.5'>('1.0', '2.5'),
            includeDynHeader: fc.boolean(),
            attemptOmitFirst: fc.boolean(),
            runNullBodyAccept: fc.boolean(),
        }),
    ],
    [
        2,
        fc.record({
            op: fc.constant('als-isolation' as const),
            runOutsideCreate: fc.boolean(),
            runNestedInAfter: fc.boolean(),
            runSharedAlsDupThenOmit: fc.boolean(),
            runOutsideHookInvoke: fc.boolean(),
        }),
    ],
)

oracleProperty<SignupBoundaryHistory, readonly Entry[]>({
    id: 'signup/boundaries-and-request-state',
    owns: ['packages/better-consent/src/signup.ts'],
    law: {
        statement:
            'Off/omitted signup config exposes no hooks; omitted signup sub-options use defaults cleanly; path matchers reject undefined or unrelated routes; DB releases, request headers, effectiveAt === now boundaries, activeRequired === 0, non-object bodies, and AsyncLocalStorage requestState guards isolate concurrent and outside-request executions.',
        authority: 'Spec §5.2 & §4.1 Fail-closed release resolution + @better-auth/core requestState contract.',
        limits: 'Drives createSignupIntegration directly and via real Better Auth in-memory instances.',
    },
    histories: {
        arbitrary: signupBoundaryArb,
        runs: 24,
        fixedSeeds: SEEDS,
        states: BOUNDARY_STATES,
        constructed: [
            {
                name: 'omitted-surface',
                enters: ['signup-disabled-surface'],
                build: () => ({
                    op: 'config-surface',
                    signupConfigKind: 'omitted',
                    hasActiveRequired: true,
                    submitConsent: false,
                    checkUnrelatedRoute: false,
                }),
            },
            {
                name: 'off-surface',
                enters: ['signup-disabled-surface'],
                build: () => ({
                    op: 'config-surface',
                    signupConfigKind: 'off',
                    hasActiveRequired: true,
                    submitConsent: false,
                    checkUnrelatedRoute: true,
                }),
            },
            {
                name: 'empty-object-surface',
                enters: ['signup-disabled-surface'],
                build: () => ({
                    op: 'config-surface',
                    signupConfigKind: 'empty-object',
                    hasActiveRequired: true,
                    submitConsent: false,
                    checkUnrelatedRoute: false,
                }),
            },
            {
                name: 'require-missing-default',
                enters: ['require-missing-consent'],
                build: () => ({
                    op: 'config-surface',
                    signupConfigKind: 'require-default',
                    hasActiveRequired: true,
                    submitConsent: false,
                    checkUnrelatedRoute: true,
                }),
            },
            {
                name: 'require-zero-active-omitted',
                enters: ['require-zero-active'],
                build: () => ({
                    op: 'config-surface',
                    signupConfigKind: 'require-default',
                    hasActiveRequired: false,
                    submitConsent: false,
                    checkUnrelatedRoute: false,
                }),
            },
            {
                name: 'exact-release-and-null-body',
                enters: ['release-exact-effective-at', 'null-body-accept'],
                build: () => ({
                    op: 'release-boundary',
                    atExactBoundary: true,
                    useSerialIds: true,
                    dynHeaderVer: '2.5',
                    includeDynHeader: true,
                    attemptOmitFirst: true,
                    runNullBodyAccept: true,
                }),
            },
            {
                name: 'exact-release-utf8-tie',
                enters: ['release-exact-effective-at'],
                build: () => ({
                    op: 'release-boundary',
                    atExactBoundary: true,
                    useSerialIds: false,
                    dynHeaderVer: '1.0',
                    includeDynHeader: false,
                    attemptOmitFirst: false,
                    runNullBodyAccept: false,
                }),
            },
            {
                name: 'request-state-als-isolation',
                enters: ['als-isolation-verified'],
                build: () => ({
                    op: 'als-isolation',
                    runOutsideCreate: true,
                    runNestedInAfter: true,
                    runSharedAlsDupThenOmit: true,
                    runOutsideHookInvoke: true,
                }),
            },
        ],
    },
    reached: reachSignupBoundary,
    model: modelSignupBoundary,
    driver: async (h, observe) => {
        const mods = await loadSignupModules(observe)
        if (!mods) return

        try {
            if (h.op === 'config-surface') {
                const docDef: Record<string, { version: string; required?: boolean; when?: () => boolean }> =
                    h.hasActiveRequired
                        ? { terms: { version: '1.0' } }
                        : { regionOnly: { version: '1.0', required: true, when: () => false } }
                const rt = { documents: docDef }
                const cfg = mods.schemaMod.buildConsentConfig(rt)
                const svc = mods.serviceMod.createConsentService(rt, cfg)
                const integrationInput =
                    h.signupConfigKind === 'omitted'
                        ? undefined
                        : h.signupConfigKind === 'off'
                          ? { mode: 'off' as const }
                          : h.signupConfigKind === 'empty-object'
                            ? {}
                            : { mode: 'require' as const, paths: ['/sign-up/email', '//bad'] }
                const integration = mods.signupMod.createSignupIntegration(rt, cfg, svc, integrationInput)
                const undefPathMatched = integration.beforeHook
                    ? integration.beforeHook.matcher({ path: undefined } as unknown as Parameters<
                          NonNullable<typeof integration.beforeHook>['matcher']
                      >[0])
                    : null
                const afterMatcher = integration.afterHook
                    ? {
                          signupMatched: integration.afterHook.matcher({
                              path: '/sign-up/email',
                          } as unknown as Parameters<NonNullable<typeof integration.afterHook>['matcher']>[0]),
                          otherMatched: integration.afterHook.matcher({ path: '/other' } as unknown as Parameters<
                              NonNullable<typeof integration.afterHook>['matcher']
                          >[0]),
                          undefMatched: integration.afterHook.matcher({ path: undefined } as unknown as Parameters<
                              NonNullable<typeof integration.afterHook>['matcher']
                          >[0]),
                          unsafeMatched: integration.afterHook.matcher({ path: '//bad' } as unknown as Parameters<
                              NonNullable<typeof integration.afterHook>['matcher']
                          >[0]),
                      }
                    : null

                const pluginSignupOption =
                    h.signupConfigKind === 'omitted'
                        ? undefined
                        : h.signupConfigKind === 'off'
                          ? ({ mode: 'off' } as const)
                          : h.signupConfigKind === 'empty-object'
                            ? {}
                            : ({ mode: 'require' } as const)

                const tables: Record<string, unknown[]> = {
                    user: [],
                    session: [],
                    account: [],
                    verification: [],
                    consent: [],
                }
                const auth = betterAuth({
                    database: memoryAdapter(tables),
                    baseURL: 'http://localhost:3000',
                    secret: 'oracle-signup-surface-secret-more-than-32',
                    logger: { disabled: true },
                    advanced: { disableOriginCheck: false, disableCSRFCheck: false },
                    emailAndPassword: {
                        enabled: true,
                        password: {
                            hash: async (p) => `plain:${p}`,
                            verify: async ({ hash, password }) => hash === `plain:${password}`,
                        },
                    },
                    plugins: [
                        mods.pluginMod.consent({
                            documents: docDef,
                            ...(pluginSignupOption !== undefined ? { signup: pluginSignupOption } : {}),
                            ...(h.hasActiveRequired ? { hooks: {} } : {}),
                        }),
                    ],
                })
                const okRes = h.checkUnrelatedRoute
                    ? await auth.handler(new Request('http://localhost:3000/api/auth/ok'))
                    : null
                const signupBody: Record<string, unknown> = {
                    name: 'Bob',
                    email: 'bob@example.com',
                    password: 'password1234',
                }
                if (h.submitConsent) {
                    signupBody['consent'] = h.hasActiveRequired
                        ? [{ document: 'terms', version: '1.0' }]
                        : [{ document: 'regionOnly', version: '1.0' }]
                }
                const signupRes = await auth.handler(
                    new Request('http://localhost:3000/api/auth/sign-up/email', {
                        method: 'POST',
                        headers: { origin: 'http://localhost:3000', 'content-type': 'application/json' },
                        body: JSON.stringify(signupBody),
                    }),
                )

                observe('boundary', {
                    hasBefore: Object.hasOwn(integration, 'beforeHook'),
                    beforeNull: integration.beforeHook === null,
                    hasAfterHook: Object.hasOwn(integration, 'afterHook'),
                    afterHookNull: integration.afterHook === null,
                    afterMatcher,
                    hasAfter: Object.hasOwn(integration, 'createAfterDatabaseHook'),
                    afterUndef: integration.createAfterDatabaseHook === undefined,
                    undefPathMatched,
                    unrelatedOkStatus: okRes?.status ?? null,
                    signupStatus: signupRes.status,
                    consentCount: tables.consent!.length,
                })
                return
            }

            if (h.op === 'release-boundary') {
                const exactNow = new Date('2026-06-01T00:00:00.000Z')
                const preReleaseNow = new Date('2026-05-15T00:00:00.000Z')
                const pastDate = new Date('2026-05-01T00:00:00.000Z')
                const simNow = h.atExactBoundary ? exactNow : preReleaseNow
                const managedVer = h.atExactBoundary ? (h.useSerialIds ? '2.0' : '1.5') : '1.0'
                vi.useFakeTimers({ toFake: ['Date'] })
                vi.setSystemTime(simNow)
                try {
                    const tables: Record<string, unknown[]> = {
                        user: [],
                        session: [],
                        account: [],
                        verification: [],
                        consent: [],
                        consentRelease: [
                            {
                                id: '9',
                                document: 'managedDoc',
                                version: '1.5',
                                revision: null,
                                revisions: null,
                                effectiveAt: exactNow,
                                enforceAt: null,
                                createdAt: pastDate,
                            },
                            {
                                id: '10',
                                document: 'managedDoc',
                                version: '2.0',
                                revision: null,
                                revisions: null,
                                effectiveAt: exactNow,
                                enforceAt: null,
                                createdAt: pastDate,
                            },
                        ],
                    }
                    const auth = betterAuth({
                        database: memoryAdapter(tables),
                        baseURL: 'http://localhost:3000',
                        secret: 'oracle-signup-releases-secret-more-32',
                        logger: { disabled: true },
                        advanced: {
                            disableOriginCheck: false,
                            disableCSRFCheck: false,
                            ...(h.useSerialIds ? { database: { generateId: 'serial' } } : {}),
                        },
                        emailAndPassword: {
                            enabled: true,
                            password: {
                                hash: async (p) => `plain:${p}`,
                                verify: async ({ hash, password }) => hash === `plain:${password}`,
                            },
                        },
                        plugins: [
                            mods.pluginMod.consent({
                                releases: { enabled: true },
                                resolve: ({ headers }) => ({
                                    dynHeaderDoc: { version: headers.get('x-dyn-ver') ?? '1.0' },
                                }),
                                documents: {
                                    managedDoc: { version: '1.0', required: true },
                                    pastDoc: { version: '1.0', required: true, effectiveAt: pastDate },
                                    dynHeaderDoc: {
                                        version: '1.0',
                                        required: false,
                                        revocable: true,
                                    },
                                },
                                signup: { mode: 'require', paths: ['/sign-up/email', '/custom/signup'] },
                            }),
                        ],
                    })

                    let omitMissingDocs: string[] | null = null
                    let omitMissingCount: number | null = null
                    if (h.attemptOmitFirst) {
                        const omitRes = await auth.handler(
                            new Request('http://localhost:3000/api/auth/sign-up/email', {
                                method: 'POST',
                                headers: { origin: 'http://localhost:3000', 'content-type': 'application/json' },
                                body: JSON.stringify({
                                    name: 'Sam',
                                    email: 'sam@example.com',
                                    password: 'password1234',
                                }),
                            }),
                        )
                        const omitJson = (await omitRes.json().catch(() => ({}))) as { missingDocuments?: unknown }
                        omitMissingDocs = Array.isArray(omitJson.missingDocuments)
                            ? omitJson.missingDocuments.filter((d): d is string => typeof d === 'string')
                            : []
                        omitMissingCount = omitMissingDocs.length
                    }

                    const submitDocs: { document: string; version: string }[] = [
                        { document: 'managedDoc', version: managedVer },
                        { document: 'pastDoc', version: '1.0' },
                    ]
                    if (h.includeDynHeader) {
                        submitDocs.push({ document: 'dynHeaderDoc', version: h.dynHeaderVer })
                    }

                    const okHeaders: Record<string, string> = {
                        origin: 'http://localhost:3000',
                        'content-type': 'application/json',
                    }
                    if (h.dynHeaderVer === '2.5') {
                        okHeaders['x-dyn-ver'] = '2.5'
                    }

                    const okRes = await auth.handler(
                        new Request('http://localhost:3000/api/auth/sign-up/email', {
                            method: 'POST',
                            headers: okHeaders,
                            body: JSON.stringify({
                                name: 'Sam',
                                email: 'sam@example.com',
                                password: 'password1234',
                                consent: submitDocs,
                            }),
                        }),
                    )

                    let nullBodyAcceptStatus: number | null = null
                    let nullBodyContextSawUndef: boolean | null = null
                    let nullBodyConsentCount: number | null = null
                    if (h.runNullBodyAccept) {
                        let sawUndef = false
                        const acceptTables: Record<string, unknown[]> = {
                            user: [],
                            session: [],
                            account: [],
                            verification: [],
                            consent: [],
                        }
                        const authAccept = betterAuth({
                            database: memoryAdapter(acceptTables),
                            baseURL: 'http://localhost:3000',
                            secret: 'oracle-signup-null-body-secret-more-32',
                            logger: { disabled: true },
                            advanced: { disableOriginCheck: false, disableCSRFCheck: false },
                            plugins: [
                                mods.pluginMod.consent({
                                    context: ({ body }) => {
                                        if (body === undefined) sawUndef = true
                                        return {}
                                    },
                                    documents: { terms: { version: '1.0' } },
                                    signup: { mode: 'accept' },
                                }),
                            ],
                        })
                        const acceptCtx = await authAccept.$context
                        const acceptHook = mods.signupMod.createSignupIntegration(
                            {
                                context: ({ body }) => {
                                    if (body === undefined) sawUndef = true
                                    return {}
                                },
                                documents: { terms: { version: '1.0' } },
                                signup: { mode: 'accept' },
                            },
                            mods.schemaMod.buildConsentConfig({ documents: { terms: { version: '1.0' } } }),
                            mods.serviceMod.createConsentService(
                                { documents: { terms: { version: '1.0' } } },
                                mods.schemaMod.buildConsentConfig({ documents: { terms: { version: '1.0' } } }),
                            ),
                            { mode: 'accept' },
                        )
                        const nullBodyCall = await settled(async () => {
                            if (acceptHook?.beforeHook) {
                                const fn = acceptHook.beforeHook.handler as unknown as (
                                    input: unknown,
                                ) => Promise<unknown>
                                await runWithRequestState(new WeakMap(), () =>
                                    fn({
                                        path: '/sign-up/email',
                                        headers: new Headers(),
                                        body: null,
                                        context: acceptCtx,
                                    }),
                                )
                                await runWithRequestState(new WeakMap(), () =>
                                    fn({
                                        path: '/sign-up/email',
                                        headers: new Headers(),
                                        body: null,
                                        context: { ...acceptCtx, options: {} },
                                    }),
                                )
                                await runWithRequestState(new WeakMap(), () =>
                                    fn({
                                        path: '/sign-up/email',
                                        headers: new Headers(),
                                        body: null,
                                        context: { ...acceptCtx, options: undefined },
                                    }),
                                )
                            }
                            return 'ok'
                        })
                        nullBodyAcceptStatus = 'returned' in nullBodyCall ? 200 : 500
                        nullBodyContextSawUndef = sawUndef
                        nullBodyConsentCount = acceptTables.consent!.length
                    }

                    observe('boundary', {
                        omitMissingDocs,
                        omitMissingCount,
                        acceptedAtBoundaryStatus: okRes.status,
                        acceptedAtBoundaryDocs: (tables.consent as { document: string; version: string }[]).map(
                            (r) => `${r.document}@${r.version}`,
                        ),
                        nullBodyAcceptStatus,
                        nullBodyContextSawUndef,
                        nullBodyConsentCount,
                    })
                } finally {
                    vi.useRealTimers()
                }
                return
            }

            // op === 'als-isolation'
            const tables: Record<string, unknown[]> = {
                user: [],
                session: [],
                account: [],
                verification: [],
                consent: [],
            }
            let spawnedInsideAfter = false
            let createNestedUser: ((email: string, name: string) => Promise<void>) | null = null
            const auth = betterAuth({
                database: memoryAdapter(tables),
                baseURL: 'http://localhost:3000',
                secret: 'oracle-signup-als-secret-more-than-32',
                logger: { disabled: true },
                advanced: { disableOriginCheck: false, disableCSRFCheck: false },
                emailAndPassword: {
                    enabled: true,
                    requireEmailVerification: true,
                    password: {
                        hash: async (p) => `plain:${p}`,
                        verify: async ({ hash, password }) => hash === `plain:${password}`,
                    },
                },
                plugins: [
                    mods.pluginMod.consent({
                        documents: { terms: { version: '1.0' } },
                        signup: { mode: 'require' },
                        hooks: {
                            accept: {
                                after: async () => {
                                    if (!spawnedInsideAfter && createNestedUser) {
                                        spawnedInsideAfter = true
                                        await createNestedUser('nested@example.com', 'Nested User')
                                    }
                                },
                            },
                        },
                    }),
                ],
            })
            const authCtx = await auth.$context
            createNestedUser = async (email, name) => {
                await authCtx.internalAdapter.createUser({ email, name }, { method: 'test' })
            }

            let outsideAlsCreateUserConsentCount: number | null = null
            let outsideAlsCreateUserThrew: boolean | null = null
            if (h.runOutsideCreate) {
                const outsideCreateOutcome = await settled(() =>
                    authCtx.internalAdapter.createUser(
                        { email: 'outside@example.com', name: 'Outside User' },
                        { method: 'test' },
                    ),
                )
                outsideAlsCreateUserConsentCount = tables.consent!.length
                outsideAlsCreateUserThrew = 'threw' in outsideCreateOutcome
            }

            let nestedCreateUserNoDupConsentCount: number | null = null
            if (h.runNestedInAfter) {
                const beforeLen = tables.consent!.length
                await auth.api.signUpEmail({
                    body: {
                        name: 'Primary User',
                        email: 'primary@example.com',
                        password: 'password1234',
                        consent: [{ document: 'terms', version: '1.0' }],
                    } as unknown as NonNullable<Parameters<typeof auth.api.signUpEmail>[0]>['body'],
                })
                nestedCreateUserNoDupConsentCount = tables.consent!.length - beforeLen
            }

            let sharedAlsDupThenOmitConsentCount: number | null = null
            if (h.runSharedAlsDupThenOmit) {
                const sharedTables: Record<string, unknown[]> = {
                    user: [
                        {
                            id: 'dup_u1',
                            email: 'dup@example.com',
                            name: 'Dup',
                            emailVerified: false,
                            createdAt: new Date('2026-01-01T00:00:00.000Z'),
                            updatedAt: new Date('2026-01-01T00:00:00.000Z'),
                        },
                    ],
                    session: [],
                    account: [],
                    verification: [],
                    consent: [],
                }
                const sharedAuth = betterAuth({
                    database: memoryAdapter(sharedTables),
                    baseURL: 'http://localhost:3000',
                    secret: 'oracle-signup-shared-als-more-than-32',
                    logger: { disabled: true },
                    advanced: { disableOriginCheck: false, disableCSRFCheck: false },
                    emailAndPassword: {
                        enabled: true,
                        requireEmailVerification: true,
                        password: {
                            hash: async (p) => `plain:${p}`,
                            verify: async ({ hash, password }) => hash === `plain:${password}`,
                        },
                    },
                    plugins: [
                        mods.pluginMod.consent({
                            documents: { terms: { version: '1.0', required: false, revocable: true } },
                            signup: { mode: 'accept' },
                        }),
                    ],
                })
                await runWithRequestState(new WeakMap(), async () => {
                    await sharedAuth.api.signUpEmail({
                        body: {
                            name: 'Dup',
                            email: 'dup@example.com',
                            password: 'password1234',
                            consent: [{ document: 'terms', version: '1.0' }],
                        } as unknown as NonNullable<Parameters<typeof sharedAuth.api.signUpEmail>[0]>['body'],
                    })
                    await sharedAuth.api.signUpEmail({
                        body: {
                            name: 'Fresh Omit',
                            email: 'fresh-omit@example.com',
                            password: 'password1234',
                        },
                    })
                })
                sharedAlsDupThenOmitConsentCount = sharedTables.consent!.length
            }

            let outsideAlsBeforeHookThrew: boolean | null = null
            let txRollbackAndOutputDegraded: Record<string, unknown> | null = null
            let afterHookAndUserBinding: Record<string, unknown> | null = null
            if (h.runOutsideHookInvoke) {
                const directRt = { documents: { terms: { version: '1.0', required: false, revocable: true } } }
                const directCfg = mods.schemaMod.buildConsentConfig(directRt)
                const directSvc = mods.serviceMod.createConsentService(directRt, directCfg)
                const directSignup = mods.signupMod.createSignupIntegration(directRt, directCfg, directSvc, {
                    mode: 'accept',
                })
                const outsideHookOutcome = await settled(async () => {
                    if (hasRequestState && (await hasRequestState())) throw new Error('unexpected request state')
                    if (directSignup?.beforeHook) {
                        const fn = directSignup.beforeHook.handler as unknown as (input: unknown) => Promise<unknown>
                        await fn({ path: '/sign-up/email', headers: new Headers(), body: {}, context: authCtx })
                    }
                    return 'ok'
                })
                outsideAlsBeforeHookThrew = 'threw' in outsideHookOutcome

                const txDb = createMemoryDb()
                const { logger: txLogger } = createTestLogger()
                let txFailSecond = false
                let txWriteCount = 0
                let txFailOutput = false
                const txAfterHooks: { output: string; recordsIsNull: boolean; acceptedCount: number }[] = []
                const txRt = {
                    documents: {
                        terms: { version: '1.0', required: true },
                        privacy: { version: '1.0', required: true },
                    },
                    fields: {
                        channel: {
                            type: 'string' as const,
                            defaultValue: 'web',
                            validator: {
                                output: z.string().refine(() => !txFailOutput, 'signup post-commit output failure'),
                            },
                        },
                    },
                    hooks: {
                        accept: {
                            after: (ev: {
                                output: string
                                records: readonly unknown[] | null
                                status: { documents: { accepted: boolean }[] }
                            }) => {
                                txAfterHooks.push({
                                    output: ev.output,
                                    recordsIsNull: ev.records === null,
                                    acceptedCount: ev.status.documents.filter((d) => d.accepted).length,
                                })
                            },
                        },
                    },
                } as unknown as Parameters<typeof mods.schemaMod.buildConsentConfig>[0]
                const txCfg = mods.schemaMod.buildConsentConfig(txRt)
                const txSvc = mods.serviceMod.createConsentService(txRt, txCfg)
                const txIntegration = mods.signupMod.createSignupIntegration(txRt, txCfg, txSvc, {
                    mode: 'require',
                })
                const txInnerAdapter: DBAdapter = {
                    ...txDb.adapter,
                    create: async (args) => {
                        if (txFailSecond && ++txWriteCount === 2) {
                            throw new Error('signup mid-batch insert abort')
                        }
                        return txDb.adapter.create(args)
                    },
                }
                const outerAdapter: DBAdapter = {
                    ...txDb.adapter,
                    create: async () => {
                        throw new Error('OUTER_SIGNUP_ADAPTER_USED')
                    },
                    transaction: (callback) => txDb.adapter.transaction(() => callback(txInnerAdapter)),
                }
                const txAfterHook = txIntegration.createAfterDatabaseHook!({
                    adapter: outerAdapter,
                    logger: txLogger,
                })
                const txBeforeFn = txIntegration.beforeHook!.handler as unknown as (input: unknown) => Promise<unknown>
                const runSignupBatch = () =>
                    runWithRequestState(new WeakMap(), async () => {
                        await txBeforeFn({
                            path: '/sign-up/email',
                            headers: new Headers(),
                            body: {
                                consent: [
                                    { document: 'terms', version: '1.0' },
                                    { document: 'privacy', version: '1.0' },
                                ],
                            },
                            context: { adapter: outerAdapter },
                        })
                        await txAfterHook({ id: 'u_tx_1' })
                    })

                txFailSecond = true
                const rollbackOutcome = await settled(runSignupBatch)
                const consentCountAfterRollback = txDb.snapshot('consent').length
                const rollbackAfterHookCount = txAfterHooks.length

                txFailSecond = false
                txFailOutput = true
                const degradedOutcome = await settled(runSignupBatch)
                txFailOutput = false

                txRollbackAndOutputDegraded = {
                    rollbackThrew: 'threw' in rollbackOutcome,
                    consentCountAfterRollback,
                    rollbackAfterHookCount,
                    degradedThrew: 'threw' in degradedOutcome,
                    degradedConsentCount: txDb.snapshot('consent').length,
                    degradedAfterHook: txAfterHooks[0] ?? null,
                }

                // Verify afterHook clears requestState even for a matching email, is safe outside ALS,
                // and matchesPreparedUser enforces normalized email + phone binding.
                const bindRt = { documents: { terms: { version: '1.0', required: false, revocable: true } } }
                const bindCfg = mods.schemaMod.buildConsentConfig(bindRt)
                const bindSvc = mods.serviceMod.createConsentService(bindRt, bindCfg)
                const bindIntegration = mods.signupMod.createSignupIntegration(bindRt, bindCfg, bindSvc, {
                    mode: 'accept',
                })
                const bindBeforeFn = bindIntegration.beforeHook!.handler as unknown as (
                    input: unknown,
                ) => Promise<unknown>
                const bindAfterFn = bindIntegration.afterHook!.handler as unknown as (
                    input: unknown,
                ) => Promise<unknown>
                const bindDb = createMemoryDb()
                const { logger: bindLogger } = createTestLogger()
                const bindDbAfter = bindIntegration.createAfterDatabaseHook!({
                    adapter: bindDb.adapter,
                    logger: bindLogger,
                })

                const outsideAfterHookOutcome = await settled(async () => {
                    if (await hasRequestState()) throw new Error('unexpected request state')
                    await bindAfterFn({ path: '/sign-up/email', headers: new Headers(), context: authCtx })
                    return 'ok'
                })

                const consentList = [{ document: 'terms', version: '1.0' }]
                const runClearedBeforeHook = async () => {
                    const beforeLen = bindDb.snapshot('consent').length
                    await runWithRequestState(new WeakMap(), async () => {
                        await bindBeforeFn({
                            path: '/sign-up/email',
                            headers: new Headers(),
                            body: { email: 'stale@example.com', consent: consentList },
                            context: { adapter: bindDb.adapter },
                        })
                        await bindBeforeFn({
                            path: '/sign-up/email',
                            headers: new Headers(),
                            body: { email: 'stale@example.com' },
                            context: { adapter: bindDb.adapter },
                        })
                        await bindDbAfter({ id: 'u_stale', email: 'stale@example.com' })
                    })
                    return bindDb.snapshot('consent').length - beforeLen
                }

                const runClearedAfterHook = async () => {
                    const beforeLen = bindDb.snapshot('consent').length
                    await runWithRequestState(new WeakMap(), async () => {
                        await bindBeforeFn({
                            path: '/sign-up/email',
                            headers: new Headers(),
                            body: { email: 'clear@example.com', consent: consentList },
                            context: { adapter: bindDb.adapter },
                        })
                        await bindAfterFn({
                            path: '/sign-up/email',
                            headers: new Headers(),
                            context: { adapter: bindDb.adapter },
                        })
                        await bindDbAfter({ id: 'u_clear', email: 'clear@example.com' })
                    })
                    return bindDb.snapshot('consent').length - beforeLen
                }

                const runBindCase = async (
                    body: Record<string, unknown>,
                    user: { id: string; email?: string; phoneNumber?: string },
                    followUpMatch?: { id: string; email?: string; phoneNumber?: string },
                ) => {
                    const beforeLen = bindDb.snapshot('consent').length
                    await runWithRequestState(new WeakMap(), async () => {
                        await bindBeforeFn({
                            path: '/sign-up/email',
                            headers: new Headers(),
                            body,
                            context: { adapter: bindDb.adapter },
                        })
                        await bindDbAfter(user)
                        if (followUpMatch) {
                            await bindDbAfter(followUpMatch)
                        }
                    })
                    return bindDb.snapshot('consent').length - beforeLen
                }

                const strictBody = {
                    email: '  Alice@Example.com  ',
                    phoneNumber: '  +15550001  ',
                    consent: consentList,
                }
                afterHookAndUserBinding = {
                    beforeHookClearsStateCount: await runClearedBeforeHook(),
                    afterHookClearsStateCount: await runClearedAfterHook(),
                    afterHookOutsideAlsThrew: 'threw' in outsideAfterHookOutcome,
                    bindingCounts: {
                        matchedNormalized: await runBindCase(strictBody, {
                            id: 'u_ok',
                            email: '  ALICE@example.com  ',
                            phoneNumber: ' +15550001 ',
                        }),
                        wrongEmail: await runBindCase(strictBody, {
                            id: 'u_bad_email',
                            email: 'bob@example.com',
                            phoneNumber: '+15550001',
                        }),
                        missingEmail: await runBindCase(strictBody, {
                            id: 'u_no_email',
                            phoneNumber: '+15550001',
                        }),
                        wrongPhone: await runBindCase(strictBody, {
                            id: 'u_bad_phone',
                            email: 'alice@example.com',
                            phoneNumber: '+19999999',
                        }),
                        missingPhone: await runBindCase(strictBody, {
                            id: 'u_no_phone',
                            email: 'alice@example.com',
                        }),
                        mismatchThenSameMatch: await runBindCase(
                            strictBody,
                            { id: 'u_mismatch_first', email: 'other@example.com', phoneNumber: '+15550001' },
                            { id: 'u_match_second', email: 'alice@example.com', phoneNumber: '+15550001' },
                        ),
                        whitespaceOnly: await runBindCase(
                            { email: '   ', phoneNumber: '   ', consent: consentList },
                            { id: 'u_ws', email: 'any@example.com', phoneNumber: '+15550001' },
                        ),
                        nonString: await runBindCase(
                            { email: 123, phoneNumber: 456, consent: consentList },
                            { id: 'u_non_str', email: 'any@example.com' },
                        ),
                    },
                    legacyDuringSignup: await (async () => {
                        let throwLegacy = false
                        let capturedInput: Record<string, unknown> | null = null
                        const capturedAfters: {
                            oldRequiredAccepted: boolean
                            oldRequiredLegacy: boolean
                            optNoLegacyAccepted: boolean
                            xChannel: string | null
                            headerMutatedInLegacyLeaked: boolean
                        }[] = []
                        const legRt = {
                            context: ({ body }: { body?: Record<string, unknown> }) => ({
                                region: typeof body?.region === 'string' ? body.region : 'EU',
                            }),
                            documents: {
                                terms: { version: '1.0', required: true },
                                oldRequired: {
                                    version: '1.0',
                                    required: true,
                                    effectiveAt: new Date(1000),
                                    when: (c: unknown) => (c as { region?: string } | undefined)?.region === 'EU',
                                },
                                optNoLegacy: {
                                    version: '1.0',
                                    required: false,
                                    revocable: true,
                                    effectiveAt: new Date(1000),
                                },
                            },
                            legacyAcceptedAt: (input: {
                                userId: string
                                user: { createdAt?: unknown } | null
                                session: unknown
                                context: unknown
                                headers: Headers
                                document: string
                            }) => {
                                input.headers.set('x-mutated', 'leaked')
                                if (throwLegacy) throw new Error('legacy boom')
                                if (!capturedInput) {
                                    capturedInput = {
                                        userId: input.userId,
                                        hasCreatedAt: input.user?.createdAt instanceof Date,
                                        sessionIsNull: input.session === null,
                                        context: input.context,
                                        channel: input.headers.get('x-channel'),
                                        docsCount: 0,
                                    }
                                }
                                capturedInput.docsCount = (capturedInput.docsCount as number) + 1
                                return new Date(2000)
                            },
                            hooks: {
                                accept: {
                                    after: (ev: {
                                        headers: Headers
                                        status: {
                                            documents: {
                                                document: string
                                                accepted: boolean
                                                legacyAccepted: boolean
                                            }[]
                                        }
                                    }) => {
                                        const oldReq = ev.status.documents.find((d) => d.document === 'oldRequired')
                                        const optDoc = ev.status.documents.find((d) => d.document === 'optNoLegacy')
                                        capturedAfters.push({
                                            oldRequiredAccepted: oldReq?.accepted ?? false,
                                            oldRequiredLegacy: oldReq?.legacyAccepted ?? false,
                                            optNoLegacyAccepted: optDoc?.accepted ?? false,
                                            xChannel: ev.headers.get('x-channel'),
                                            headerMutatedInLegacyLeaked: ev.headers.get('x-mutated') !== null,
                                        })
                                    },
                                },
                            },
                        } as unknown as Parameters<typeof mods.schemaMod.buildConsentConfig>[0]
                        const legCfg = mods.schemaMod.buildConsentConfig(legRt)
                        const legSvc = mods.serviceMod.createConsentService(legRt, legCfg)
                        const legInt = mods.signupMod.createSignupIntegration(legRt, legCfg, legSvc, {
                            mode: 'accept',
                        })
                        const legBefore = legInt.beforeHook!.handler as unknown as (input: unknown) => Promise<unknown>
                        const legDb = createMemoryDb()
                        const { logger: legLogger, errors: legErrors } = createTestLogger()
                        const legDbAfter = legInt.createAfterDatabaseHook!({
                            adapter: legDb.adapter,
                            logger: legLogger,
                        })

                        await runWithRequestState(new WeakMap(), async () => {
                            await legBefore({
                                path: '/sign-up/email',
                                headers: new Headers({ 'x-channel': 'web' }),
                                body: {
                                    email: 'leg1@example.com',
                                    region: 'EU',
                                    consent: consentList,
                                },
                                context: { adapter: legDb.adapter },
                            })
                            await legDbAfter({ id: 'u_leg_1', email: 'leg1@example.com', createdAt: new Date(500) })
                        })

                        throwLegacy = true
                        const throwRes = await settled(() =>
                            runWithRequestState(new WeakMap(), async () => {
                                await legBefore({
                                    path: '/sign-up/email',
                                    headers: new Headers({ 'x-channel': 'web' }),
                                    body: {
                                        email: 'leg2@example.com',
                                        region: 'EU',
                                        consent: consentList,
                                    },
                                    context: { adapter: legDb.adapter },
                                })
                                await legDbAfter({
                                    id: 'u_leg_2',
                                    email: 'leg2@example.com',
                                    createdAt: new Date(500),
                                })
                                return 'ok'
                            }),
                        )

                        const variantBeforeRevisionOutcome = await settled(() =>
                            runWithRequestState(new WeakMap(), () =>
                                legBefore({
                                    path: '/sign-up/email',
                                    headers: new Headers(),
                                    body: {
                                        email: 'var-rev@example.com',
                                        consent: [
                                            { document: 'terms', version: '1.0', variant: ['en'], revision: 123 },
                                        ],
                                    },
                                    context: { adapter: legDb.adapter },
                                }),
                            ),
                        )

                        return {
                            inputSeen: capturedInput,
                            afterEvent: capturedAfters[0] ?? null,
                            throwOutcomeReturned: 'returned' in throwRes,
                            throwAfterStatusLegacy: capturedAfters[1]?.oldRequiredLegacy ?? null,
                            throwLoggedErrors: legErrors.map((e) => e.message),
                            variantBeforeRevisionOutcome,
                        }
                    })(),
                    endpointContextIsolation: await (async () => {
                        const ctxA = { id: 'ctxA' }
                        const ctxB = { id: 'ctxB' }
                        const outsideAfterNonApiThrow = await runIsolatedEndpointCase(
                            bindDb,
                            bindBeforeFn,
                            bindDbAfter,
                            consentList,
                            { context: ctxA, path: '/sign-up/email' },
                            null,
                        )
                        const differentCtxSameEmail = await runIsolatedEndpointCase(
                            bindDb,
                            bindBeforeFn,
                            bindDbAfter,
                            consentList,
                            { context: ctxA, path: '/sign-up/email' },
                            { context: ctxB, path: '/sign-up/email' },
                        )
                        const sameCtxDifferentPath = await runIsolatedEndpointCase(
                            bindDb,
                            bindBeforeFn,
                            bindDbAfter,
                            consentList,
                            { context: ctxA, path: '/sign-up/email' },
                            { context: ctxA, path: '/other-route' },
                        )
                        const sameCtxTrailingSlashPath = await runIsolatedEndpointCase(
                            bindDb,
                            bindBeforeFn,
                            bindDbAfter,
                            consentList,
                            { context: ctxA, path: '/sign-up/email' },
                            { context: ctxA, path: '/sign-up/email/' },
                        )
                        const sameCtxUndefinedPath = await runIsolatedEndpointCase(
                            bindDb,
                            bindBeforeFn,
                            bindDbAfter,
                            consentList,
                            { context: ctxA, path: undefined },
                            { context: ctxA, path: undefined },
                        )

                        // Real betterAuth: non-APIError inside password.hash skips hooks.after in dispatch.mjs;
                        // subsequent internalAdapter.createUser in the same ALS scope must not inherit state.
                        let shouldCrash = true
                        const nonApiCondTables: Record<string, unknown[]> = {
                            user: [],
                            session: [],
                            account: [],
                            verification: [],
                            consent: [],
                        }
                        const nonApiCondAuth = betterAuth({
                            database: memoryAdapter(nonApiCondTables),
                            baseURL: 'http://localhost:3000',
                            secret: 'oracle-non-api-als-cond-32-chars!!',
                            logger: { disabled: true },
                            advanced: { disableOriginCheck: false, disableCSRFCheck: false },
                            emailAndPassword: {
                                enabled: true,
                                password: {
                                    hash: async (p) => {
                                        if (shouldCrash) throw new Error('simulated password hasher crash')
                                        return `plain:${p}`
                                    },
                                    verify: async ({ hash, password }) => hash === `plain:${password}`,
                                },
                            },
                            plugins: [
                                mods.pluginMod.consent({
                                    documents: { terms: { version: '1.0', required: true } },
                                    signup: { mode: 'require' },
                                }),
                            ],
                        })
                        const nonApiCondCtx = await nonApiCondAuth.$context
                        await runWithRequestState(new WeakMap(), async () => {
                            await settled(() =>
                                nonApiCondAuth.api.signUpEmail({
                                    body: {
                                        name: 'Crash',
                                        email: 'nonapi-victim@example.com',
                                        password: 'password1234',
                                        consent: [{ document: 'terms', version: '1.0' }],
                                    } as unknown as NonNullable<
                                        Parameters<typeof nonApiCondAuth.api.signUpEmail>[0]
                                    >['body'],
                                }),
                            )
                            shouldCrash = false
                            await nonApiCondCtx.internalAdapter.createUser(
                                { email: 'nonapi-victim@example.com', name: 'Victim After Non-API Error' },
                                { method: 'test' },
                            )
                        })

                        return {
                            outsideAfterNonApiThrow,
                            differentCtxSameEmail,
                            sameCtxDifferentPath,
                            sameCtxTrailingSlashPath,
                            sameCtxUndefinedPath,
                            realAuthNonApiErrorThenInternalCreate: nonApiCondTables.consent!.length,
                        }
                    })(),
                    serialStatusCheck: {
                        serialTrue: await runSerialSignupStatusCase(mods, {
                            advanced: { database: { generateId: 'serial' } },
                        }),
                        serialUuid: await runSerialSignupStatusCase(mods, {
                            advanced: { database: { generateId: 'uuid' } },
                        }),
                        noGenerateId: await runSerialSignupStatusCase(mods, { advanced: { database: {} } }),
                        noDatabase: await runSerialSignupStatusCase(mods, { advanced: {} }),
                        noAdvanced: await runSerialSignupStatusCase(mods, {}),
                        noOptions: await runSerialSignupStatusCase(mods, undefined),
                    },
                }
            }

            observe('boundary', {
                outsideAlsCreateUserConsentCount,
                outsideAlsCreateUserThrew,
                outsideAlsBeforeHookThrew,
                nestedCreateUserNoDupConsentCount,
                sharedAlsDupThenOmitConsentCount,
                txRollbackAndOutputDegraded,
                afterHookAndUserBinding,
            })
        } catch (error) {
            observe('boundary', { unexpectedError: errorClass(error) })
        }
    },
    check: traceCheck('signup/boundaries-and-request-state'),
    calibrations: [
        {
            name: 'outside-request createUser throws on missing ALS',
            law: 'signup/boundaries-and-request-state',
            history: { constructed: 'request-state-als-isolation' },
            corrupt: (trace) =>
                replaceAt(trace, 'boundary', (v) => ({
                    ...(v as Record<string, unknown>),
                    outsideAlsBeforeHookThrew: true,
                })),
        },
        {
            name: 'exact effectiveAt timestamp rejected as future',
            law: 'signup/boundaries-and-request-state',
            history: { constructed: 'exact-release-and-null-body' },
            corrupt: (trace) =>
                replaceAt(trace, 'boundary', (v) => ({
                    ...(v as Record<string, unknown>),
                    acceptedAtBoundaryStatus: 409,
                })),
        },
    ],
})
