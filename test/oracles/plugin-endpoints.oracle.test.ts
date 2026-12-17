import { hasRequestState, runWithRequestState } from '@better-auth/core/context'
/*
This oracle owns Better Auth plugin assembly, Zod endpoint request schemas, `respond()` transport/CORS encoding,
session boundaries (`getAuthoritativeSessionFromCtx` / `getSessionFromCtx`), user hydration, and `isSerialId`
propagation across all 9 endpoints in `packages/better-consent/src/index.ts`.

```ts
const plugin = consent({
  documents: { terms: { version: '1.0' } },
  releases: { enabled: true },
})
```

The laws.
1. `index/body-schemas-and-plugin-assembly`: All 8 Zod body schemas accept valid bounds and reject out-of-range,
   malformed, or unknown strict-object keys; `consent()` re-exports helpers cleanly, attaches `hooks.before` /
   `hooks.after` / release endpoints conditionally by config, and `init()` validates plugin ordering and wires
   `databaseHooks.user.create.after` when signup capture is active.
2. `index/endpoints-respond-and-session-boundaries`: `respond()` bypasses headers when `ctx.request` is absent,
   sets `x-better-consent-dates` and merges `access-control-expose-headers` case-insensitively when present, throws
   `500 CONSENT_TRANSPORT_LIMIT` on non-mutation overflow, and degrades oversized `{ isMutation: true }` responses;
   `acceptConsent`/`revokeConsent` enforce authoritative stateful session lookups; `assertConsent` and
   `getUserConsentStatus` resolve fallback sessions/explicit contexts/user records/timestamps accurately; and
   `isSerialId` breaks same-millisecond `'9'` vs `'10'` ties across all endpoints.

How the oracle knows.
Independent specification models predict Zod validation booleans, plugin metadata, HTTP/header outcomes, `user`
adapter lookups, and same-ms tie-break results directly from generated histories against `consent()` endpoints
driven in-memory with `createMemoryDb()`.

Limits.
End-to-end HTTP adapter routing and Miniflare D1 are tested in `test/integration/*.test.ts`.
*/
import type { DBAdapter } from '@better-auth/core/db/adapter'
import { oracleProperty } from '@tanstack/oracles'
import type { BetterAuthPlugin } from 'better-auth'
import { createAuthMiddleware } from 'better-auth/api'
import * as fc from 'fast-check'

import {
    isHardcodedSafelistPath,
    shouldEnforcePath,
    validatePluginOrder,
} from '../../packages/better-consent/src/enforce'
import { userReference } from '../../packages/better-consent/src/schema'
import type { ConsentContextInput } from '../../packages/better-consent/src/types'
import { consentDateHeader } from '../../packages/better-consent/src/wire'
import {
    createMemoryDb,
    errorClass,
    replaceAt,
    SEEDS,
    serializeValue,
    traceCheck,
    weighted,
    type Entry,
    type Observe,
} from './support'

type IndexModule = typeof import('../../packages/better-consent/src/index')
async function loadIndex(observe: Observe): Promise<IndexModule | undefined> {
    try {
        return await import('../../packages/better-consent/src/index')
    } catch (error) {
        observe('module load', { threw: errorClass(error) })
        return undefined
    }
}

function outcomeDetailed(run: () => unknown) {
    try {
        return { returned: serializeValue(run()) }
    } catch (error) {
        return {
            threw: errorClass(error),
            message: error instanceof Error ? error.message : String(error),
        }
    }
}

async function settledDetailed(run: () => Promise<unknown>) {
    try {
        return { returned: serializeValue(await run()) }
    } catch (error) {
        if (error && typeof error === 'object' && 'statusCode' in error && 'body' in error) {
            const apiErr = error as { statusCode: number; body?: { code?: unknown; message?: unknown } }
            return {
                threw: errorClass(error),
                statusCode: apiErr.statusCode,
                code: typeof apiErr.body?.code === 'string' ? apiErr.body.code : null,
                message: typeof apiErr.body?.message === 'string' ? apiErr.body.message : errorClass(error),
            }
        }
        return {
            threw: errorClass(error),
            message: error instanceof Error ? error.message : String(error),
        }
    }
}

type SchemaTarget =
    | 'accept'
    | 'revoke'
    | 'assert'
    | 'getUserStatus'
    | 'listUserConsents'
    | 'transferUserConsents'
    | 'publishRelease'
    | 'listReleases'

type SchemaCase =
    | 'valid-min'
    | 'valid-max'
    | 'empty-id'
    | 'over-id'
    | 'over-ver'
    | 'over-var'
    | 'over-rev'
    | 'empty-docs'
    | 'limit-0'
    | 'limit-float'
    | 'limit-101'
    | 'cursor-0'
    | 'cursor-1025'
    | 'bad-action'
    | 'extra-outer-key'
    | 'extra-inner-key'
    | 'bad-now'
    | 'omitted-assert'
    | 'nullable-opt'
    | 'rev-map-bad-key'
    | 'rev-map-bad-val'

interface AssemblyAndSchemaHistory {
    readonly op: 'schemas' | 'assembly'
    readonly target: SchemaTarget
    readonly schemaCase: SchemaCase
    readonly enforceEnabled: boolean
    readonly signupMode: 'off' | 'accept' | 'require'
    readonly releasesEnabled: boolean
    readonly bearerAfter: boolean
    readonly invokeAfterInAls: boolean
}

const ASSEMBLY_STATES = [
    'schema-accepted',
    'schema-rejected',
    'init-bearer-rejected',
    'init-signup-wired',
    'releases-endpoints-exposed',
] as const
type AssemblyState = (typeof ASSEMBLY_STATES)[number]

const assemblyArb: fc.Arbitrary<AssemblyAndSchemaHistory> = fc.record({
    op: weighted([3, fc.constant<'schemas'>('schemas')], [2, fc.constant<'assembly'>('assembly')]),
    target: fc.constantFrom<SchemaTarget>(
        'accept',
        'revoke',
        'assert',
        'getUserStatus',
        'listUserConsents',
        'transferUserConsents',
        'publishRelease',
        'listReleases',
    ),
    schemaCase: fc.constantFrom<SchemaCase>(
        'valid-min',
        'valid-max',
        'empty-id',
        'over-id',
        'over-ver',
        'over-var',
        'over-rev',
        'empty-docs',
        'limit-0',
        'limit-float',
        'limit-101',
        'cursor-0',
        'cursor-1025',
        'bad-action',
        'extra-outer-key',
        'extra-inner-key',
        'bad-now',
        'omitted-assert',
        'nullable-opt',
        'rev-map-bad-key',
        'rev-map-bad-val',
    ),
    enforceEnabled: fc.boolean(),
    signupMode: fc.constantFrom<'off' | 'accept' | 'require'>('off', 'accept', 'require'),
    releasesEnabled: fc.boolean(),
    bearerAfter: fc.boolean(),
    invokeAfterInAls: fc.boolean(),
})

function buildSchemaPayload(target: SchemaTarget, c: SchemaCase): { payload: unknown; expectedValid: boolean } {
    const idMin = c === 'empty-id' ? '' : c === 'over-id' ? 'i'.repeat(257) : c === 'valid-max' ? 'i'.repeat(256) : 'a'
    const ver = c === 'over-ver' ? 'v'.repeat(129) : c === 'valid-max' ? 'v'.repeat(128) : 'v'
    const variantVal =
        c === 'over-var' ? 'x'.repeat(65) : c === 'valid-max' ? 'x'.repeat(64) : c === 'nullable-opt' ? null : 'en'
    const revVal =
        c === 'over-rev' ? 'r'.repeat(513) : c === 'valid-max' ? 'r'.repeat(512) : c === 'nullable-opt' ? null : 'h'

    switch (target) {
        case 'accept': {
            if (c === 'empty-docs') return { payload: { documents: [] }, expectedValid: false }
            const item: Record<string, unknown> = {
                document: idMin,
                version: ver,
                variant: variantVal,
                revision: revVal,
                ...(c === 'extra-inner-key' ? { extra: 1 } : {}),
            }
            const payload: Record<string, unknown> = {
                documents: [item],
                ...(c === 'extra-outer-key' ? { extra: 1 } : {}),
            }
            const valid = ![
                'empty-id',
                'over-id',
                'over-ver',
                'over-var',
                'over-rev',
                'extra-outer-key',
                'extra-inner-key',
            ].includes(c)
            return { payload, expectedValid: valid }
        }
        case 'revoke': {
            if (c === 'empty-docs') return { payload: { documents: [] }, expectedValid: false }
            const item: Record<string, unknown> = {
                document: idMin,
                ...(c === 'nullable-opt' ? {} : { version: ver }),
                variant: variantVal,
                revision: revVal,
                ...(c === 'extra-inner-key' ? { extra: 1 } : {}),
            }
            const payload: Record<string, unknown> = {
                documents: [item],
                ...(c === 'extra-outer-key' ? { extra: 1 } : {}),
            }
            const valid = ![
                'empty-id',
                'over-id',
                'over-ver',
                'over-var',
                'over-rev',
                'extra-outer-key',
                'extra-inner-key',
            ].includes(c)
            return { payload, expectedValid: valid }
        }
        case 'assert': {
            if (c === 'omitted-assert') return { payload: undefined, expectedValid: true }
            const payload: Record<string, unknown> = {
                userId: idMin,
                scope: c === 'empty-id' ? '' : c === 'over-id' ? 's'.repeat(257) : 's',
                documents: [idMin],
                scopes: [idMin],
                includeGracePeriod: c === 'valid-max',
                ...(c === 'extra-outer-key' ? { extra: 1 } : {}),
            }
            const valid = !['empty-id', 'over-id', 'extra-outer-key'].includes(c)
            return { payload, expectedValid: valid }
        }
        case 'getUserStatus': {
            const now =
                c === 'bad-now'
                    ? 'not-iso'
                    : c === 'valid-max'
                      ? '2026-06-01T00:00:00.000Z'
                      : c === 'nullable-opt'
                        ? undefined
                        : new Date(1000)
            const payload: Record<string, unknown> = {
                userId: idMin,
                ...(now !== undefined ? { now } : {}),
                ...(c === 'extra-outer-key' ? { extra: 1 } : {}),
            }
            const valid = !['empty-id', 'over-id', 'bad-now', 'extra-outer-key'].includes(c)
            return { payload, expectedValid: valid }
        }
        case 'listUserConsents': {
            const limit =
                c === 'limit-0' ? 0 : c === 'limit-float' ? 1.5 : c === 'limit-101' ? 101 : c === 'valid-max' ? 100 : 1
            const cursor =
                c === 'cursor-0'
                    ? ''
                    : c === 'cursor-1025'
                      ? 'c'.repeat(1025)
                      : c === 'valid-max'
                        ? 'c'.repeat(1024)
                        : 'c'
            const action = c === 'bad-action' ? 'other' : c === 'valid-max' ? 'revoke' : 'accept'
            const payload: Record<string, unknown> = {
                userId: idMin,
                document: idMin,
                action,
                limit,
                cursor,
                ...(c === 'extra-outer-key' ? { extra: 1 } : {}),
            }
            const valid = ![
                'empty-id',
                'over-id',
                'limit-0',
                'limit-float',
                'limit-101',
                'cursor-0',
                'cursor-1025',
                'bad-action',
                'extra-outer-key',
            ].includes(c)
            return { payload, expectedValid: valid }
        }
        case 'transferUserConsents': {
            const payload: Record<string, unknown> = {
                fromUserId: idMin,
                toUserId: idMin,
                documents: [idMin],
                ...(c === 'extra-outer-key' ? { extra: 1 } : {}),
            }
            const valid = !['empty-id', 'over-id', 'extra-outer-key'].includes(c)
            return { payload, expectedValid: valid }
        }
        case 'publishRelease': {
            const revMap =
                c === 'nullable-opt'
                    ? null
                    : c === 'rev-map-bad-key'
                      ? { ['k'.repeat(65)]: 'h' }
                      : c === 'rev-map-bad-val'
                        ? { en: 'v'.repeat(513) }
                        : { [variantVal ?? 'en']: revVal ?? 'h' }
            const effectiveAt =
                c === 'bad-now' ? 12345 : c === 'valid-max' ? '2026-06-01T00:00:00.000Z' : new Date(1000)
            const enforceAt = c === 'bad-now' ? 'bad' : c === 'nullable-opt' ? null : '2026-07-01T00:00:00.000Z'
            const payload: Record<string, unknown> = {
                document: idMin,
                version: ver,
                revision: revVal,
                revisions: revMap,
                effectiveAt,
                enforceAt,
                ...(c === 'valid-max' ? { fields: { note: 'v2' } } : {}),
                ...(c === 'extra-outer-key' ? { extra: 1 } : {}),
            }
            const valid = ![
                'empty-id',
                'over-id',
                'over-ver',
                'over-var',
                'over-rev',
                'bad-now',
                'rev-map-bad-key',
                'rev-map-bad-val',
                'extra-outer-key',
            ].includes(c)
            return { payload, expectedValid: valid }
        }
        case 'listReleases': {
            const limit =
                c === 'limit-0' ? 0 : c === 'limit-float' ? 2.5 : c === 'limit-101' ? 101 : c === 'valid-max' ? 100 : 1
            const cursor =
                c === 'cursor-0'
                    ? ''
                    : c === 'cursor-1025'
                      ? 'c'.repeat(1025)
                      : c === 'valid-max'
                        ? 'c'.repeat(1024)
                        : 'c'
            const payload: Record<string, unknown> = {
                document: idMin,
                limit,
                cursor,
                ...(c === 'extra-outer-key' ? { extra: 1 } : {}),
            }
            const valid = ![
                'empty-id',
                'over-id',
                'limit-0',
                'limit-float',
                'limit-101',
                'cursor-0',
                'cursor-1025',
                'extra-outer-key',
            ].includes(c)
            return { payload, expectedValid: valid }
        }
        default: {
            const impossible: never = target
            throw new Error(`Unhandled schema target: ${String(impossible)}`)
        }
    }
}

function modelAssembly(h: AssemblyAndSchemaHistory): readonly Entry[] {
    if (h.op === 'schemas') {
        const { expectedValid } = buildSchemaPayload(h.target, h.schemaCase)
        return [
            [
                'schemaValid',
                { target: h.target, schemaCase: h.schemaCase, outcome: { returned: { valid: expectedValid } } },
            ],
        ]
    }
    const signupActive = h.signupMode !== 'off'
    const beforeCount = (h.enforceEnabled ? 1 : 0) + (signupActive ? 1 : 0)
    const afterCount = signupActive ? 1 : 0
    return [
        [
            'assembly',
            {
                returned: {
                    reexportsMatch: true,
                    id: 'consent',
                    sameOptionsRef: true,
                    hasSchema: true,
                    hasInfer: true,
                    hasHooks: beforeCount > 0,
                    hasBeforeHooks: beforeCount > 0,
                    hasAfterHooks: afterCount > 0,
                    beforeCount,
                    afterCount,
                    hasReleaseEndpoints: h.releasesEnabled,
                    endpointMethodsAndPathsOk: true,
                    initOutcome: h.bearerAfter
                        ? {
                              threw: 'BetterAuthError',
                              message:
                                  'better-consent must be registered AFTER "bearer" in Better Auth plugins (e.g. plugins: [bearer(), consent(...)]) so request headers are resolved before consent enforcement runs.',
                          }
                        : signupActive
                          ? { returned: { wiredAfterHook: true, createdConsentCount: h.invokeAfterInAls ? 1 : 0 } }
                          : { returned: { returnedUndefined: true } },
                },
            },
        ],
    ]
}

function reachAssembly(h: AssemblyAndSchemaHistory): readonly AssemblyState[] {
    const out: AssemblyState[] = []
    if (h.op === 'schemas') {
        out.push(buildSchemaPayload(h.target, h.schemaCase).expectedValid ? 'schema-accepted' : 'schema-rejected')
    } else {
        if (h.bearerAfter) out.push('init-bearer-rejected')
        if (!h.bearerAfter && h.signupMode !== 'off' && h.invokeAfterInAls) out.push('init-signup-wired')
        if (h.releasesEnabled) out.push('releases-endpoints-exposed')
    }
    return out
}

oracleProperty<AssemblyAndSchemaHistory, readonly Entry[]>({
    id: 'index/body-schemas-and-plugin-assembly',
    owns: ['packages/better-consent/src/index.ts'],
    law: {
        statement:
            'All 8 Zod body schemas accept valid bounds and reject out-of-range/unknown keys; consent() re-exports helpers, exposes release endpoints iff releases.enabled, attaches before/after hooks conditionally, validates plugin ordering in init(), and delegates signup databaseHooks.user.create.after.',
        authority: 'Spec §2 & §5 Better Auth plugin wiring and endpoint schemas.',
        limits: 'Tests schema safeParse and consent().init() directly.',
    },
    histories: {
        arbitrary: assemblyArb,
        runs: 60,
        fixedSeeds: SEEDS,
        states: ASSEMBLY_STATES,
        constructed: [
            {
                name: 'schema-accept-valid-min',
                enters: ['schema-accepted'],
                build: () => ({
                    op: 'schemas',
                    target: 'accept',
                    schemaCase: 'valid-min',
                    enforceEnabled: false,
                    signupMode: 'off',
                    releasesEnabled: false,
                    bearerAfter: false,
                    invokeAfterInAls: false,
                }),
            },
            {
                name: 'schema-publish-release-valid-max',
                enters: ['schema-accepted'],
                build: () => ({
                    op: 'schemas',
                    target: 'publishRelease',
                    schemaCase: 'valid-max',
                    enforceEnabled: false,
                    signupMode: 'off',
                    releasesEnabled: true,
                    bearerAfter: false,
                    invokeAfterInAls: false,
                }),
            },
            {
                name: 'schema-accept-empty-docs-rejected',
                enters: ['schema-rejected'],
                build: () => ({
                    op: 'schemas',
                    target: 'accept',
                    schemaCase: 'empty-docs',
                    enforceEnabled: false,
                    signupMode: 'off',
                    releasesEnabled: false,
                    bearerAfter: false,
                    invokeAfterInAls: false,
                }),
            },
            {
                name: 'all-off-assembly',
                enters: [],
                build: () => ({
                    op: 'assembly',
                    target: 'accept',
                    schemaCase: 'valid-min',
                    enforceEnabled: false,
                    signupMode: 'off',
                    releasesEnabled: false,
                    bearerAfter: false,
                    invokeAfterInAls: false,
                }),
            },
            {
                name: 'all-on-signup-wired',
                enters: ['init-signup-wired', 'releases-endpoints-exposed'],
                build: () => ({
                    op: 'assembly',
                    target: 'accept',
                    schemaCase: 'valid-min',
                    enforceEnabled: true,
                    signupMode: 'accept',
                    releasesEnabled: true,
                    bearerAfter: false,
                    invokeAfterInAls: true,
                }),
            },
            {
                name: 'enforce-without-signup-assembly',
                enters: [],
                build: () => ({
                    op: 'assembly',
                    target: 'accept',
                    schemaCase: 'valid-min',
                    enforceEnabled: true,
                    signupMode: 'off',
                    releasesEnabled: false,
                    bearerAfter: false,
                    invokeAfterInAls: false,
                }),
            },
            {
                name: 'bearer-after-rejected',
                enters: ['init-bearer-rejected'],
                build: () => ({
                    op: 'assembly',
                    target: 'accept',
                    schemaCase: 'valid-min',
                    enforceEnabled: false,
                    signupMode: 'off',
                    releasesEnabled: false,
                    bearerAfter: true,
                    invokeAfterInAls: false,
                }),
            },
        ],
    },
    reached: reachAssembly,
    model: modelAssembly,
    driver: async (h, observe) => {
        const mod = await loadIndex(observe)
        if (!mod) return

        if (h.op === 'schemas') {
            const { payload } = buildSchemaPayload(h.target, h.schemaCase)
            observe('schemaValid', {
                target: h.target,
                schemaCase: h.schemaCase,
                outcome: outcomeDetailed(() => {
                    const plugin = mod.consent({
                        documents: { terms: { version: '1.0' } },
                        releases: { enabled: true },
                    })
                    const eps = plugin.endpoints as Record<
                        string,
                        { options?: { body?: { safeParse: (v: unknown) => { success: boolean } } } }
                    >
                    const keyMap: Record<SchemaTarget, string> = {
                        accept: 'acceptConsent',
                        revoke: 'revokeConsent',
                        assert: 'assertConsent',
                        getUserStatus: 'getUserConsentStatus',
                        listUserConsents: 'listUserConsents',
                        transferUserConsents: 'transferUserConsents',
                        publishRelease: 'publishConsentRelease',
                        listReleases: 'listConsentReleases',
                    }
                    const schema = eps[keyMap[h.target]]?.options?.body
                    return { valid: schema ? schema.safeParse(payload).success : null }
                }),
            })
            return
        }

        const pluginOpts = {
            documents: { terms: { version: '1.0', required: false, revocable: true } },
            ...(h.enforceEnabled ? { enforce: { enabled: true } } : {}),
            ...(h.signupMode !== 'off' ? { signup: { mode: h.signupMode } } : { signup: { mode: 'off' as const } }),
            ...(h.releasesEnabled ? { releases: { enabled: true } } : {}),
        }
        const assemblyOutcome = await settledDetailed(async () => {
            const plugin = mod.consent(pluginOpts)
            const reexportsMatch =
                mod.isHardcodedSafelistPath === isHardcodedSafelistPath &&
                mod.shouldEnforcePath === shouldEnforcePath &&
                mod.validatePluginOrder === validatePluginOrder &&
                mod.userReference === userReference &&
                mod.consentDateHeader === consentDateHeader

            const eps = plugin.endpoints as Record<
                string,
                { path?: string; options?: { method?: string; metadata?: { noStore?: boolean } } }
            >
            const endpointMethodsAndPathsOk =
                eps.getConsentStatus?.path === '/consent/status' &&
                eps.getConsentStatus?.options?.method === 'GET' &&
                eps.getConsentStatus?.options?.metadata?.noStore === true &&
                eps.acceptConsent?.path === '/consent/accept' &&
                eps.acceptConsent?.options?.method === 'POST' &&
                eps.acceptConsent?.options?.metadata?.noStore === true &&
                eps.revokeConsent?.path === '/consent/revoke' &&
                eps.revokeConsent?.options?.method === 'POST' &&
                eps.revokeConsent?.options?.metadata?.noStore === true &&
                eps.assertConsent?.options?.method === 'POST' &&
                eps.getUserConsentStatus?.options?.method === 'POST' &&
                eps.listUserConsents?.options?.method === 'POST' &&
                eps.transferUserConsents?.options?.method === 'POST' &&
                (!h.releasesEnabled ||
                    (eps.publishConsentRelease?.options?.method === 'POST' &&
                        eps.listConsentReleases?.options?.method === 'POST'))

            const db = createMemoryDb()
            const initOutcome = await settledDetailed(async () => {
                const pluginsList = h.bearerAfter
                    ? [{ id: 'consent' }, { id: 'bearer' }]
                    : [{ id: 'bearer' }, { id: 'consent' }]
                const initRes = plugin.init({
                    adapter: db.adapter,
                    logger: { error: () => {}, warn: () => {}, info: () => {}, debug: () => {} },
                    options: { plugins: pluginsList },
                } as unknown as Parameters<NonNullable<typeof plugin.init>>[0])
                if (initRes === undefined) return { returnedUndefined: true }
                const dbAfter = initRes.options.databaseHooks.user.create.after
                if (h.invokeAfterInAls) {
                    const beforeHookFn = (
                        plugin as { hooks?: { before?: { handler: (input: unknown) => Promise<unknown> }[] } }
                    ).hooks?.before?.at(-1)?.handler
                    await runWithRequestState(new WeakMap(), async () => {
                        if (await hasRequestState()) {
                            await beforeHookFn?.({
                                path: '/sign-up/email',
                                headers: new Headers(),
                                body: {
                                    email: 'u@example.com',
                                    consent: [{ document: 'terms', version: '1.0' }],
                                },
                                context: { adapter: db.adapter },
                            })
                        }
                        await dbAfter({
                            id: 'u_created',
                            email: 'u@example.com',
                            name: 'U',
                            emailVerified: false,
                            createdAt: new Date(1000),
                            updatedAt: new Date(1000),
                        })
                    })
                }
                return {
                    wiredAfterHook: typeof dbAfter === 'function',
                    createdConsentCount: db.snapshot('consent').length,
                }
            })

            const pHooks = (plugin as { hooks?: { before?: unknown[]; after?: unknown[] } }).hooks
            return {
                reexportsMatch,
                id: plugin.id,
                sameOptionsRef: plugin.options === (pluginOpts as unknown),
                hasSchema: Boolean((plugin as { schema?: { consent?: unknown } }).schema?.consent),
                hasInfer: '$Infer' in plugin,
                hasHooks: pHooks !== undefined,
                hasBeforeHooks: pHooks !== undefined && 'before' in pHooks,
                hasAfterHooks: pHooks !== undefined && 'after' in pHooks,
                beforeCount: pHooks?.before?.length ?? 0,
                afterCount: pHooks?.after?.length ?? 0,
                hasReleaseEndpoints:
                    'publishConsentRelease' in plugin.endpoints && 'listConsentReleases' in plugin.endpoints,
                endpointMethodsAndPathsOk,
                initOutcome,
            }
        })

        observe('assembly', assemblyOutcome)
    },
    check: traceCheck('index/body-schemas-and-plugin-assembly'),
    calibrations: [
        {
            name: 'bearer after consent rejected in init',
            law: 'index/body-schemas-and-plugin-assembly',
            history: { constructed: 'bearer-after-rejected' },
            corrupt: (trace) =>
                replaceAt(trace, 'assembly', (v) => ({
                    returned: {
                        ...(v as { returned: Record<string, unknown> }).returned,
                        initOutcome: { returnedUndefined: true },
                    },
                })),
        },
        {
            name: 'releases disabled hides release endpoints',
            law: 'index/body-schemas-and-plugin-assembly',
            history: { constructed: 'all-off-assembly' },
            corrupt: (trace) =>
                replaceAt(trace, 'assembly', (v) => ({
                    returned: {
                        ...(v as { returned: Record<string, unknown> }).returned,
                        hasReleaseEndpoints: true,
                    },
                })),
        },
    ],
})

type ReqMode =
    | 'no-request'
    | 'with-request-clean'
    | 'with-request-pre-empty'
    | 'with-request-pre-comma'
    | 'with-request-pre-duplicate-case'
    | 'status-too-large'
    | 'mutation-degraded'

type SessionMode =
    | 'valid'
    | 'stateful-clears-cached'
    | 'stateless-uses-cached'
    | 'null'
    | 'missing-session-obj'
    | 'missing-user-obj'
    | 'no-session-user-id'
    | 'no-user-id'
type BodySessionKind = 'none' | 'valid' | 'missing-user'
type SelectorMode = 'docs' | 'scope-only' | 'scopes-only' | 'grace'
type SerialKind = 'missing-options' | 'missing-advanced' | 'missing-database' | 'other-gen' | 'serial'
type ContextPass = 'omitted' | 'explicit-undef' | 'explicit-obj'
type NowKind = 'omitted' | 'date' | 'iso'

type EndpointRuntimeHistory =
    | {
          readonly op: 'respond-and-auth'
          readonly reqMode: ReqMode
          readonly sessionMode: SessionMode
          readonly serialKind: SerialKind
      }
    | {
          readonly op: 'assert-and-user-status'
          readonly endpoint: 'assert' | 'getUserStatus'
          readonly bodyOmitted: boolean
          readonly bodySessionKind: BodySessionKind
          readonly hasBodyUserId: boolean
          readonly hasHeaders: boolean
          readonly ctxSessionExists: boolean
          readonly hasBodyUser: boolean
          readonly contextPass: ContextPass
          readonly hasContextOpt: boolean
          readonly hasLegacyOpt: boolean
          readonly nowKind: NowKind
          readonly serial: boolean
          readonly selectorMode: SelectorMode
      }

const RUNTIME_STATES = [
    'respond-no-request',
    'respond-cors-merged',
    'respond-limit-500',
    'respond-mutation-degraded',
    'auth-401',
    'assert-body-omitted',
    'assert-db-user-loaded',
    'serial-tiebreak-verified',
] as const
type RuntimeState = (typeof RUNTIME_STATES)[number]

const endpointRuntimeArb: fc.Arbitrary<EndpointRuntimeHistory> = weighted(
    [
        1,
        fc.record({
            op: fc.constant('respond-and-auth' as const),
            reqMode: fc.constantFrom<ReqMode>(
                'no-request',
                'with-request-clean',
                'with-request-pre-empty',
                'with-request-pre-comma',
                'with-request-pre-duplicate-case',
                'status-too-large',
                'mutation-degraded',
            ),
            sessionMode: fc.constantFrom<SessionMode>(
                'valid',
                'stateful-clears-cached',
                'stateless-uses-cached',
                'null',
                'missing-session-obj',
                'missing-user-obj',
                'no-session-user-id',
                'no-user-id',
            ),
            serialKind: fc.constantFrom<SerialKind>(
                'missing-options',
                'missing-advanced',
                'missing-database',
                'other-gen',
                'serial',
            ),
        }),
    ],
    [
        1,
        fc.record({
            op: fc.constant('assert-and-user-status' as const),
            endpoint: fc.constantFrom<'assert' | 'getUserStatus'>('assert', 'getUserStatus'),
            bodyOmitted: fc.boolean(),
            bodySessionKind: fc.constantFrom<BodySessionKind>('none', 'valid', 'missing-user'),
            hasBodyUserId: fc.boolean(),
            hasHeaders: fc.boolean(),
            ctxSessionExists: fc.boolean(),
            hasBodyUser: fc.boolean(),
            contextPass: fc.constantFrom<ContextPass>('omitted', 'explicit-undef', 'explicit-obj'),
            hasContextOpt: fc.boolean(),
            hasLegacyOpt: fc.boolean(),
            nowKind: fc.constantFrom<NowKind>('omitted', 'date', 'iso'),
            serial: fc.boolean(),
            selectorMode: fc.constantFrom<SelectorMode>('docs', 'scope-only', 'scopes-only', 'grace'),
        }),
    ],
)

type DirectEndpointFn = ((input: Record<string, unknown>) => Promise<unknown>) & {
    options: { use?: unknown[] | undefined }
}

const PRE_EXPOSED_HEADER: Record<ReqMode, string | null> = {
    'no-request': null,
    'with-request-clean': null,
    'with-request-pre-empty': '',
    'with-request-pre-comma': 'X-Custom, , X-Other ',
    'with-request-pre-duplicate-case': 'X-Custom, X-Better-Consent-Dates',
    'status-too-large': null,
    'mutation-degraded': null,
}

const EXPECTED_EXPOSED: Record<ReqMode, string | null> = {
    'no-request': null,
    'with-request-clean': consentDateHeader,
    'with-request-pre-empty': consentDateHeader,
    'with-request-pre-comma': `X-Custom, X-Other, ${consentDateHeader}`,
    'with-request-pre-duplicate-case': 'X-Custom, X-Better-Consent-Dates',
    'status-too-large': consentDateHeader,
    'mutation-degraded': consentDateHeader,
}

function modelEndpointRuntime(h: EndpointRuntimeHistory): readonly Entry[] {
    if (h.op === 'respond-and-auth') {
        const hasReq = h.reqMode !== 'no-request'
        const isSerial = h.serialKind === 'serial'
        const authPasses = h.sessionMode === 'valid' || h.sessionMode === 'stateless-uses-cached'
        const badSessionOutcome = {
            threw: 'APIError',
            statusCode: 401,
            code: 'UNAUTHORIZED',
            message: 'Unauthorized',
        }
        const statusHasUser = h.sessionMode !== 'null' && h.sessionMode !== 'missing-user-obj'
        const statusHasSess = h.sessionMode !== 'null'
        const statusResult =
            hasReq && h.reqMode === 'status-too-large'
                ? {
                      threw: 'APIError',
                      statusCode: 500,
                      code: 'CONSENT_TRANSPORT_LIMIT',
                      message: 'Consent date metadata exceeds 8 KiB; reduce custom date fields or document count',
                  }
                : {
                      returned: {
                          marketingRevokedUnderTiebreak:
                              !statusHasUser || h.sessionMode === 'no-user-id' ? true : isSerial,
                          ctxActiveApplicable: statusHasUser && statusHasSess,
                          ctxAnonApplicable: !statusHasUser && !statusHasSess,
                          hasDateHeader: hasReq,
                          exposedHeader: EXPECTED_EXPOSED[h.reqMode],
                      },
                  }
        const missingOptsCrash = h.serialKind === 'missing-options' && h.sessionMode !== 'stateful-clears-cached'
        const missingOptsOutcome = {
            threw: 'TypeError',
            message: "Cannot read properties of undefined (reading 'database')",
        }
        const acceptMutated = isSerial
        const acceptDegraded =
            hasReq && ((h.reqMode === 'mutation-degraded' && acceptMutated) || h.reqMode === 'status-too-large')
        const acceptOutcome = missingOptsCrash
            ? missingOptsOutcome
            : !authPasses
              ? badSessionOutcome
              : {
                    returned: {
                        output: acceptDegraded ? 'failed' : 'ok',
                        recordsNull: acceptDegraded,
                        changed: acceptMutated,
                        headerWasCloned: true,
                        hasDateHeader: hasReq,
                        exposedHeader: EXPECTED_EXPOSED[h.reqMode],
                    },
                }
        const revokeMutated = !isSerial
        const revokeDegraded =
            hasReq && ((h.reqMode === 'mutation-degraded' && revokeMutated) || h.reqMode === 'status-too-large')
        const revokeOutcome = missingOptsCrash
            ? missingOptsOutcome
            : !authPasses
              ? badSessionOutcome
              : {
                    returned: {
                        output: revokeDegraded ? 'failed' : 'ok',
                        recordsNull: revokeDegraded,
                        changed: revokeMutated,
                        headerWasCloned: true,
                        hasDateHeader: hasReq,
                        exposedHeader: EXPECTED_EXPOSED[h.reqMode],
                    },
                }
        return [
            [
                'runtime',
                {
                    status: statusResult,
                    accept: acceptOutcome,
                    revoke: revokeOutcome,
                    listUserRevFirst: { returned: isSerial },
                    transferSummary: {
                        returned: {
                            transferred: 2,
                            transferHeaderOk: true,
                            publishedVerOk: true,
                        },
                    },
                    transferTargetRevoked: { returned: isSerial },
                    releaseLatestVer: { returned: isSerial ? '2.0' : '1.0' },
                },
            ],
        ]
    }

    const explicitCtx = h.contextPass === 'explicit-obj'
    if (h.endpoint === 'assert') {
        const omit = h.bodyOmitted
        const hasBodySessObj = !omit && h.bodySessionKind !== 'none'
        const bodySessionUserId = !omit && h.bodySessionKind === 'valid'
        const bodyUserIdProvided = !omit && h.hasBodyUserId
        const fallbackSession = !hasBodySessObj && !bodyUserIdProvided && h.hasHeaders && h.ctxSessionExists
        const userId = bodyUserIdProvided ? 'u_body' : bodySessionUserId ? 'u_sess' : fallbackSession ? 'u_ctx' : null
        if (!userId) {
            return [
                [
                    'assertUser',
                    {
                        userFindOneCount: 0,
                        userFindOneTargetId: null,
                        outcome: { threw: 'APIError', statusCode: 401, code: 'UNAUTHORIZED', message: 'Unauthorized' },
                    },
                ],
            ]
        }
        const hasExplicitCtx = !omit && explicitCtx
        const hasInitialUser = (!omit && h.hasBodyUser) || bodySessionUserId || fallbackSession
        const needsDbUser = !hasInitialUser && ((!hasExplicitCtx && h.hasContextOpt) || h.hasLegacyOpt)
        const userHasCreatedAt = (!omit && h.hasBodyUser) || needsDbUser
        const docAcceptedByLegacy = h.hasLegacyOpt && userHasCreatedAt
        const docAcceptedByTiebreak = h.serial
        const missingDocs = omit
            ? !docAcceptedByTiebreak
                ? ['optDoc']
                : []
            : h.selectorMode === 'scope-only'
              ? ['altDoc1']
              : h.selectorMode === 'scopes-only'
                ? ['altDoc2']
                : h.selectorMode === 'grace'
                  ? ['graceDoc']
                  : [...(!docAcceptedByTiebreak ? ['optDoc'] : []), ...(!docAcceptedByLegacy ? ['legacyDoc'] : [])]
        const expectedForbidden = missingDocs.length > 0
        const hasSessionInService = hasBodySessObj || fallbackSession
        const outcome = expectedForbidden
            ? {
                  threw: 'APIError',
                  statusCode: 403,
                  code: 'CONSENT_REQUIRED',
                  message: `Consent required for: ${missingDocs.join(', ')}`,
              }
            : {
                  returned: {
                      hasLegacyAccepted: docAcceptedByLegacy,
                      acceptedByTiebreak: docAcceptedByTiebreak,
                      probeExplicit: hasExplicitCtx,
                      probeHdr: h.hasContextOpt && !hasExplicitCtx && h.hasHeaders,
                      probeSess: h.hasContextOpt && !hasExplicitCtx && hasSessionInService,
                  },
              }
        return [
            [
                'assertUser',
                {
                    userFindOneCount: needsDbUser ? 1 : 0,
                    userFindOneTargetId: needsDbUser ? userId : null,
                    outcome,
                },
            ],
        ]
    }

    const needsDbUser = !h.hasBodyUser && ((!explicitCtx && h.hasContextOpt) || h.hasLegacyOpt)
    const nowMs = h.nowKind === 'date' ? 1000 : h.nowKind === 'iso' ? Date.parse('2026-06-01T00:00:00.000Z') : null
    const effAfterNow = nowMs !== null && nowMs < 2000
    const docActive = !effAfterNow
    return [
        [
            'userStatus',
            {
                userFindOneCount: needsDbUser ? 1 : 0,
                userFindOneTargetId: needsDbUser ? 'u_target' : null,
                outcome: {
                    returned: {
                        docActive,
                        serialWinnerAccepted: h.serial,
                        sessNullOk: h.hasContextOpt && !explicitCtx,
                        hdrOk: h.hasContextOpt && !explicitCtx,
                        explicitCtxUsed: explicitCtx,
                        ctxUsedDbUser:
                            !explicitCtx && h.hasContextOpt && !h.hasBodyUser
                                ? 'from_db'
                                : explicitCtx
                                  ? 'explicit'
                                  : 'body_or_none',
                    },
                },
            },
        ],
    ]
}

function reachRuntime(h: EndpointRuntimeHistory): readonly RuntimeState[] {
    const out: RuntimeState[] = []
    if (h.op === 'respond-and-auth') {
        if (h.reqMode === 'no-request') out.push('respond-no-request')
        if (h.reqMode === 'with-request-pre-comma') out.push('respond-cors-merged')
        if (h.reqMode === 'status-too-large') out.push('respond-limit-500')
        if (h.reqMode === 'mutation-degraded') out.push('respond-mutation-degraded')
        if (
            h.sessionMode === 'stateful-clears-cached' ||
            h.sessionMode === 'null' ||
            h.sessionMode === 'missing-session-obj' ||
            h.sessionMode === 'missing-user-obj'
        ) {
            out.push('auth-401')
        }
        if (h.serialKind === 'serial') out.push('serial-tiebreak-verified')
    } else {
        if (h.endpoint === 'assert' && h.bodyOmitted) out.push('assert-body-omitted')
        if (
            !h.hasBodyUser &&
            h.bodySessionKind === 'none' &&
            h.contextPass !== 'explicit-obj' &&
            (h.hasContextOpt || h.hasLegacyOpt)
        ) {
            out.push('assert-db-user-loaded')
        }
        if (h.serial) out.push('serial-tiebreak-verified')
    }
    return out
}

function buildContextForSerial(
    adapter: unknown,
    serialKind: SerialKind,
    session: unknown,
    getSessionFn?: () => Promise<unknown>,
) {
    const options =
        serialKind === 'missing-options'
            ? undefined
            : serialKind === 'missing-advanced'
              ? {}
              : serialKind === 'missing-database'
                ? { advanced: {} }
                : serialKind === 'other-gen'
                  ? { advanced: { database: { generateId: 'uuid' } } }
                  : { advanced: { database: { generateId: 'serial' } } }
    return {
        adapter,
        logger: { error: () => {}, warn: () => {}, info: () => {}, debug: () => {} },
        session,
        ...(getSessionFn ? { getSessionFromCtx: getSessionFn } : {}),
        ...(options !== undefined ? { options } : {}),
    }
}

oracleProperty<EndpointRuntimeHistory, readonly Entry[]>({
    id: 'index/endpoints-respond-and-session-boundaries',
    owns: ['packages/better-consent/src/index.ts'],
    law: {
        statement:
            'respond() encodes dates and merges CORS headers iff ctx.request is set, throws 500 on non-mutation limits, and degrades oversized mutations; accept/revoke enforce authoritative sessions; assertConsent/getUserConsentStatus evaluate context/user hydration/timestamps; isSerialId breaks same-ms 9 vs 10 ties on every endpoint.',
        authority: 'Spec §3–§6 Plugin Endpoint Behavior & Wire Transport.',
        limits: 'Calls plugin endpoint handlers directly with in-memory adapter.',
    },
    histories: {
        arbitrary: endpointRuntimeArb,
        runs: 160,
        fixedSeeds: SEEDS,
        states: RUNTIME_STATES,
        constructed: [
            {
                name: 'respond-no-request',
                enters: ['respond-no-request'],
                build: () => ({
                    op: 'respond-and-auth',
                    reqMode: 'no-request',
                    sessionMode: 'valid',
                    serialKind: 'other-gen',
                }),
            },
            {
                name: 'respond-cors-merged',
                enters: ['respond-cors-merged'],
                build: () => ({
                    op: 'respond-and-auth',
                    reqMode: 'with-request-pre-comma',
                    sessionMode: 'stateless-uses-cached',
                    serialKind: 'other-gen',
                }),
            },
            {
                name: 'respond-limit-500',
                enters: ['respond-limit-500', 'serial-tiebreak-verified'],
                build: () => ({
                    op: 'respond-and-auth',
                    reqMode: 'status-too-large',
                    sessionMode: 'valid',
                    serialKind: 'serial',
                }),
            },
            {
                name: 'respond-mutation-degraded',
                enters: ['respond-mutation-degraded', 'serial-tiebreak-verified'],
                build: () => ({
                    op: 'respond-and-auth',
                    reqMode: 'mutation-degraded',
                    sessionMode: 'valid',
                    serialKind: 'serial',
                }),
            },
            {
                name: 'stateful-clears-cached-401',
                enters: ['auth-401'],
                build: () => ({
                    op: 'respond-and-auth',
                    reqMode: 'with-request-clean',
                    sessionMode: 'stateful-clears-cached',
                    serialKind: 'other-gen',
                }),
            },
            {
                name: 'respond-null-session-401',
                enters: ['auth-401'],
                build: () => ({
                    op: 'respond-and-auth',
                    reqMode: 'with-request-clean',
                    sessionMode: 'null',
                    serialKind: 'other-gen',
                }),
            },
            {
                name: 'respond-missing-session-obj-401',
                enters: ['auth-401'],
                build: () => ({
                    op: 'respond-and-auth',
                    reqMode: 'with-request-clean',
                    sessionMode: 'missing-session-obj',
                    serialKind: 'other-gen',
                }),
            },
            {
                name: 'respond-missing-user-obj-401',
                enters: ['auth-401'],
                build: () => ({
                    op: 'respond-and-auth',
                    reqMode: 'with-request-clean',
                    sessionMode: 'missing-user-obj',
                    serialKind: 'other-gen',
                }),
            },
            {
                name: 'assert-omitted-body-db-user',
                enters: ['assert-body-omitted', 'serial-tiebreak-verified'],
                build: () => ({
                    op: 'assert-and-user-status',
                    endpoint: 'assert',
                    bodyOmitted: true,
                    bodySessionKind: 'none',
                    hasBodyUserId: false,
                    hasHeaders: true,
                    ctxSessionExists: false,
                    hasBodyUser: false,
                    contextPass: 'omitted',
                    hasContextOpt: false,
                    hasLegacyOpt: true,
                    nowKind: 'omitted',
                    serial: true,
                    selectorMode: 'docs',
                }),
            },
            {
                name: 'assert-loads-db-user-for-legacy',
                enters: ['assert-db-user-loaded'],
                build: () => ({
                    op: 'assert-and-user-status',
                    endpoint: 'assert',
                    bodyOmitted: false,
                    bodySessionKind: 'none',
                    hasBodyUserId: true,
                    hasHeaders: false,
                    ctxSessionExists: false,
                    hasBodyUser: false,
                    contextPass: 'explicit-undef',
                    hasContextOpt: false,
                    hasLegacyOpt: true,
                    nowKind: 'omitted',
                    serial: false,
                    selectorMode: 'docs',
                }),
            },
            {
                name: 'assert-explicit-undef-loads-db-ctx',
                enters: ['assert-db-user-loaded', 'serial-tiebreak-verified'],
                build: () => ({
                    op: 'assert-and-user-status',
                    endpoint: 'assert',
                    bodyOmitted: false,
                    bodySessionKind: 'none',
                    hasBodyUserId: true,
                    hasHeaders: false,
                    ctxSessionExists: false,
                    hasBodyUser: false,
                    contextPass: 'explicit-undef',
                    hasContextOpt: true,
                    hasLegacyOpt: false,
                    nowKind: 'omitted',
                    serial: true,
                    selectorMode: 'docs',
                }),
            },
            {
                name: 'assert-explicit-obj-skips-db-and-passes-probes',
                enters: ['serial-tiebreak-verified'],
                build: () => ({
                    op: 'assert-and-user-status',
                    endpoint: 'assert',
                    bodyOmitted: false,
                    bodySessionKind: 'valid',
                    hasBodyUserId: false,
                    hasHeaders: true,
                    ctxSessionExists: false,
                    hasBodyUser: true,
                    contextPass: 'explicit-obj',
                    hasContextOpt: true,
                    hasLegacyOpt: true,
                    nowKind: 'omitted',
                    serial: true,
                    selectorMode: 'docs',
                }),
            },
            {
                name: 'assert-resolved-ctx-with-headers-and-session',
                enters: ['serial-tiebreak-verified'],
                build: () => ({
                    op: 'assert-and-user-status',
                    endpoint: 'assert',
                    bodyOmitted: false,
                    bodySessionKind: 'valid',
                    hasBodyUserId: false,
                    hasHeaders: true,
                    ctxSessionExists: false,
                    hasBodyUser: true,
                    contextPass: 'omitted',
                    hasContextOpt: true,
                    hasLegacyOpt: true,
                    nowKind: 'omitted',
                    serial: true,
                    selectorMode: 'docs',
                }),
            },
            {
                name: 'assert-no-ctx-no-legacy-skips-db',
                enters: ['serial-tiebreak-verified'],
                build: () => ({
                    op: 'assert-and-user-status',
                    endpoint: 'assert',
                    bodyOmitted: false,
                    bodySessionKind: 'none',
                    hasBodyUserId: true,
                    hasHeaders: false,
                    ctxSessionExists: false,
                    hasBodyUser: false,
                    contextPass: 'omitted',
                    hasContextOpt: false,
                    hasLegacyOpt: false,
                    nowKind: 'omitted',
                    serial: true,
                    selectorMode: 'docs',
                }),
            },
            {
                name: 'assert-scope-only',
                enters: [],
                build: () => ({
                    op: 'assert-and-user-status',
                    endpoint: 'assert',
                    bodyOmitted: false,
                    bodySessionKind: 'valid',
                    hasBodyUserId: false,
                    hasHeaders: true,
                    ctxSessionExists: false,
                    hasBodyUser: false,
                    contextPass: 'omitted',
                    hasContextOpt: false,
                    hasLegacyOpt: false,
                    nowKind: 'omitted',
                    serial: false,
                    selectorMode: 'scope-only',
                }),
            },
            {
                name: 'assert-scopes-only',
                enters: [],
                build: () => ({
                    op: 'assert-and-user-status',
                    endpoint: 'assert',
                    bodyOmitted: false,
                    bodySessionKind: 'valid',
                    hasBodyUserId: false,
                    hasHeaders: true,
                    ctxSessionExists: false,
                    hasBodyUser: false,
                    contextPass: 'omitted',
                    hasContextOpt: false,
                    hasLegacyOpt: false,
                    nowKind: 'omitted',
                    serial: false,
                    selectorMode: 'scopes-only',
                }),
            },
            {
                name: 'assert-grace-period',
                enters: [],
                build: () => ({
                    op: 'assert-and-user-status',
                    endpoint: 'assert',
                    bodyOmitted: false,
                    bodySessionKind: 'valid',
                    hasBodyUserId: false,
                    hasHeaders: true,
                    ctxSessionExists: false,
                    hasBodyUser: false,
                    contextPass: 'omitted',
                    hasContextOpt: false,
                    hasLegacyOpt: false,
                    nowKind: 'omitted',
                    serial: false,
                    selectorMode: 'grace',
                }),
            },
            {
                name: 'assert-missing-user-session-401',
                enters: [],
                build: () => ({
                    op: 'assert-and-user-status',
                    endpoint: 'assert',
                    bodyOmitted: false,
                    bodySessionKind: 'missing-user',
                    hasBodyUserId: false,
                    hasHeaders: false,
                    ctxSessionExists: false,
                    hasBodyUser: false,
                    contextPass: 'omitted',
                    hasContextOpt: false,
                    hasLegacyOpt: false,
                    nowKind: 'omitted',
                    serial: false,
                    selectorMode: 'docs',
                }),
            },
            {
                name: 'user-status-resolved-with-serial-and-iso',
                enters: ['assert-db-user-loaded', 'serial-tiebreak-verified'],
                build: () => ({
                    op: 'assert-and-user-status',
                    endpoint: 'getUserStatus',
                    bodyOmitted: false,
                    bodySessionKind: 'none',
                    hasBodyUserId: true,
                    hasHeaders: true,
                    ctxSessionExists: false,
                    hasBodyUser: false,
                    contextPass: 'omitted',
                    hasContextOpt: true,
                    hasLegacyOpt: true,
                    nowKind: 'iso',
                    serial: true,
                    selectorMode: 'docs',
                }),
            },
        ],
    },
    reached: reachRuntime,
    model: modelEndpointRuntime,
    driver: async (h, observe) => {
        const mod = await loadIndex(observe)
        if (!mod) return

        if (h.op === 'respond-and-auth') {
            const db = createMemoryDb({ serialIds: h.serialKind === 'serial' })
            const sameTs = new Date(5000)
            db.seedRow('consent', {
                id: '9',
                userId: 'u_main',
                document: 'marketing',
                version: '1.0',
                action: 'accept',
                variant: null,
                revision: null,
                createdAt: sameTs,
            })
            db.seedRow('consent', {
                id: '10',
                userId: 'u_main',
                document: 'marketing',
                version: '1.0',
                action: 'revoke',
                variant: null,
                revision: null,
                createdAt: sameTs,
            })
            db.seedRow('consent', {
                id: '9',
                userId: 'u_main',
                document: 'terms',
                version: '1.0',
                action: 'accept',
                variant: null,
                revision: null,
                createdAt: sameTs,
            })
            db.seedRow('consent', {
                id: '10',
                userId: 'u_main',
                document: 'terms',
                version: '1.0',
                action: 'revoke',
                variant: null,
                revision: null,
                createdAt: sameTs,
            })
            db.seedRow('consent', {
                id: '9',
                userId: 'u_src',
                document: 'marketing',
                version: '1.0',
                action: 'accept',
                variant: null,
                revision: null,
                createdAt: sameTs,
            })
            db.seedRow('consent', {
                id: '10',
                userId: 'u_src',
                document: 'marketing',
                version: '1.0',
                action: 'revoke',
                variant: null,
                revision: null,
                createdAt: sameTs,
            })
            db.seedRow('consent', {
                id: '11',
                userId: 'u_src',
                document: 'terms',
                version: '1.0',
                action: 'accept',
                variant: null,
                revision: null,
                createdAt: sameTs,
            })
            db.seedRow('consentRelease', {
                id: '9',
                document: 'policy',
                version: '1.0',
                revision: null,
                revisions: null,
                effectiveAt: new Date(1000),
                enforceAt: null,
                createdAt: sameTs,
            })
            db.seedRow('consentRelease', {
                id: '10',
                document: 'policy',
                version: '2.0',
                revision: null,
                revisions: null,
                effectiveAt: new Date(1000),
                enforceAt: null,
                createdAt: sameTs,
            })

            const badDate = new Date(1000)
            badDate.toJSON = () => 'custom-bad'

            let capturedAcceptHeaderOk = true
            let capturedRevokeHeaderOk = true
            let capturedTransferHeaderOk = true
            const reqHeaders = new Headers({ 'x-trace': 'orig' })

            const plugin = mod.consent({
                documents: {
                    marketing: { version: '1.0', required: false, revocable: true, effectiveAt: new Date(1000) },
                    terms: { version: '1.0', required: true, revocable: true, effectiveAt: new Date(1000) },
                    policy: { version: '1.0', required: false, effectiveAt: new Date(1000) },
                    ctxActiveDoc: {
                        version: '1.0',
                        required: false,
                        effectiveAt: new Date(1000),
                        when: (c) => {
                            const ctx = c as { hasUser?: boolean; hasSession?: boolean; hasTrace?: boolean } | undefined
                            return Boolean(ctx?.hasUser && ctx?.hasSession && ctx?.hasTrace)
                        },
                    },
                    ctxAnonDoc: {
                        version: '1.0',
                        required: false,
                        effectiveAt: new Date(1000),
                        when: (c) => {
                            const ctx = c as { userStrictNull?: boolean; sessionStrictNull?: boolean } | undefined
                            return Boolean(ctx?.userStrictNull && ctx?.sessionStrictNull)
                        },
                    },
                },
                context: ({ user, session, headers }: ConsentContextInput) => ({
                    hasUser: user !== null && user !== undefined,
                    hasSession: session !== null && session !== undefined,
                    userStrictNull: user === null,
                    sessionStrictNull: session === null,
                    hasTrace: headers?.get?.('x-trace') === 'orig',
                }),
                fields: {
                    meta: {
                        type: 'string',
                        required: false,
                        transform: {
                            input: (value: unknown) => (typeof value === 'string' ? value : ''),
                            output: (value: unknown) =>
                                value === 'degrade' ? badDate : typeof value === 'string' ? value : '',
                        },
                    },
                },
                releases: { enabled: true },
                ...(h.reqMode === 'status-too-large'
                    ? { resolve: () => ({ terms: { version: '1.0', effectiveAt: badDate } }) }
                    : {}),
                hooks: {
                    accept: {
                        before: (ev) => {
                            capturedAcceptHeaderOk =
                                ev.headers instanceof Headers &&
                                ev.headers !== reqHeaders &&
                                ev.headers.get('x-trace') === 'orig'
                        },
                    },
                    revoke: {
                        before: (ev) => {
                            capturedRevokeHeaderOk =
                                ev.headers instanceof Headers &&
                                ev.headers !== reqHeaders &&
                                ev.headers.get('x-trace') === 'orig'
                        },
                    },
                    transfer: {
                        after: (ev) => {
                            capturedTransferHeaderOk =
                                ev.headers instanceof Headers &&
                                ev.headers !== reqHeaders &&
                                ev.headers.get('x-trace') === 'orig'
                        },
                    },
                },
            })

            const eps = plugin.endpoints as unknown as Record<string, DirectEndpointFn>
            const preExposed = PRE_EXPOSED_HEADER[h.reqMode]
            if (preExposed !== null) {
                for (const key of ['getConsentStatus', 'acceptConsent', 'revokeConsent'] as const) {
                    const ep = eps[key]!
                    const seedMw = createAuthMiddleware(async (c) => {
                        c.setHeader('access-control-expose-headers', preExposed)
                    })
                    ep.options.use = [seedMw, ...(ep.options.use ?? [])]
                }
            }

            const sessObj =
                h.sessionMode === 'null'
                    ? null
                    : h.sessionMode === 'missing-session-obj'
                      ? { user: { id: 'u_main' } }
                      : h.sessionMode === 'missing-user-obj'
                        ? { session: { id: 's1', userId: 'u_main' } }
                        : h.sessionMode === 'no-session-user-id'
                          ? { user: { id: 'u_main' }, session: { id: 's1', userId: '' } }
                          : h.sessionMode === 'no-user-id'
                            ? { user: { id: '' }, session: { id: 's1', userId: 'u_main' } }
                            : { user: { id: 'u_main' }, session: { id: 's1', userId: 'u_main' } }

            const statefulFlag = h.sessionMode === 'stateful-clears-cached'
            const baseCtx = buildContextForSerial(db.adapter, h.serialKind, sessObj)
            if (statefulFlag) {
                ;(baseCtx as { options: Record<string, unknown> }).options = {
                    ...(baseCtx.options as Record<string, unknown> | undefined),
                    database: {},
                }
            }

            const reqOpt = (path: string) =>
                h.reqMode === 'no-request' ? {} : { request: new Request(`http://localhost:3000/api/auth${path}`) }

            const statusRes = await settledDetailed(async () => {
                const raw = (await eps.getConsentStatus!({
                    ...reqOpt('/consent/status'),
                    headers: reqHeaders,
                    returnHeaders: true,
                    context: { ...baseCtx },
                })) as {
                    headers: Headers
                    response: { documents: { document: string; accepted: boolean; applicable: boolean }[] }
                }
                const mkt = raw.response.documents.find((d) => d.document === 'marketing')
                const activeDoc = raw.response.documents.find((d) => d.document === 'ctxActiveDoc')
                const anonDoc = raw.response.documents.find((d) => d.document === 'ctxAnonDoc')
                return {
                    marketingRevokedUnderTiebreak: mkt?.accepted === false,
                    ctxActiveApplicable: activeDoc?.applicable === true,
                    ctxAnonApplicable: anonDoc?.applicable === true,
                    hasDateHeader: raw.headers.has(consentDateHeader),
                    exposedHeader: raw.headers.get('access-control-expose-headers'),
                }
            })

            const fieldsBody = h.reqMode === 'mutation-degraded' ? { meta: 'degrade' } : {}
            const acceptRes = await settledDetailed(async () => {
                const raw = (await eps.acceptConsent!({
                    ...reqOpt('/consent/accept'),
                    headers: reqHeaders,
                    returnHeaders: true,
                    body: { documents: [{ document: 'terms', version: '1.0', fields: fieldsBody }] },
                    context: { ...baseCtx },
                })) as { headers: Headers; response: { output: string; records: unknown; changed: boolean } }
                return {
                    output: raw.response.output,
                    recordsNull: raw.response.records === null,
                    changed: raw.response.changed,
                    headerWasCloned: capturedAcceptHeaderOk,
                    hasDateHeader: raw.headers.has(consentDateHeader),
                    exposedHeader: raw.headers.get('access-control-expose-headers'),
                }
            })

            const revokeRes = await settledDetailed(async () => {
                const raw = (await eps.revokeConsent!({
                    ...reqOpt('/consent/revoke'),
                    headers: reqHeaders,
                    returnHeaders: true,
                    body: { documents: [{ document: 'marketing', fields: fieldsBody }] },
                    context: { ...baseCtx },
                })) as { headers: Headers; response: { output: string; records: unknown; changed: boolean } }
                return {
                    output: raw.response.output,
                    recordsNull: raw.response.records === null,
                    changed: raw.response.changed,
                    headerWasCloned: capturedRevokeHeaderOk,
                    hasDateHeader: raw.headers.has(consentDateHeader),
                    exposedHeader: raw.headers.get('access-control-expose-headers'),
                }
            })

            const listRes = await settledDetailed(async () => {
                const res = (await eps.listUserConsents!({
                    body: { userId: 'u_src', document: 'marketing', limit: 2 },
                    context: { ...baseCtx },
                })) as { records: { id: string }[] }
                return res.records[0]?.id === '10'
            })
            const transferSummary = await settledDetailed(async () => {
                const res = (await eps.transferUserConsents!({
                    headers: reqHeaders,
                    body: { fromUserId: 'u_src', toUserId: 'u_dst', documents: ['marketing'] },
                    context: { ...baseCtx },
                })) as { transferred: number }
                const pubRes = (await eps.publishConsentRelease!({
                    body: { document: 'terms', version: '2.0', effectiveAt: new Date(2000) },
                    context: { ...baseCtx },
                })) as { release: { version: string } }
                return {
                    transferred: res.transferred,
                    transferHeaderOk: capturedTransferHeaderOk,
                    publishedVerOk: typeof pubRes.release.version === 'string',
                }
            })
            const dstStatusRes = await settledDetailed(async () => {
                const res = (await eps.getUserConsentStatus!({
                    body: { userId: 'u_dst', user: { id: 'u_dst', createdAt: new Date(100) } },
                    context: { ...baseCtx },
                })) as { documents: { document: string; accepted: boolean }[] }
                return res.documents.find((d) => d.document === 'marketing')?.accepted === false
            })
            const relListRes = await settledDetailed(async () => {
                const res = (await eps.listConsentReleases!({
                    body: { document: 'policy', limit: 1 },
                    context: { ...baseCtx },
                })) as { releases: { version: string }[] }
                return res.releases[0]?.version ?? null
            })

            observe('runtime', {
                status: statusRes,
                accept: acceptRes,
                revoke: revokeRes,
                listUserRevFirst: listRes,
                transferSummary,
                transferTargetRevoked: dstStatusRes,
                releaseLatestVer: relListRes,
            })
            return
        }

        // Op: assert-and-user-status
        const db = createMemoryDb({ serialIds: h.serial })
        const sameTs = new Date(500)
        for (const uid of ['u_body', 'u_sess', 'u_ctx', 'u_target']) {
            db.seedRow('user', { id: uid, createdAt: new Date(100), tier: 'from_db' })
            db.seedRow('consent', {
                id: '9',
                userId: uid,
                document: 'optDoc',
                version: '1.0',
                action: 'revoke',
                createdAt: sameTs,
            })
            db.seedRow('consent', {
                id: '10',
                userId: uid,
                document: 'optDoc',
                version: '1.0',
                action: 'accept',
                createdAt: sameTs,
            })
        }

        let userFindOneCount = 0
        let userFindOneTargetId: string | null = null
        const countingAdapter = {
            ...db.adapter,
            async findOne<T>(args: Parameters<DBAdapter['findOne']>[0]): Promise<T | null> {
                if (args.model === 'user') {
                    userFindOneCount++
                    const idClause = args.where.find((w) => w.field === 'id')
                    userFindOneTargetId = typeof idClause?.value === 'string' ? idClause.value : null
                }
                return db.adapter.findOne<T>(args)
            },
        }

        const plugin = mod.consent({
            documents: {
                optDoc: {
                    version: '1.0',
                    required: true,
                    effectiveAt: new Date(2000),
                    enforceAt: new Date(2000),
                    scopes: ['billing'],
                },
                legacyDoc: {
                    version: '1.0',
                    required: false,
                    allowLegacy: true,
                    effectiveAt: new Date(2000),
                    scopes: ['billing'],
                },
                altDoc1: {
                    version: '1.0',
                    required: false,
                    effectiveAt: new Date(1000),
                    scopes: ['alt-one'],
                },
                altDoc2: {
                    version: '1.0',
                    required: false,
                    effectiveAt: new Date(1000),
                    scopes: ['alt-two'],
                },
                graceDoc: {
                    version: '1.0',
                    required: true,
                    effectiveAt: new Date(5000),
                    enforceAt: new Date(9_000_000_000_000),
                },
                probeExplicit: {
                    version: '1.0',
                    required: false,
                    effectiveAt: new Date(1000),
                    when: (c) => (c as { tier?: unknown } | undefined)?.tier === 'explicit',
                },
                probeHdr: {
                    version: '1.0',
                    required: false,
                    effectiveAt: new Date(1000),
                    when: (c) => Boolean((c as { hasHdr?: boolean } | undefined)?.hasHdr),
                },
                probeSess: {
                    version: '1.0',
                    required: false,
                    effectiveAt: new Date(1000),
                    when: (c) => Boolean((c as { hasSess?: boolean } | undefined)?.hasSess),
                },
            },
            ...(h.hasContextOpt
                ? {
                      context: ({ user, session, headers }: ConsentContextInput) => {
                          const rawTier = user ? (user as { tier?: unknown }).tier : undefined
                          return {
                              tier: typeof rawTier === 'string' ? rawTier : 'fallback_none',
                              hasHdr: headers?.get?.('x-hdr') === 'yes',
                              hasSess: session !== null && session !== undefined,
                          }
                      },
                  }
                : {}),
            ...(h.hasLegacyOpt ? { legacyAcceptedAt: new Date(3000) } : {}),
        })
        const eps = plugin.endpoints as unknown as Record<string, DirectEndpointFn>
        const ctxSession = h.ctxSessionExists
            ? { user: { id: 'u_ctx', tier: 'from_ctx_sess' }, session: { id: 's_ctx', userId: 'u_ctx' } }
            : null
        const endpointCtx = {
            ...buildContextForSerial(countingAdapter, h.serial ? 'serial' : 'other-gen', ctxSession),
        }

        if (h.endpoint === 'assert') {
            const body = h.bodyOmitted
                ? undefined
                : {
                      ...(h.bodySessionKind === 'valid'
                          ? {
                                session: {
                                    user: { id: 'u_sess', tier: 'from_body_sess' },
                                    session: { id: 's1', userId: 'u_sess' },
                                },
                            }
                          : h.bodySessionKind === 'missing-user'
                            ? { session: { session: { id: 's1', userId: 'u_sess' } } }
                            : {}),
                      ...(h.hasBodyUserId ? { userId: 'u_body' } : {}),
                      ...(h.hasBodyUser
                          ? { user: { id: 'u_body_u', createdAt: new Date(100), tier: 'from_body' } }
                          : {}),
                      ...(h.contextPass === 'explicit-undef'
                          ? { context: undefined }
                          : h.contextPass === 'explicit-obj'
                            ? { context: { tier: 'explicit' } }
                            : {}),
                      ...(h.selectorMode === 'scope-only'
                          ? { scope: 'alt-one' }
                          : h.selectorMode === 'scopes-only'
                            ? { scopes: ['alt-two'] }
                            : h.selectorMode === 'grace'
                              ? { documents: ['graceDoc'], includeGracePeriod: true }
                              : { documents: ['optDoc', 'legacyDoc'] }),
                  }
            const outcome = await settledDetailed(async () => {
                const status = (await eps.assertConsent!({
                    ...(body !== undefined ? { body } : {}),
                    ...(h.hasHeaders ? { headers: new Headers({ 'x-hdr': 'yes' }) } : {}),
                    context: endpointCtx,
                })) as {
                    documents: { document: string; legacyAccepted: boolean; accepted: boolean; applicable: boolean }[]
                }
                const optSt = status.documents.find((d) => d.document === 'optDoc')!
                const legSt = status.documents.find((d) => d.document === 'legacyDoc')!
                const pExplicit = status.documents.find((d) => d.document === 'probeExplicit')!
                const pHdr = status.documents.find((d) => d.document === 'probeHdr')!
                const pSess = status.documents.find((d) => d.document === 'probeSess')!
                return {
                    hasLegacyAccepted: legSt.legacyAccepted,
                    acceptedByTiebreak: optSt.accepted && !optSt.legacyAccepted,
                    probeExplicit: pExplicit.applicable,
                    probeHdr: pHdr.applicable,
                    probeSess: pSess.applicable,
                }
            })
            observe('assertUser', {
                userFindOneCount,
                userFindOneTargetId,
                outcome,
            })
            return
        }

        let resolvedTier = 'body_or_none'
        const statusPlugin = mod.consent({
            documents: {
                optDoc: {
                    version: '1.0',
                    required: true,
                    effectiveAt: new Date(2000),
                    enforceAt: new Date(2000),
                },
                probeExplicit: {
                    version: '1.0',
                    required: false,
                    effectiveAt: new Date(1000),
                    when: (c) => (c as { tier?: unknown } | undefined)?.tier === 'explicit',
                },
                probeHdr: {
                    version: '1.0',
                    required: false,
                    effectiveAt: new Date(1000),
                    when: (c) => Boolean((c as { hasHdr?: boolean } | undefined)?.hasHdr),
                },
                probeSessNull: {
                    version: '1.0',
                    required: false,
                    effectiveAt: new Date(1000),
                    when: (c) => Boolean((c as { sessNull?: boolean } | undefined)?.sessNull),
                },
            },
            ...(h.hasContextOpt
                ? {
                      context: ({ user, session, headers }: ConsentContextInput) => {
                          const rawTier = user ? (user as { tier?: unknown }).tier : undefined
                          resolvedTier = typeof rawTier === 'string' ? rawTier : 'body_or_none'
                          return {
                              tier: resolvedTier,
                              hasHdr: headers?.get?.('x-hdr') === 'yes',
                              sessNull: session === null,
                          }
                      },
                  }
                : {}),
            ...(h.hasLegacyOpt ? { legacyAcceptedAt: new Date(3000) } : {}),
        })
        const statusEp = (statusPlugin.endpoints as unknown as Record<string, DirectEndpointFn>).getUserConsentStatus!
        const resOutcome = await settledDetailed(async () => {
            const res = (await statusEp({
                headers: new Headers({ 'x-hdr': 'yes' }),
                body: {
                    userId: 'u_target',
                    ...(h.hasBodyUser
                        ? { user: { id: 'u_target', createdAt: new Date(100), tier: 'body_or_none' } }
                        : {}),
                    ...(h.contextPass === 'explicit-undef'
                        ? { context: undefined }
                        : h.contextPass === 'explicit-obj'
                          ? { context: { tier: 'explicit' } }
                          : {}),
                    ...(h.nowKind === 'date'
                        ? { now: new Date(1000) }
                        : h.nowKind === 'iso'
                          ? { now: '2026-06-01T00:00:00.000Z' }
                          : {}),
                },
                context: endpointCtx,
            })) as {
                documents: { document: string; active: boolean; accepted: boolean; applicable: boolean }[]
            }
            const opt = res.documents.find((d) => d.document === 'optDoc')!
            const pExplicit = res.documents.find((d) => d.document === 'probeExplicit')!
            const pHdr = res.documents.find((d) => d.document === 'probeHdr')!
            const pSessNull = res.documents.find((d) => d.document === 'probeSessNull')!
            return {
                docActive: opt.active,
                serialWinnerAccepted: opt.accepted,
                sessNullOk: pSessNull.applicable,
                hdrOk: pHdr.applicable,
                explicitCtxUsed: pExplicit.applicable,
                ctxUsedDbUser: h.contextPass === 'explicit-obj' ? 'explicit' : resolvedTier,
            }
        })
        observe('userStatus', {
            userFindOneCount,
            userFindOneTargetId,
            outcome: resOutcome,
        })
    },
    check: traceCheck('index/endpoints-respond-and-session-boundaries'),
    calibrations: [
        {
            name: 'stateful session clears cached session on accept',
            law: 'index/endpoints-respond-and-session-boundaries',
            history: { constructed: 'stateful-clears-cached-401' },
            corrupt: (trace) =>
                replaceAt(trace, 'runtime', (v) => ({
                    ...(v as Record<string, unknown>),
                    accept: { returned: { output: 'ok' } },
                })),
        },
        {
            name: 'oversized mutation degrades rather than 500',
            law: 'index/endpoints-respond-and-session-boundaries',
            history: { constructed: 'respond-mutation-degraded' },
            corrupt: (trace) =>
                replaceAt(trace, 'runtime', (v) => ({
                    ...(v as Record<string, unknown>),
                    accept: { threw: 'APIError', statusCode: 500 },
                })),
        },
    ],
})

void ({} as BetterAuthPlugin)
