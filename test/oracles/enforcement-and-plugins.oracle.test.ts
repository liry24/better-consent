/*
This oracle owns path normalization, deadlock safelist exemptions, plugin order validation, and
enforcement middleware in `packages/better-consent/src/enforce.ts`.

```ts
isHardcodedSafelistPath('/user/../consent/accept') // true
shouldEnforcePath('/update-user', { enabled: true }) // true
validatePluginOrder([{ id: 'consent' }, { id: 'bearer' }]) // throws BetterAuthError
```

The laws.
1. `enforce/safelist-and-matching`: For every raw path and `ConsentEnforceOptions`, `normalizeAuthPath` strips queries
   and hashes, decodes valid percent-escapes once without crashing on malformed escapes, and collapses `.`/`..` segments.
   Hardcoded deadlock-prevention paths (`/get-session`, `/sign-out`, `/revoke-session*`, `/delete-user*`,
   `/delete-anonymous-user`, `/admin/stop-impersonating`, `/sign-in/*`, `/sign-up/*`, `/callback/*`, `/oauth2/*`,
   `/verify-email`, `/two-factor/*`, `/error`, `/ok`, `/consent/*`) are NEVER blocked when `shouldEnforcePath` runs.
   `excludePaths` overrides `paths`, and `/*` matches exact prefix or nested segments without false prefix matching on
   sibling names like `/admin-extra`.
2. `enforce/plugin-order-and-hook`: `validatePluginOrder` throws `BetterAuthError` iff any header-transform plugin
   (`bearer`) appears after `consent`. `createEnforceHook` returns null when `!enforce?.enabled`, matches iff
   `shouldEnforcePath` is true, and blocks only when a valid session exists and consent assertion rejects.

How the oracle knows.
An independent path normalizer and pattern matcher predicts normalization, safelist exemption, enforcement decisions,
plugin order rejection, and middleware execution against the loaded module.

Limits.
Real Better Auth request dispatch is also covered in `test/integration/enforce.test.ts`.
*/
import { oracleProperty } from '@tanstack/oracles'
import * as fc from 'fast-check'

import type { ConsentEnforceOptions, ConsentSession } from '../../packages/better-consent/src/types'
import { createMemoryDb, outcome, replaceAt, SEEDS, settled, traceCheck, type Entry, type Observe } from './support'

type EnforceModule = typeof import('../../packages/better-consent/src/enforce')
async function loadEnforce(observe: Observe): Promise<EnforceModule | undefined> {
    try {
        return await import('../../packages/better-consent/src/enforce')
    } catch (error) {
        observe('module load', { threw: error instanceof Error ? error.constructor.name : typeof error })
        return undefined
    }
}

type PatternSpec =
    | { readonly kind: 'exact'; readonly value: string }
    | { readonly kind: 'star'; readonly value: string }
    | { readonly kind: 'slash-star'; readonly value: string }
    | { readonly kind: 'regex'; readonly prefix: string; readonly global: boolean }

type EnforceMode = 'undefined' | 'disabled' | 'enabled'
type IncludeMode = 'none' | 'empty' | 'pattern'

interface EnforcePathHistory {
    readonly rawPath: string | undefined
    readonly enforceMode: EnforceMode
    readonly hasExclude: boolean
    readonly includeMode: IncludeMode
    readonly exclude: PatternSpec
    readonly include: PatternSpec
}

const RAW_PATHS: readonly (string | undefined)[] = [
    undefined,
    '/',
    '/get-session',
    '/get-session?fresh=1#top',
    '/sign-out',
    '/revoke-session',
    '/revoke-session/all',
    '/revoke-sessions',
    '/delete-user',
    '/delete-user/callback',
    '/delete-anonymous-user',
    '/admin/stop-impersonating',
    '/sign-in/email',
    '/sign-up/email',
    '/callback/github',
    '/oauth2/authorize',
    '/verify-email',
    '/two-factor/verify',
    '/error',
    '/ok',
    '/consent/status',
    '/consent/accept',
    '/consent/revoke',
    '/profile/../consent/%61ccept',
    '/consent/../profile',
    '/update-user',
    '/billing/checkout',
    '/billing/invoices?page=2',
    '/billing/public/info',
    '/admin',
    '/admi',
    '/admin-extra',
    '/get-session-extra',
    '/bad/%E0%A4%A/route',
]

const patternSpecArb: fc.Arbitrary<PatternSpec> = fc.oneof(
    fc.record({
        kind: fc.constant<'exact'>('exact'),
        value: fc.constantFrom('/update-user', '/billing/checkout', '/admin'),
    }),
    fc.record({
        kind: fc.constant<'slash-star'>('slash-star'),
        value: fc.constantFrom('/billing/*', '/*', '/admin/*'),
    }),
    fc.record({
        kind: fc.constant<'star'>('star'),
        value: fc.constantFrom('/admin*'),
    }),
    fc.record({
        kind: fc.constant<'regex'>('regex'),
        prefix: fc.constantFrom('billing', 'update'),
        global: fc.boolean(),
    }),
)

const enforcePathHistoryArb: fc.Arbitrary<EnforcePathHistory> = fc.record({
    rawPath: fc.constantFrom(...RAW_PATHS),
    enforceMode: fc.constantFrom<EnforceMode>('undefined', 'disabled', 'enabled'),
    hasExclude: fc.boolean(),
    includeMode: fc.constantFrom<IncludeMode>('none', 'empty', 'pattern'),
    exclude: patternSpecArb,
    include: patternSpecArb,
})

function compileSpec(spec: PatternSpec): string | RegExp {
    if (spec.kind === 'regex') return new RegExp(`^/${spec.prefix}(?:/.*)?$`, spec.global ? 'gu' : 'u')
    return spec.value
}

function modelNormalize(raw: string): string {
    const base = raw.split('?')[0]?.split('#')[0] ?? '/'
    let decoded = base
    try {
        decoded = decodeURIComponent(base)
    } catch {
        // Ignore malformed escape sequences.
    }
    const out: string[] = []
    for (const seg of decoded.split('/')) {
        if (!seg || seg === '.') continue
        if (seg === '..') out.pop()
        else out.push(seg)
    }
    return `/${out.join('/')}`
}

const EXACT_SAFE = new Set([
    '/get-session',
    '/sign-out',
    '/delete-user',
    '/delete-anonymous-user',
    '/admin/stop-impersonating',
    '/verify-email',
    '/error',
    '/ok',
])
const PREFIX_SAFE = ['/delete-user', '/sign-in', '/sign-up', '/callback', '/oauth2', '/two-factor', '/consent']

function modelSafelist(raw: string): boolean {
    const n = modelNormalize(raw)
    if (EXACT_SAFE.has(n)) return true
    if (n.startsWith('/revoke-session')) return true
    return PREFIX_SAFE.some((p) => n === p || n.startsWith(`${p}/`))
}

function modelMatches(normalized: string, spec: PatternSpec): boolean {
    if (spec.kind === 'regex') return new RegExp(`^/${spec.prefix}(?:/.*)?$`, 'u').test(normalized)
    if (spec.kind === 'slash-star') {
        const prefix = modelNormalize(spec.value.slice(0, -2))
        if (prefix === '/') return true
        return normalized === prefix || normalized.startsWith(`${prefix}/`)
    }
    if (spec.kind === 'star') {
        const prefix = modelNormalize(spec.value.slice(0, -1))
        return normalized.startsWith(prefix)
    }
    return normalized === modelNormalize(spec.value)
}

function modelEnforcePaths(h: EnforcePathHistory): readonly Entry[] {
    const normalized = h.rawPath !== undefined ? modelNormalize(h.rawPath) : null
    const safelist = h.rawPath !== undefined ? modelSafelist(h.rawPath) : null
    const shouldEnforce = (() => {
        if (h.enforceMode !== 'enabled' || !h.rawPath || normalized === null || safelist) return false
        if (h.hasExclude && modelMatches(normalized, h.exclude)) return false
        if (h.includeMode === 'pattern') return modelMatches(normalized, h.include)
        return true
    })()
    return [
        ['normalized', normalized === null ? null : { returned: normalized }],
        ['safelist', safelist === null ? null : { returned: safelist }],
        ['shouldEnforce', { returned: shouldEnforce }],
    ]
}

const PATH_STATES = [
    'disabled',
    'undefined-enforce',
    'empty-include',
    'exact-prefix-miss',
    'missing-path',
    'safelist-exempt',
    'traversal-to-safelist',
    'traversal-escaped-safelist',
    'malformed-escape',
    'excluded',
    'include-matched',
    'include-missed',
    'global-regex',
] as const

oracleProperty<EnforcePathHistory, readonly Entry[]>({
    id: 'enforce/safelist-and-matching',
    owns: ['packages/better-consent/src/enforce.ts'],
    law: {
        statement:
            'For every raw request path and enforce option set, hardcoded auth and consent safelist paths (including normalized traversals and percent-escapes) are never enforced, excludePaths take precedence over paths, and stateful global RegExp patterns match reproducibly.',
        authority: 'Spec §5.3 deadlock prevention safelist and path normalization.',
        limits: 'Plugin ordering and middleware invocation are checked in enforce/plugin-order-and-hook.',
    },
    histories: {
        arbitrary: enforcePathHistoryArb,
        runs: 300,
        fixedSeeds: SEEDS,
        states: PATH_STATES,
        constructed: [
            {
                name: 'disabled',
                enters: ['disabled'],
                build: (b) => ({ ...b, enforceMode: 'disabled', rawPath: '/update-user' }),
            },
            {
                name: 'undefined-enforce',
                enters: ['undefined-enforce'],
                build: (b) => ({ ...b, enforceMode: 'undefined', rawPath: '/update-user' }),
            },
            {
                name: 'empty-include',
                enters: ['empty-include'],
                build: (b) => ({
                    ...b,
                    enforceMode: 'enabled',
                    rawPath: '/update-user',
                    hasExclude: false,
                    includeMode: 'empty',
                }),
            },
            {
                name: 'exact-prefix-miss',
                enters: ['exact-prefix-miss', 'include-missed'],
                build: (b) => ({
                    ...b,
                    enforceMode: 'enabled',
                    rawPath: '/admin-extra',
                    hasExclude: false,
                    includeMode: 'pattern',
                    include: { kind: 'exact', value: '/admin' },
                }),
            },
            {
                name: 'missing-path',
                enters: ['missing-path'],
                build: (b) => ({ ...b, enforceMode: 'enabled', rawPath: undefined }),
            },
            {
                name: 'safelist-traversal',
                enters: ['safelist-exempt', 'traversal-to-safelist'],
                build: (b) => ({
                    ...b,
                    enforceMode: 'enabled',
                    rawPath: '/profile/../consent/%61ccept',
                    hasExclude: false,
                    includeMode: 'none',
                }),
            },
            {
                name: 'escape-safelist',
                enters: ['traversal-escaped-safelist'],
                build: (b) => ({
                    ...b,
                    enforceMode: 'enabled',
                    rawPath: '/consent/../profile',
                    hasExclude: false,
                    includeMode: 'none',
                }),
            },
            {
                name: 'malformed',
                enters: ['malformed-escape'],
                build: (b) => ({
                    ...b,
                    enforceMode: 'enabled',
                    rawPath: '/bad/%E0%A4%A/route',
                    hasExclude: false,
                    includeMode: 'none',
                }),
            },
            {
                name: 'excluded-route',
                enters: ['excluded'],
                build: (b) => ({
                    ...b,
                    enforceMode: 'enabled',
                    rawPath: '/billing/public/info',
                    hasExclude: true,
                    exclude: { kind: 'slash-star', value: '/billing/*' },
                    includeMode: 'pattern',
                    include: { kind: 'regex', prefix: 'billing', global: true },
                }),
            },
            {
                name: 'regex-include',
                enters: ['include-matched', 'global-regex'],
                build: (b) => ({
                    ...b,
                    enforceMode: 'enabled',
                    rawPath: '/billing/checkout',
                    hasExclude: false,
                    includeMode: 'pattern',
                    include: { kind: 'regex', prefix: 'billing', global: true },
                }),
            },
            {
                name: 'include-miss',
                enters: ['include-missed'],
                build: (b) => ({
                    ...b,
                    enforceMode: 'enabled',
                    rawPath: '/admin-extra',
                    hasExclude: false,
                    includeMode: 'pattern',
                    include: { kind: 'slash-star', value: '/admin/*' },
                }),
            },
        ],
    },
    reached: (h) => {
        const states: string[] = []
        if (h.enforceMode === 'disabled') states.push('disabled')
        if (h.enforceMode === 'undefined') states.push('undefined-enforce')
        if (h.rawPath === undefined) states.push('missing-path')
        if (h.rawPath && modelSafelist(h.rawPath)) states.push('safelist-exempt')
        if (h.rawPath === '/profile/../consent/%61ccept') states.push('traversal-to-safelist')
        if (h.rawPath === '/consent/../profile') states.push('traversal-escaped-safelist')
        if (h.rawPath === '/bad/%E0%A4%A/route') states.push('malformed-escape')
        if (h.enforceMode === 'enabled' && h.rawPath && !modelSafelist(h.rawPath)) {
            const norm = modelNormalize(h.rawPath)
            if (h.hasExclude && modelMatches(norm, h.exclude)) states.push('excluded')
            else if (h.includeMode === 'empty') states.push('empty-include')
            else if (h.includeMode === 'pattern') {
                const matched = modelMatches(norm, h.include)
                states.push(matched ? 'include-matched' : 'include-missed')
                if (!matched && h.include.kind === 'exact' && h.include.value === '/admin' && norm === '/admin-extra') {
                    states.push('exact-prefix-miss')
                }
            }
            if (
                (h.hasExclude && h.exclude.kind === 'regex') ||
                (h.includeMode === 'pattern' && h.include.kind === 'regex')
            ) {
                states.push('global-regex')
            }
        }
        return states
    },
    model: modelEnforcePaths,
    driver: async (h, observe) => {
        const mod = await loadEnforce(observe)
        if (!mod) return
        const options: ConsentEnforceOptions | undefined =
            h.enforceMode === 'undefined'
                ? undefined
                : {
                      enabled: h.enforceMode === 'enabled',
                      ...(h.hasExclude ? { excludePaths: [compileSpec(h.exclude)] } : {}),
                      ...(h.includeMode === 'empty'
                          ? { paths: [] }
                          : h.includeMode === 'pattern'
                            ? { paths: [compileSpec(h.include)] }
                            : {}),
                  }
        // Call twice when a regex pattern is active to catch stateful lastIndex bugs on /g regexes.
        if (h.enforceMode === 'enabled' && options?.paths?.[0] instanceof RegExp && h.rawPath) {
            outcome(() => mod.matchesPathPattern(mod.normalizeAuthPath(h.rawPath!), options.paths![0]!))
        }
        observe('normalized', h.rawPath !== undefined ? outcome(() => mod.normalizeAuthPath(h.rawPath!)) : null)
        observe('safelist', h.rawPath !== undefined ? outcome(() => mod.isHardcodedSafelistPath(h.rawPath!)) : null)
        observe(
            'shouldEnforce',
            outcome(() => mod.shouldEnforcePath(h.rawPath, options)),
        )
    },
    check: traceCheck('enforce/safelist-and-matching'),
    calibrations: [
        {
            name: 'consent route loses safelist protection',
            law: 'enforce/safelist-and-matching',
            history: { constructed: 'safelist-traversal' },
            corrupt: (trace) => replaceAt(trace, 'shouldEnforce', () => ({ returned: true })),
        },
        {
            name: 'prefix slash-star fails to exclude sibling boundary',
            law: 'enforce/safelist-and-matching',
            history: { constructed: 'include-miss' },
            corrupt: (trace) => replaceAt(trace, 'shouldEnforce', () => ({ returned: true })),
        },
    ],
})

type HookSessionKind = 'none' | 'empty-id' | 'valid'

interface PluginAndHookHistory {
    readonly pluginsUndefined: boolean
    readonly pluginOrder: readonly ('consent' | 'bearer' | 'admin' | 'unnamed')[]
    readonly enforceMode: EnforceMode
    readonly path: string
    readonly sessionKind: HookSessionKind
    readonly assertRejects: boolean
    readonly serialMode: boolean | 'no-options' | 'no-database'
}

const pluginOrderArb = fc.shuffledSubarray(['consent', 'bearer', 'admin', 'unnamed'] as const, {
    minLength: 0,
    maxLength: 4,
})

const pluginAndHookHistoryArb: fc.Arbitrary<PluginAndHookHistory> = fc.record({
    pluginsUndefined: fc.boolean(),
    pluginOrder: pluginOrderArb,
    enforceMode: fc.constantFrom<EnforceMode>('undefined', 'disabled', 'enabled'),
    path: fc.constantFrom('/update-user', '/consent/status', '/get-session', '/billing/pay'),
    sessionKind: fc.constantFrom<HookSessionKind>('none', 'empty-id', 'valid'),
    assertRejects: fc.boolean(),
    serialMode: fc.constantFrom<boolean | 'no-options' | 'no-database'>(false, true, 'no-options', 'no-database'),
})

function modelOrderAndHook(h: PluginAndHookHistory): readonly Entry[] {
    const consentIdx = h.pluginsUndefined ? -1 : h.pluginOrder.indexOf('consent')
    const bearerIdx = h.pluginsUndefined ? -1 : h.pluginOrder.indexOf('bearer')
    const badOrder = !h.pluginsUndefined && consentIdx !== -1 && bearerIdx > consentIdx
    const orderOutcome = badOrder ? { threw: 'BetterAuthError' } : { returned: null }

    if (h.enforceMode !== 'enabled') {
        return [
            ['order', orderOutcome],
            ['hookCreated', { returned: false }],
        ]
    }
    const matched = !modelSafelist(h.path)
    const hookOutcome =
        h.sessionKind !== 'valid'
            ? { returned: null }
            : h.assertRejects
              ? { threw: 'APIError', statusCode: 403, code: 'CONSENT_REQUIRED', missingDocuments: ['terms'] }
              : { returned: null }
    const entries: Entry[] = [
        ['order', orderOutcome],
        ['hookCreated', { returned: true }],
        ['matched', { returned: matched }],
        ['handler', hookOutcome],
    ]
    if (h.sessionKind === 'valid') {
        entries.push([
            'assertInput',
            {
                userId: 'u_1',
                hasUser: true,
                userIdOnUser: 'u_1',
                hasSession: true,
                sessionUserId: 'u_1',
                reqHeader: 'trace-1',
                headersCloned: true,
                serial: h.serialMode === true,
            },
        ])
    }
    return entries
}

const HOOK_STATES = [
    'valid-order',
    'plugins-undefined',
    'invalid-bearer-after-consent',
    'no-consent-plugin',
    'hook-undefined-enforce',
    'hook-disabled',
    'hook-no-session',
    'hook-empty-user-id',
    'hook-blocked',
    'hook-allowed',
] as const

oracleProperty<PluginAndHookHistory, readonly Entry[]>({
    id: 'enforce/plugin-order-and-hook',
    owns: ['packages/better-consent/src/enforce.ts'],
    law: {
        statement:
            'For every plugin list, validatePluginOrder throws BetterAuthError iff bearer is ordered after consent. createEnforceHook returns null unless enforce.enabled is true, skips unauthenticated contexts, and invokes assertConsentForActor only when matched.',
        authority: 'Spec §5.3 Better Auth bearer plugin collision defense and enforce middleware.',
        limits: 'Auth middleware execution uses a stubbed session reader and service assertion double.',
    },
    histories: {
        arbitrary: pluginAndHookHistoryArb,
        runs: 200,
        fixedSeeds: SEEDS,
        states: HOOK_STATES,
        constructed: [
            {
                name: 'bearer-after-consent',
                enters: ['invalid-bearer-after-consent', 'hook-blocked'],
                build: () => ({
                    pluginsUndefined: false,
                    pluginOrder: ['consent', 'bearer'],
                    enforceMode: 'enabled',
                    path: '/update-user',
                    sessionKind: 'valid',
                    assertRejects: true,
                    serialMode: true,
                }),
            },
            {
                name: 'bearer-before-consent',
                enters: ['valid-order', 'hook-allowed'],
                build: () => ({
                    pluginsUndefined: false,
                    pluginOrder: ['bearer', 'consent', 'admin'],
                    enforceMode: 'enabled',
                    path: '/update-user',
                    sessionKind: 'valid',
                    assertRejects: false,
                    serialMode: false,
                }),
            },
            {
                name: 'no-consent-plugin',
                enters: ['no-consent-plugin', 'hook-no-session'],
                build: () => ({
                    pluginsUndefined: false,
                    pluginOrder: ['bearer'],
                    enforceMode: 'enabled',
                    path: '/update-user',
                    sessionKind: 'none',
                    assertRejects: true,
                    serialMode: 'no-options',
                }),
            },
            {
                name: 'empty-user-id-and-undefined-plugins',
                enters: ['plugins-undefined', 'hook-undefined-enforce'],
                build: () => ({
                    pluginsUndefined: true,
                    pluginOrder: [],
                    enforceMode: 'undefined',
                    path: '/update-user',
                    sessionKind: 'empty-id',
                    assertRejects: true,
                    serialMode: false,
                }),
            },
            {
                name: 'empty-user-id-enabled',
                enters: ['hook-empty-user-id'],
                build: () => ({
                    pluginsUndefined: false,
                    pluginOrder: ['consent'],
                    enforceMode: 'enabled',
                    path: '/update-user',
                    sessionKind: 'empty-id',
                    assertRejects: true,
                    serialMode: false,
                }),
            },
            {
                name: 'hook-allowed-no-options',
                enters: ['valid-order', 'hook-allowed'],
                build: () => ({
                    pluginsUndefined: false,
                    pluginOrder: ['bearer', 'consent'],
                    enforceMode: 'enabled',
                    path: '/update-user',
                    sessionKind: 'valid',
                    assertRejects: false,
                    serialMode: 'no-options',
                }),
            },
            {
                name: 'hook-allowed-no-database',
                enters: ['valid-order', 'hook-allowed'],
                build: () => ({
                    pluginsUndefined: false,
                    pluginOrder: ['bearer', 'consent'],
                    enforceMode: 'enabled',
                    path: '/update-user',
                    sessionKind: 'valid',
                    assertRejects: false,
                    serialMode: 'no-database',
                }),
            },
            {
                name: 'hook-disabled',
                enters: ['hook-disabled'],
                build: () => ({
                    pluginsUndefined: false,
                    pluginOrder: ['consent'],
                    enforceMode: 'disabled',
                    path: '/update-user',
                    sessionKind: 'valid',
                    assertRejects: true,
                    serialMode: false,
                }),
            },
        ],
    },
    reached: (h) => {
        const states: string[] = []
        const consentIdx = h.pluginsUndefined ? -1 : h.pluginOrder.indexOf('consent')
        const bearerIdx = h.pluginsUndefined ? -1 : h.pluginOrder.indexOf('bearer')
        if (h.pluginsUndefined) states.push('plugins-undefined')
        else if (consentIdx === -1) states.push('no-consent-plugin')
        else if (bearerIdx > consentIdx) states.push('invalid-bearer-after-consent')
        else states.push('valid-order')

        if (h.enforceMode === 'undefined') states.push('hook-undefined-enforce')
        else if (h.enforceMode === 'disabled') states.push('hook-disabled')
        else if (h.sessionKind === 'none') states.push('hook-no-session')
        else if (h.sessionKind === 'empty-id') states.push('hook-empty-user-id')
        else if (h.assertRejects) states.push('hook-blocked')
        else states.push('hook-allowed')
        return states
    },
    model: modelOrderAndHook,
    driver: async (h, observe) => {
        const mod = await loadEnforce(observe)
        if (!mod) return
        const plugins = h.pluginsUndefined ? undefined : h.pluginOrder.map((id) => (id === 'unnamed' ? {} : { id }))
        observe(
            'order',
            outcome(() => {
                mod.validatePluginOrder(plugins)
                return null
            }),
        )

        const { APIError } = await import('better-auth/api')
        const db = createMemoryDb()
        const reqHeaders = new Headers({ 'x-req': 'trace-1' })
        let asserted = false
        let capturedInput: Record<string, unknown> | null = null
        let hook: ReturnType<typeof mod.createEnforceHook> | undefined
        const enforceArg: ConsentEnforceOptions | undefined =
            h.enforceMode === 'undefined' ? undefined : { enabled: h.enforceMode === 'enabled' }
        const hookOutcome = outcome(() => {
            hook = mod.createEnforceHook(enforceArg, {
                async assertConsentForActor(_adapter, input) {
                    asserted = true
                    const record = input as Record<string, unknown>
                    capturedInput = {
                        userId: 'userId' in record ? record.userId : '__MISSING__',
                        hasUser: record.user !== undefined,
                        userIdOnUser: input.user?.id ?? null,
                        hasSession: record.session !== undefined,
                        sessionUserId: input.session?.session.userId ?? null,
                        reqHeader: input.headers instanceof Headers ? input.headers.get('x-req') : '__MISSING__',
                        headersCloned: input.headers instanceof Headers && input.headers !== reqHeaders,
                        serial: record.serial,
                    }
                    if (h.assertRejects) {
                        throw new APIError('FORBIDDEN', {
                            code: 'CONSENT_REQUIRED',
                            message: 'Consent required for: terms',
                            missingDocuments: ['terms'],
                        })
                    }
                },
            })
            return hook !== null
        })
        observe('hookCreated', hookOutcome)
        if (!hook) return
        const createdHook = hook
        observe(
            'matched',
            outcome(() => createdHook.matcher({ path: h.path } as Parameters<typeof createdHook.matcher>[0])),
        )

        const session: ConsentSession =
            h.sessionKind === 'valid'
                ? {
                      user: { id: 'u_1' },
                      session: { id: 's_1', userId: 'u_1' },
                  }
                : h.sessionKind === 'empty-id'
                  ? {
                        user: { id: '' },
                        session: { id: 's_1', userId: '' },
                    }
                  : null
        const handlerResult = await settled(async () => {
            await createdHook.handler({
                path: h.path,
                headers: reqHeaders,
                context: {
                    adapter: db.adapter,
                    session,
                    getSessionFromCtx: async () => session,
                    ...(h.serialMode === 'no-options'
                        ? {}
                        : h.serialMode === 'no-database'
                          ? { options: { advanced: {} } }
                          : { options: h.serialMode ? { advanced: { database: { generateId: 'serial' } } } : {} }),
                },
            } as unknown as Parameters<typeof createdHook.handler>[0])
            return null
        })
        if (h.sessionKind !== 'valid' && asserted) {
            observe('handler', { unexpectedAssert: true })
            return
        }
        observe('handler', handlerResult)
        if (h.sessionKind === 'valid') {
            observe('assertInput', capturedInput)
        }
    },
    check: traceCheck('enforce/plugin-order-and-hook'),
    calibrations: [
        {
            name: 'bearer after consent allowed',
            law: 'enforce/plugin-order-and-hook',
            history: { constructed: 'bearer-after-consent' },
            corrupt: (trace) => replaceAt(trace, 'order', () => ({ returned: null })),
        },
        {
            name: 'unaccepted user bypasses enforce hook',
            law: 'enforce/plugin-order-and-hook',
            history: { constructed: 'bearer-after-consent' },
            corrupt: (trace) => replaceAt(trace, 'handler', () => ({ returned: null })),
        },
    ],
})
