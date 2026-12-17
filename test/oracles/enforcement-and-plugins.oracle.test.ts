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
   and hashes, rejects non-leading-slash / protocol-relative (`//`) / backslash / null-byte / encoded separator or dot
   traversal paths with `null`, decodes valid percent-escapes per segment without crashing on malformed escapes, and
   collapses literal `.`/`..` segments. Hardcoded deadlock-prevention paths (`/get-session`, `/sign-out`,
   `/revoke-session`, `/revoke-session/*`, `/revoke-sessions`, `/revoke-other-sessions`, `/delete-user`,
   `/delete-user/*`, `/delete-anonymous-user`, `/admin/stop-impersonating`, `/sign-in/*`, `/sign-up/*`, `/callback/*`,
   `/oauth2/*`, `/verify-email`, `/send-verification-email`, `/request-password-reset`, `/reset-password`,
   `/reset-password/*`, `/magic-link/verify`, `/email-otp/*`, `/phone-number/*`, `/one-time-token/verify`,
   `/multi-session/*`, `/two-factor/*`, `/error`, `/ok`, `/consent`, `/consent/*`) are NEVER blocked when
   `shouldEnforcePath` runs, whereas sibling names and fail-closed `null` paths ARE blocked. `excludePaths` overrides
   `paths`, and `/*` matches exact prefix or nested segments without false prefix matching on siblings.
2. `enforce/plugin-order-and-hook`: `validatePluginOrder` throws `BetterAuthError` iff any header-transform plugin
   (`bearer`) appears after `consent`. `createEnforceHook` returns null when `!enforce?.enabled`, evaluates both
   route template (`ctx.path`) and concrete request pathname (`ctx.request.url` minus `baseURL` pathname), and blocks
   only when a valid session exists and consent assertion rejects.

How the oracle knows.
An independent path normalizer and pattern matcher predicts normalization, safelist exemption, enforcement decisions,
plugin order rejection, and middleware execution against the loaded module.

Limits.
Real Better Auth request dispatch is also covered in `test/integration/enforce.test.ts`.
*/
import { oracleProperty } from '@tanstack/oracles'

import type { ConsentEnforceOptions, ConsentSession } from '../../packages/better-consent/src/types'
import {
    createMemoryDb,
    fc,
    outcome,
    replaceAt,
    SEEDS,
    settled,
    traceCheck,
    type Arbitrary,
    type Entry,
    type Observe,
} from './support'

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
    '/revoke-session-extra',
    '/revoke-sessions',
    '/revoke-other-sessions',
    '/delete-user',
    '/delete-user/callback',
    '/delete-user-extra',
    '/delete-anonymous-user',
    '/admin/stop-impersonating',
    '/sign-in/email',
    '/sign-up/email',
    '/callback/github',
    '/oauth2/authorize',
    '/verify-email',
    '/send-verification-email',
    '/request-password-reset',
    '/reset-password',
    '/reset-password/tok123',
    '/reset-password-extra',
    '/magic-link/verify',
    '/email-otp/verify-email',
    '/phone-number/verify',
    '/one-time-token/verify',
    '/multi-session/list-device-sessions',
    '/multi-session-extra',
    '/two-factor/verify',
    '/error',
    '/ok',
    '/consent',
    '/consent/status',
    '/consent/status/',
    '/./consent/status',
    '/consent/accept',
    '/consent/revoke',
    '/consent-extra',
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
    'get-session',
    '//get-session',
    '//evil.com/../get-session',
    '/sign-in/a\\b',
    '/sign-in/a\0b',
    '/items/foo%2F..%2F..%2Fget-session',
    '/sign-in/%2e%2e/update-user',
    '/sign-in/%2e',
    '/sign-in/a%5Cb',
    '/sign-in/a%00b',
]

const patternSpecArb: Arbitrary<PatternSpec> = fc.oneof(
    fc.record({
        kind: fc.constant<'exact'>('exact'),
        value: fc.constantFrom('/update-user', '/billing/checkout', '/admin', '//bad-exact'),
    }),
    fc.record({
        kind: fc.constant<'slash-star'>('slash-star'),
        value: fc.constantFrom('/billing/*', '/*', '/a/../*', '/admin/*', '//bad/*'),
    }),
    fc.record({
        kind: fc.constant<'star'>('star'),
        value: fc.constantFrom('/admin*', '//bad*'),
    }),
    fc.record({
        kind: fc.constant<'regex'>('regex'),
        prefix: fc.constantFrom('billing', 'update'),
        global: fc.boolean(),
    }),
)

const enforcePathHistoryArb: Arbitrary<EnforcePathHistory> = fc.record({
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

function modelNormalize(raw: string): string | null {
    const base = raw.replace(/[?#].*$/su, '')
    if (!base.startsWith('/') || base.includes('//') || base.includes('\\') || base.includes('\0')) {
        return null
    }
    const out: string[] = []
    for (const seg of base.split('/')) {
        if (!seg || seg === '.') continue
        if (seg === '..') {
            out.pop()
            continue
        }
        let decoded = seg
        try {
            decoded = decodeURIComponent(seg)
        } catch {
            // Ignore malformed escape sequences.
        }
        if (
            decoded.includes('/') ||
            decoded.includes('\\') ||
            decoded.includes('\0') ||
            decoded === '.' ||
            decoded === '..'
        ) {
            return null
        }
        out.push(decoded)
    }
    return `/${out.join('/')}`
}

const EXACT_SAFE = new Set([
    '/get-session',
    '/sign-out',
    '/revoke-sessions',
    '/revoke-other-sessions',
    '/delete-anonymous-user',
    '/admin/stop-impersonating',
    '/verify-email',
    '/send-verification-email',
    '/request-password-reset',
    '/magic-link/verify',
    '/one-time-token/verify',
    '/error',
    '/ok',
])
const PREFIX_SAFE = [
    '/revoke-session',
    '/delete-user',
    '/sign-in',
    '/sign-up',
    '/callback',
    '/oauth2',
    '/two-factor',
    '/multi-session',
    '/reset-password',
    '/email-otp',
    '/phone-number',
    '/consent',
]

function isModelNormalizedSafelist(n: string): boolean {
    if (EXACT_SAFE.has(n)) return true
    return PREFIX_SAFE.some((p) => n === p || n.startsWith(`${p}/`))
}

function modelSafelist(raw: string): boolean {
    const n = modelNormalize(raw)
    return n !== null && isModelNormalizedSafelist(n)
}

function modelMatches(normalized: string, spec: PatternSpec): boolean {
    if (spec.kind === 'regex') return new RegExp(`^/${spec.prefix}(?:/.*)?$`, 'u').test(normalized)
    if (spec.kind === 'slash-star') {
        if (spec.value === '/*') return true
        const prefix = modelNormalize(spec.value.slice(0, -2))
        if (prefix === '/') return true
        return prefix !== null && (normalized === prefix || normalized.startsWith(`${prefix}/`))
    }
    if (spec.kind === 'star') {
        const prefix = modelNormalize(spec.value.slice(0, -1))
        return prefix !== null && normalized.startsWith(prefix)
    }
    return normalized === modelNormalize(spec.value)
}

function modelEnforceCandidates(
    candidates: readonly string[],
    enforceEnabled: boolean,
    hasExclude: boolean,
    exclude: PatternSpec | null,
    includeMode: IncludeMode,
    include: PatternSpec | null,
): boolean {
    if (!enforceEnabled || candidates.length === 0) return false
    const norms: string[] = []
    for (const c of candidates) {
        const n = modelNormalize(c)
        if (n === null) return true
        norms.push(n)
    }
    if (norms.every(isModelNormalizedSafelist)) return false
    if (hasExclude && exclude && norms.some((n) => modelMatches(n, exclude))) return false
    if (includeMode === 'pattern' && include) return norms.some((n) => modelMatches(n, include))
    return true
}

function modelEnforcePaths(h: EnforcePathHistory): readonly Entry[] {
    const normalized = h.rawPath !== undefined ? modelNormalize(h.rawPath) : null
    const safelist = h.rawPath !== undefined ? modelSafelist(h.rawPath) : null
    const shouldEnforce = modelEnforceCandidates(
        h.rawPath ? [h.rawPath] : [],
        h.enforceMode === 'enabled',
        h.hasExclude,
        h.exclude,
        h.includeMode,
        h.include,
    )
    const nullPathProbes =
        h.include.kind === 'slash-star' || h.include.kind === 'star' || h.include.kind === 'exact'
            ? { returned: modelMatches('null/x', h.include) }
            : null
    return [
        ['normalized', normalized === null ? null : { returned: normalized }],
        ['safelist', safelist === null ? null : { returned: safelist }],
        ['shouldEnforce', { returned: shouldEnforce }],
        ['nullPathProbes', nullPathProbes],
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
    'unsafe-path-enforced',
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
            'For every raw request path and enforce option set, unsafe traversal/separator paths normalize to null and fail closed, hardcoded auth and consent safelist paths (including segment-bounded routes and literal traversals) are never enforced, excludePaths take precedence over paths, and stateful global RegExp patterns match reproducibly.',
        authority: 'Spec §5.3 deadlock prevention safelist and hardened path normalization.',
        limits: 'Plugin ordering and middleware invocation are checked in enforce/plugin-order-and-hook.',
    },
    histories: {
        arbitrary: enforcePathHistoryArb,
        runs: 400,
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
                name: 'unsafe-encoded-traversal',
                enters: ['unsafe-path-enforced'],
                build: (b) => ({
                    ...b,
                    enforceMode: 'enabled',
                    rawPath: '/items/foo%2F..%2F..%2Fget-session',
                    hasExclude: false,
                    includeMode: 'pattern',
                    include: { kind: 'exact', value: '/update-user' },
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
            {
                name: 'root-traversal-slash-star',
                enters: ['include-matched'],
                build: (b) => ({
                    ...b,
                    enforceMode: 'enabled',
                    rawPath: '/update-user',
                    hasExclude: false,
                    includeMode: 'pattern',
                    include: { kind: 'slash-star', value: '/a/../*' },
                }),
            },
            ...(
                [
                    '//get-session',
                    '//evil.com/../get-session',
                    'get-session',
                    '/sign-in/a\\b',
                    '/sign-in/a\0b',
                    '/sign-in/a%5Cb',
                    '/sign-in/a%00b',
                    '/sign-in/%2e',
                    '/sign-in/%2e%2e/update-user',
                    '/./consent/status',
                    '/consent/status/',
                    '/revoke-session-extra',
                    '/reset-password-extra',
                    '/multi-session-extra',
                    '/consent-extra',
                    '/revoke-other-sessions',
                    '/send-verification-email',
                    '/request-password-reset',
                    '/reset-password',
                    '/magic-link/verify',
                    '/email-otp/verify-email',
                    '/phone-number/verify',
                    '/one-time-token/verify',
                    '/multi-session/list-device-sessions',
                ] as const
            ).map((routePath, index) => ({
                name: `route-${index}-${routePath.replace(/[^a-z0-9]+/giu, '_')}`,
                enters: [] as const,
                build: (b: EnforcePathHistory): EnforcePathHistory => ({
                    ...b,
                    enforceMode: 'enabled',
                    rawPath: routePath,
                    hasExclude: false,
                    includeMode: 'pattern',
                    include: { kind: 'slash-star', value: '//bad/*' },
                }),
            })),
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
        if (h.rawPath && modelNormalize(h.rawPath) === null) states.push('unsafe-path-enforced')
        if (h.rawPath === '/bad/%E0%A4%A/route') states.push('malformed-escape')
        if (h.enforceMode === 'enabled' && h.rawPath && !modelSafelist(h.rawPath)) {
            const norm = modelNormalize(h.rawPath)
            if (norm !== null) {
                if (h.hasExclude && modelMatches(norm, h.exclude)) states.push('excluded')
                else if (h.includeMode === 'empty') states.push('empty-include')
                else if (h.includeMode === 'pattern') {
                    const matched = modelMatches(norm, h.include)
                    states.push(matched ? 'include-matched' : 'include-missed')
                    if (
                        !matched &&
                        h.include.kind === 'exact' &&
                        h.include.value === '/admin' &&
                        norm === '/admin-extra'
                    ) {
                        states.push('exact-prefix-miss')
                    }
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
            const normForRegex = mod.normalizeAuthPath(h.rawPath)
            if (normForRegex !== null) {
                outcome(() => mod.matchesPathPattern(normForRegex, options.paths![0]!))
            }
        }
        observe(
            'normalized',
            h.rawPath !== undefined
                ? (() => {
                      const res = outcome(() => mod.normalizeAuthPath(h.rawPath!))
                      return 'returned' in res && res.returned === null ? null : res
                  })()
                : null,
        )
        observe('safelist', h.rawPath !== undefined ? outcome(() => mod.isHardcodedSafelistPath(h.rawPath!)) : null)
        observe(
            'shouldEnforce',
            outcome(() => mod.shouldEnforcePath(h.rawPath, options)),
        )
        observe(
            'nullPathProbes',
            h.include.kind === 'slash-star' || h.include.kind === 'star' || h.include.kind === 'exact'
                ? outcome(() => mod.matchesPathPattern('null/x', compileSpec(h.include)))
                : null,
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

interface RequestScenario {
    readonly name: string
    readonly ctxPath: string | undefined
    readonly reqKind: 'omitted' | 'empty-url' | 'url'
    readonly reqUrl?: string | undefined
    readonly baseUrl?: string | undefined
    readonly basePath?: string | undefined
    readonly contextShape?: 'default' | 'empty' | 'empty-options'
    readonly includePaths?: readonly string[] | undefined
    readonly excludePaths?: readonly string[] | undefined
}

const REQUEST_SCENARIOS: readonly RequestScenario[] = [
    { name: 'plain-update', ctxPath: '/update-user', reqKind: 'omitted' },
    { name: 'consent-status', ctxPath: '/consent/status', reqKind: 'omitted' },
    { name: 'get-session', ctxPath: '/get-session', reqKind: 'omitted' },
    { name: 'billing-pay', ctxPath: '/billing/pay', reqKind: 'omitted' },
    {
        name: 'template-match-paths',
        ctxPath: '/workspace/:slug',
        reqKind: 'url',
        reqUrl: 'http://localhost:3000/api/auth/workspace/secret?x=1',
        includePaths: ['/workspace/secret'],
    },
    {
        name: 'template-miss-paths',
        ctxPath: '/workspace/:slug',
        reqKind: 'url',
        reqUrl: 'http://localhost:3000/api/auth/workspace/public',
        includePaths: ['/workspace/secret'],
    },
    {
        name: 'template-excluded',
        ctxPath: '/workspace/:slug',
        reqKind: 'url',
        reqUrl: 'http://localhost:3000/api/auth/workspace/public',
        excludePaths: ['/workspace/public'],
    },
    {
        name: 'custom-trailing-base',
        ctxPath: '/workspace/:slug',
        reqKind: 'url',
        reqUrl: 'HTTP://localhost:3000/custom/auth/workspace/secret?q=1#frag',
        baseUrl: 'http://localhost:3000/custom/auth//',
        includePaths: ['/workspace/secret'],
    },
    {
        name: 'relative-custom-base',
        ctxPath: '/workspace/:slug',
        reqKind: 'url',
        reqUrl: '/custom/auth/workspace/secret',
        baseUrl: '/custom/auth',
        includePaths: ['/workspace/secret'],
    },
    {
        name: 'empty-base-fallback',
        ctxPath: '/workspace/:slug',
        reqKind: 'url',
        reqUrl: 'http://localhost:3000/api/auth/workspace/secret',
        baseUrl: '',
        includePaths: ['/workspace/secret'],
    },
    {
        name: 'root-base-no-path',
        ctxPath: undefined,
        reqKind: 'url',
        reqUrl: 'my+scheme-1.0://localhost:3000',
        baseUrl: 'http://localhost:3000/',
        includePaths: ['/workspace/secret'],
    },
    {
        name: 'root-base-query-no-path',
        ctxPath: undefined,
        reqKind: 'url',
        reqUrl: 'http://localhost:3000?a/b=1#frag',
        baseUrl: 'http://localhost:3000/',
        includePaths: ['/'],
    },
    {
        name: 'bad-base-fallback',
        ctxPath: '/workspace/:slug',
        reqKind: 'url',
        reqUrl: 'http://localhost:3000/api/auth/workspace/secret',
        baseUrl: 'http://[bad',
        includePaths: ['/workspace/secret'],
    },
    {
        name: 'exact-base-url-root',
        ctxPath: undefined,
        reqKind: 'url',
        reqUrl: 'http://localhost:3000/api/auth?x=1',
        includePaths: ['/'],
    },
    {
        name: 'mismatched-base-prefix',
        ctxPath: undefined,
        reqKind: 'url',
        reqUrl: 'http://localhost:3000/api/auth-evil/workspace/secret',
        includePaths: ['/workspace/secret'],
    },
    {
        name: 'empty-request-url',
        ctxPath: '/update-user',
        reqKind: 'empty-url',
        reqUrl: '',
    },
    {
        name: 'both-safelisted',
        ctxPath: '/callback/:id',
        reqKind: 'url',
        reqUrl: 'http://localhost:3000/api/auth/callback/github',
    },
    {
        name: 'template-not-safelist-url-safe',
        ctxPath: '/:slug',
        reqKind: 'url',
        reqUrl: 'http://localhost:3000/api/auth/ok',
    },
    {
        name: 'ctx-safe-url-unsafe',
        ctxPath: '/consent/:action',
        reqKind: 'url',
        reqUrl: 'http://localhost:3000/api/auth/workspace/secret',
    },
    {
        name: 'encoded-traversal-fail-closed',
        ctxPath: '/workspace/:slug',
        reqKind: 'url',
        reqUrl: 'http://localhost:3000/api/auth/workspace/a%2F..%2F..%2Fget-session',
        includePaths: ['/other'],
    },
    {
        name: 'custom-basepath-no-baseurl-enforced',
        ctxPath: '/workspace/:slug',
        reqKind: 'url',
        reqUrl: 'http://localhost:3000/custom/auth/workspace/secret',
        basePath: '/custom/auth',
        includePaths: ['/workspace/secret'],
    },
    {
        name: 'custom-basepath-no-baseurl-root',
        ctxPath: undefined,
        reqKind: 'url',
        reqUrl: 'http://localhost:3000/custom/auth',
        basePath: '/custom/auth',
        includePaths: ['/'],
    },
    {
        name: 'custom-basepath-empty-string-fallback',
        ctxPath: '/workspace/:slug',
        reqKind: 'url',
        reqUrl: 'http://localhost:3000/api/auth/workspace/secret',
        basePath: '',
        includePaths: ['/workspace/secret'],
    },
    {
        name: 'custom-basepath-malformed-baseurl',
        ctxPath: '/workspace/:slug',
        reqKind: 'url',
        reqUrl: 'http://localhost:3000/custom/auth/workspace/secret',
        baseUrl: 'http://[bad',
        basePath: '/custom/auth',
        includePaths: ['/workspace/secret'],
    },
    {
        name: 'custom-basepath-baseurl-overrides',
        ctxPath: '/workspace/:slug',
        reqKind: 'url',
        reqUrl: 'http://localhost:3000/api/v2/workspace/secret',
        baseUrl: 'http://localhost:3000/api/v2',
        basePath: '/custom/auth',
        includePaths: ['/workspace/secret'],
    },
    {
        name: 'context-empty-without-options',
        ctxPath: undefined,
        reqKind: 'url',
        reqUrl: 'http://localhost:3000/api/auth/update-user',
        contextShape: 'empty',
        includePaths: ['/update-user'],
    },
    {
        name: 'context-empty-options-without-basepath',
        ctxPath: undefined,
        reqKind: 'url',
        reqUrl: 'http://localhost:3000/api/auth/update-user',
        contextShape: 'empty-options',
        includePaths: ['/update-user'],
    },
]

interface PluginAndHookHistory {
    readonly pluginsUndefined: boolean
    readonly pluginOrder: readonly ('consent' | 'bearer' | 'admin' | 'unnamed')[]
    readonly enforceMode: EnforceMode
    readonly authoritativeSession: boolean
    readonly scenario: RequestScenario
    readonly sessionKind: HookSessionKind
    readonly assertRejects: boolean
    readonly serialMode: boolean | 'no-options' | 'no-database' | 'stateful'
}

const pluginOrderArb = fc.shuffledSubarray(['consent', 'bearer', 'admin', 'unnamed'] as const, {
    minLength: 0,
    maxLength: 4,
})

const pluginAndHookHistoryArb: Arbitrary<PluginAndHookHistory> = fc.record({
    pluginsUndefined: fc.boolean(),
    pluginOrder: pluginOrderArb,
    enforceMode: fc.constantFrom<EnforceMode>('undefined', 'disabled', 'enabled'),
    authoritativeSession: fc.boolean(),
    scenario: fc.constantFrom(...REQUEST_SCENARIOS),
    sessionKind: fc.constantFrom<HookSessionKind>('none', 'empty-id', 'valid'),
    assertRejects: fc.boolean(),
    serialMode: fc.constantFrom<boolean | 'no-options' | 'no-database' | 'stateful'>(
        false,
        true,
        'no-options',
        'no-database',
        'stateful',
    ),
})

function modelExtractRawUrlPathname(url: string): string {
    const withoutQuery = url.replace(/[?#].*$/su, '')
    const m = /^[a-z][a-z0-9+.-]*:\/\/[^/]*/iu.exec(withoutQuery)
    return m ? withoutQuery.slice(m[0].length) || '/' : withoutQuery
}

function modelExtractReqAuthPath(scenario: RequestScenario): string | null {
    if (scenario.reqKind !== 'url' || !scenario.reqUrl) return null
    const rawPathname = modelExtractRawUrlPathname(scenario.reqUrl)
    let basePath = scenario.basePath || '/api/auth'
    if (scenario.baseUrl) {
        try {
            basePath = new URL(scenario.baseUrl, 'http://consent.invalid').pathname
        } catch {
            // Fall back to /api/auth.
        }
    }
    const cleanBase = basePath.replace(/\/+$/u, '')
    if (!cleanBase) return rawPathname
    if (rawPathname === cleanBase) return '/'
    if (rawPathname.startsWith(`${cleanBase}/`)) return rawPathname.slice(cleanBase.length)
    return null
}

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
    const candidates: string[] = []
    if (h.scenario.ctxPath) candidates.push(h.scenario.ctxPath)
    const reqAuthPath = modelExtractReqAuthPath(h.scenario)
    if (reqAuthPath) candidates.push(reqAuthPath)

    const matched = modelEnforceCandidates(
        candidates,
        true,
        Boolean(h.scenario.excludePaths?.length),
        h.scenario.excludePaths?.[0] ? { kind: 'exact', value: h.scenario.excludePaths[0] } : null,
        h.scenario.includePaths?.length ? 'pattern' : 'none',
        h.scenario.includePaths?.[0] ? { kind: 'exact', value: h.scenario.includePaths[0] } : null,
    )
    const crashesAuthoritative = h.authoritativeSession && h.serialMode === 'no-options'
    const effectiveValid =
        h.sessionKind === 'valid' && !crashesAuthoritative && !(h.authoritativeSession && h.serialMode === 'stateful')
    const hookOutcome = crashesAuthoritative
        ? { threw: 'TypeError' }
        : !effectiveValid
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
    if (effectiveValid) {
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
            'For every plugin list, validatePluginOrder throws BetterAuthError iff bearer is ordered after consent. createEnforceHook returns null unless enforce.enabled is true, evaluates both ctx.path and concrete request URL path, skips unauthenticated contexts, and invokes assertConsentForActor only when matched.',
        authority: 'Spec §5.3 Better Auth bearer plugin collision defense and enforce middleware.',
        limits: 'Auth middleware execution uses a stubbed session reader and service assertion double.',
    },
    histories: {
        arbitrary: pluginAndHookHistoryArb,
        runs: 260,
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
                    authoritativeSession: false,
                    scenario: REQUEST_SCENARIOS[0]!,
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
                    authoritativeSession: false,
                    scenario: REQUEST_SCENARIOS[0]!,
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
                    authoritativeSession: false,
                    scenario: REQUEST_SCENARIOS[0]!,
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
                    authoritativeSession: false,
                    scenario: REQUEST_SCENARIOS[0]!,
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
                    authoritativeSession: false,
                    scenario: REQUEST_SCENARIOS[0]!,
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
                    authoritativeSession: false,
                    scenario: REQUEST_SCENARIOS[0]!,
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
                    authoritativeSession: false,
                    scenario: REQUEST_SCENARIOS[0]!,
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
                    authoritativeSession: false,
                    scenario: REQUEST_SCENARIOS[0]!,
                    sessionKind: 'valid',
                    assertRejects: true,
                    serialMode: false,
                }),
            },
            {
                name: 'authoritative-clears-cached-session',
                enters: ['hook-no-session'],
                build: () => ({
                    pluginsUndefined: false,
                    pluginOrder: ['consent'],
                    enforceMode: 'enabled',
                    authoritativeSession: true,
                    scenario: REQUEST_SCENARIOS[0]!,
                    sessionKind: 'valid',
                    assertRejects: true,
                    serialMode: 'stateful',
                }),
            },
            {
                name: 'non-authoritative-uses-cached-session',
                enters: ['hook-blocked'],
                build: () => ({
                    pluginsUndefined: false,
                    pluginOrder: ['consent'],
                    enforceMode: 'enabled',
                    authoritativeSession: false,
                    scenario: REQUEST_SCENARIOS[0]!,
                    sessionKind: 'valid',
                    assertRejects: true,
                    serialMode: 'stateful',
                }),
            },
            ...REQUEST_SCENARIOS.slice(4).map((scenario) => ({
                name: `req-${scenario.name}`,
                enters: [] as const,
                build: (): PluginAndHookHistory => ({
                    pluginsUndefined: false,
                    pluginOrder: ['bearer', 'consent'],
                    enforceMode: 'enabled',
                    authoritativeSession: false,
                    scenario,
                    sessionKind: 'valid',
                    assertRejects: false,
                    serialMode: false,
                }),
            })),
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
        else if (
            h.sessionKind === 'none' ||
            (h.authoritativeSession && (h.serialMode === 'stateful' || h.serialMode === 'no-options'))
        )
            states.push('hook-no-session')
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
            h.enforceMode === 'undefined'
                ? undefined
                : {
                      enabled: h.enforceMode === 'enabled',
                      ...(h.authoritativeSession ? { authoritativeSession: true } : {}),
                      ...(h.scenario.includePaths ? { paths: h.scenario.includePaths } : {}),
                      ...(h.scenario.excludePaths ? { excludePaths: h.scenario.excludePaths } : {}),
                  }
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
        const requestObj =
            h.scenario.reqKind === 'omitted'
                ? undefined
                : h.scenario.reqKind === 'empty-url'
                  ? { url: h.scenario.reqUrl }
                  : { url: h.scenario.reqUrl }
        const matcherContext =
            h.scenario.contextShape === 'empty'
                ? {}
                : h.scenario.contextShape === 'empty-options'
                  ? { options: {} }
                  : h.scenario.baseUrl !== undefined || h.scenario.basePath !== undefined
                    ? {
                          ...(h.scenario.baseUrl !== undefined ? { baseURL: h.scenario.baseUrl } : {}),
                          ...(h.scenario.basePath !== undefined ? { options: { basePath: h.scenario.basePath } } : {}),
                      }
                    : undefined
        observe(
            'matched',
            outcome(() =>
                createdHook.matcher({
                    path: h.scenario.ctxPath,
                    ...(requestObj !== undefined ? { request: requestObj } : {}),
                    context: matcherContext,
                } as Parameters<typeof createdHook.matcher>[0]),
            ),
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
        const effectiveValid =
            h.sessionKind === 'valid' &&
            !(h.authoritativeSession && (h.serialMode === 'stateful' || h.serialMode === 'no-options'))
        const handlerResult = await settled(async () => {
            await createdHook.handler({
                path: h.scenario.ctxPath,
                headers: reqHeaders,
                context: {
                    adapter: db.adapter,
                    session,
                    getSessionFromCtx: async () => session,
                    ...(h.serialMode === 'no-options'
                        ? {}
                        : h.serialMode === 'no-database'
                          ? { options: { advanced: {} } }
                          : h.serialMode === 'stateful'
                            ? { options: { database: {} } }
                            : { options: h.serialMode ? { advanced: { database: { generateId: 'serial' } } } : {} }),
                },
            } as unknown as Parameters<typeof createdHook.handler>[0])
            return null
        })
        if (!effectiveValid && asserted) {
            observe('handler', { unexpectedAssert: true })
            return
        }
        observe('handler', handlerResult)
        if (effectiveValid) {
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
