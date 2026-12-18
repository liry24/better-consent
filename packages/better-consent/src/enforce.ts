import type { DBAdapter } from '@better-auth/core/db/adapter'
import { BetterAuthError } from '@better-auth/core/error'
import type { BetterAuthPlugin } from 'better-auth'
import { createAuthMiddleware, getAuthoritativeSessionFromCtx, getSessionFromCtx } from 'better-auth/api'

import type { ConsentEnforceOptions, ConsentSession, ConsentUser } from './types'

const hardcodedExactSafelist = new Set([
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

const hardcodedSegmentPrefixes = [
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

export function normalizeAuthPath(rawPath: string): string | null {
    const base = rawPath.replace(/[?#].*$/su, '')
    if (!base.startsWith('/') || base.includes('//')) {
        return null
    }
    const segments: string[] = []
    for (const rawSegment of base.split('/')) {
        if (!rawSegment || rawSegment === '.') continue
        if (rawSegment === '..') {
            segments.pop()
            continue
        }
        let decoded = rawSegment
        try {
            decoded = decodeURIComponent(rawSegment)
        } catch {
            // Leave malformed percent escapes untouched rather than crashing middleware.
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
        segments.push(decoded)
    }
    return `/${segments.join('/')}`
}

function isNormalizedSafelistPath(normalized: string): boolean {
    if (hardcodedExactSafelist.has(normalized)) return true
    return hardcodedSegmentPrefixes.some((prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`))
}

export function isHardcodedSafelistPath(path: string): boolean {
    const normalized = normalizeAuthPath(path)
    return normalized !== null && isNormalizedSafelistPath(normalized)
}

export function matchesPathPattern(normalizedPath: string, pattern: string | RegExp): boolean {
    if (pattern instanceof RegExp) {
        pattern.lastIndex = 0
        return pattern.test(normalizedPath)
    }
    if (pattern.endsWith('/*')) {
        if (pattern === '/*') return true
        const prefix = normalizeAuthPath(pattern.slice(0, -2))
        if (prefix === '/') return true
        return prefix !== null && (normalizedPath === prefix || normalizedPath.startsWith(`${prefix}/`))
    }
    if (pattern.endsWith('*')) {
        const prefix = normalizeAuthPath(pattern.slice(0, -1))
        return prefix !== null && normalizedPath.startsWith(prefix)
    }
    return normalizedPath === normalizeAuthPath(pattern)
}

function extractRawUrlPathname(url: string): string {
    const withoutQuery = url.replace(/[?#].*$/su, '')
    const schemeMatch = /^[a-z][a-z0-9+.-]*:\/\/[^/]*/iu.exec(withoutQuery)
    if (schemeMatch) {
        return withoutQuery.slice(schemeMatch[0].length) || '/'
    }
    return withoutQuery
}

function extractRequestAuthPath(
    request: { url?: string | undefined } | undefined,
    baseURL: string | undefined,
    configuredBasePath?: string,
): string | undefined {
    const rawUrl = request?.url
    if (!rawUrl) return undefined
    const rawPathname = extractRawUrlPathname(rawUrl)
    let basePath = configuredBasePath || '/api/auth'
    if (baseURL) {
        try {
            basePath = new URL(baseURL, 'http://consent.invalid').pathname
        } catch {
            // Fall back to default Better Auth basePath.
        }
    }
    const cleanBase = basePath.replace(/\/+$/u, '')
    if (rawPathname === cleanBase) return '/'
    if (rawPathname.startsWith(`${cleanBase}/`)) {
        return rawPathname.slice(cleanBase.length)
    }
    return undefined
}

function shouldEnforceCandidates(candidates: readonly string[], enforce: ConsentEnforceOptions | undefined): boolean {
    if (!enforce?.enabled || candidates.length === 0) return false
    const normalizedCandidates: string[] = []
    for (const candidate of candidates) {
        const normalized = normalizeAuthPath(candidate)
        if (normalized === null) return true
        normalizedCandidates.push(normalized)
    }
    if (normalizedCandidates.every(isNormalizedSafelistPath)) return false
    if (
        enforce.excludePaths?.some((pattern) =>
            normalizedCandidates.some((candidate) => matchesPathPattern(candidate, pattern)),
        )
    ) {
        return false
    }
    if (enforce.paths && enforce.paths.length > 0) {
        return enforce.paths.some((pattern) =>
            normalizedCandidates.some((candidate) => matchesPathPattern(candidate, pattern)),
        )
    }
    return true
}

export function shouldEnforcePath(path: string | undefined, enforce: ConsentEnforceOptions | undefined): boolean {
    return shouldEnforceCandidates(path ? [path] : [], enforce)
}

const headerTransformPluginIds = new Set(['bearer'])

export function validatePluginOrder(plugins: readonly { id?: string | undefined }[] | undefined): void {
    if (!plugins) return
    const consentIndex = plugins.findIndex((plugin) => plugin.id === 'consent')
    if (consentIndex === -1) return
    for (let index = consentIndex + 1; index < plugins.length; index++) {
        const plugin = plugins[index]!
        if (plugin.id && headerTransformPluginIds.has(plugin.id)) {
            throw new BetterAuthError(
                `better-consent must be registered AFTER "${plugin.id}" in Better Auth plugins (e.g. plugins: [${plugin.id}(), consent(...)]) so request headers are resolved before consent enforcement runs.`,
            )
        }
    }
}

export function createEnforceHook(
    enforce: ConsentEnforceOptions | undefined,
    service: {
        assertConsentForActor: (
            adapter: DBAdapter,
            input: {
                userId: string
                user: ConsentUser | null
                session: ConsentSession
                headers: Headers
                serial?: boolean | undefined
            },
        ) => Promise<unknown>
    },
): NonNullable<NonNullable<BetterAuthPlugin['hooks']>['before']>[number] | null {
    if (!enforce?.enabled) return null
    return {
        matcher: (ctx) => {
            const candidates: string[] = []
            if (ctx.path) candidates.push(ctx.path)
            const requestPath = extractRequestAuthPath(
                ctx.request,
                ctx.context?.baseURL,
                ctx.context?.options?.basePath,
            )
            if (requestPath) candidates.push(requestPath)
            return shouldEnforceCandidates(candidates, enforce)
        },
        handler: createAuthMiddleware(async (ctx) => {
            const session = enforce.authoritativeSession
                ? await getAuthoritativeSessionFromCtx(ctx)
                : await getSessionFromCtx(ctx)
            if (!session || !session.user.id) return
            await service.assertConsentForActor(ctx.context.adapter, {
                userId: session.user.id,
                user: session.user,
                session,
                headers: new Headers(ctx.headers),
                serial: ctx.context.options?.advanced?.database?.generateId === 'serial',
            })
        }),
    }
}
