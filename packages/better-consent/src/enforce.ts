import type { DBAdapter } from '@better-auth/core/db/adapter'
import { BetterAuthError } from '@better-auth/core/error'
import type { BetterAuthPlugin } from 'better-auth'
import { createAuthMiddleware, getSessionFromCtx } from 'better-auth/api'

import type { ConsentEnforceOptions, ConsentSession, ConsentUser } from './types'

const hardcodedExactSafelist = new Set([
    '/get-session',
    '/sign-out',
    '/delete-user',
    '/delete-anonymous-user',
    '/admin/stop-impersonating',
    '/verify-email',
    '/error',
    '/ok',
])

const hardcodedSegmentPrefixes = [
    '/delete-user',
    '/sign-in',
    '/sign-up',
    '/callback',
    '/oauth2',
    '/two-factor',
    '/consent',
]

export function normalizeAuthPath(rawPath: string): string {
    const base = rawPath.replace(/[?#].*$/su, '')
    let decoded = base
    try {
        decoded = decodeURIComponent(base)
    } catch {
        // Leave malformed percent escapes untouched rather than crashing middleware.
    }
    const segments: string[] = []
    for (const segment of decoded.split('/')) {
        if (!segment || segment === '.') continue
        if (segment === '..') {
            segments.pop()
            continue
        }
        segments.push(segment)
    }
    return `/${segments.join('/')}`
}

export function isHardcodedSafelistPath(path: string): boolean {
    const normalized = normalizeAuthPath(path)
    if (hardcodedExactSafelist.has(normalized)) return true
    if (normalized.startsWith('/revoke-session')) return true
    return hardcodedSegmentPrefixes.some((prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`))
}

export function matchesPathPattern(normalizedPath: string, pattern: string | RegExp): boolean {
    if (pattern instanceof RegExp) {
        pattern.lastIndex = 0
        return pattern.test(normalizedPath)
    }
    if (pattern.endsWith('/*')) {
        const prefix = normalizeAuthPath(pattern.slice(0, -2))
        if (prefix === '/') return true
        return normalizedPath === prefix || normalizedPath.startsWith(`${prefix}/`)
    }
    if (pattern.endsWith('*')) {
        const prefix = normalizeAuthPath(pattern.slice(0, -1))
        return normalizedPath.startsWith(prefix)
    }
    return normalizedPath === normalizeAuthPath(pattern)
}

export function shouldEnforcePath(path: string | undefined, enforce: ConsentEnforceOptions | undefined): boolean {
    if (!enforce?.enabled || !path) return false
    const normalized = normalizeAuthPath(path)
    if (isHardcodedSafelistPath(normalized)) return false
    if (enforce.excludePaths?.some((pattern) => matchesPathPattern(normalized, pattern))) return false
    if (enforce.paths && enforce.paths.length > 0) {
        return enforce.paths.some((pattern) => matchesPathPattern(normalized, pattern))
    }
    return true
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
        matcher: (ctx) => shouldEnforcePath(ctx.path, enforce),
        handler: createAuthMiddleware(async (ctx) => {
            const session = await getSessionFromCtx(ctx)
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
