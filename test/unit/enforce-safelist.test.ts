import { BetterAuthError } from '@better-auth/core/error'
import { describe, expect, it } from 'vitest'

import {
    isHardcodedSafelistPath,
    matchesPathPattern,
    normalizeAuthPath,
    shouldEnforcePath,
    validatePluginOrder,
} from '../../packages/better-consent/src/enforce'

describe('enforce safelist, path matching & plugin order', () => {
    it('normalizes query strings, hashes, dot segments, and percent escapes safely while rejecting smuggling/traversal', () => {
        expect(normalizeAuthPath('/consent/status?foo=1#bar')).toBe('/consent/status')
        expect(normalizeAuthPath('/consent/status/')).toBe('/consent/status')
        expect(normalizeAuthPath('/./consent/status')).toBe('/consent/status')
        expect(normalizeAuthPath('/user/../consent/./accept')).toBe('/consent/accept')
        expect(normalizeAuthPath('/consent/%61ccept')).toBe('/consent/accept')
        expect(normalizeAuthPath('/bad/%E0%A4%A/path')).toBe('/bad/%E0%A4%A/path')
        expect(normalizeAuthPath('/')).toBe('/')

        // Reject missing leading slash, protocol-relative, backslash, null byte, and encoded traversal/separators
        expect(normalizeAuthPath('get-session')).toBeNull()
        expect(normalizeAuthPath('//get-session')).toBeNull()
        expect(normalizeAuthPath('//evil.com/../get-session')).toBeNull()
        expect(normalizeAuthPath('/sign-in/a\\b')).toBeNull()
        expect(normalizeAuthPath('/sign-in/a\0b')).toBeNull()
        expect(normalizeAuthPath('/items/foo%2F..%2F..%2Fget-session')).toBeNull()
        expect(normalizeAuthPath('/sign-in/%2e%2e/update-user')).toBeNull()
        expect(normalizeAuthPath('/sign-in/%2e')).toBeNull()
        expect(normalizeAuthPath('/sign-in/a%5Cb')).toBeNull()
        expect(normalizeAuthPath('/sign-in/a%00b')).toBeNull()
    })

    it('always allows hardcoded deadlock-prevention safelist paths', () => {
        const safelisted = [
            '/get-session',
            '/sign-out',
            '/revoke-session',
            '/revoke-session/all',
            '/revoke-sessions',
            '/revoke-other-sessions',
            '/delete-user',
            '/delete-user/callback',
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
            '/magic-link/verify',
            '/email-otp/verify-email',
            '/phone-number/verify',
            '/one-time-token/verify',
            '/multi-session/list-device-sessions',
            '/multi-session/revoke',
            '/two-factor/verify-totp',
            '/error',
            '/ok',
            '/consent/status',
            '/consent/accept',
            '/consent/revoke',
            '/profile/../consent/accept',
        ]
        for (const path of safelisted) {
            expect(isHardcodedSafelistPath(path)).toBe(true)
            expect(shouldEnforcePath(path, { enabled: true })).toBe(false)
        }

        const protectedPaths = [
            '/consent/../profile',
            '/admin/list-users',
            '/organization/create',
            '/api-key/create',
            '/get-session-extra',
            '/revoke-session-extra',
            '/reset-password-extra',
            '/multi-session-extra',
            '/consent-extra',
            '//get-session',
            '//evil.com/../get-session',
            '/items/foo%2F..%2F..%2Fget-session',
        ]
        for (const path of protectedPaths) {
            expect(isHardcodedSafelistPath(path)).toBe(false)
            expect(shouldEnforcePath(path, { enabled: true })).toBe(true)
            expect(shouldEnforcePath(path, { enabled: true, paths: ['/billing/*'] })).toBe(
                normalizeAuthPath(path) === null,
            )
        }
    })

    it('evaluates exact, wildcard, prefix, excludePaths, and stateful RegExp patterns reliably', () => {
        const globalRegex = /^\/billing\/.*/gu
        expect(matchesPathPattern('/billing/checkout', globalRegex)).toBe(true)
        expect(matchesPathPattern('/billing/invoices', globalRegex)).toBe(true)
        expect(matchesPathPattern('/admin/*', '/*')).toBe(true)
        expect(matchesPathPattern('/admin/users', '/admin/*')).toBe(true)
        expect(matchesPathPattern('/admin-extra', '/admin/*')).toBe(false)
        expect(matchesPathPattern('/admin-extra', '/admin*')).toBe(true)

        expect(shouldEnforcePath('/profile', { enabled: false })).toBe(false)
        expect(
            shouldEnforcePath('/billing/checkout', {
                enabled: true,
                paths: ['/billing/*', /^\/projects\/.*/gu],
                excludePaths: ['/billing/public/*'],
            }),
        ).toBe(true)
        expect(
            shouldEnforcePath('/billing/public/pricing', {
                enabled: true,
                paths: ['/billing/*'],
                excludePaths: ['/billing/public/*'],
            }),
        ).toBe(false)
        expect(
            shouldEnforcePath('/settings', {
                enabled: true,
                paths: ['/billing/*'],
            }),
        ).toBe(false)
    })

    it('detects wrong registration order between bearer and consent plugins at init', () => {
        expect(() => validatePluginOrder([{ id: 'bearer' }, { id: 'consent' }])).not.toThrow()
        expect(() => validatePluginOrder([{ id: 'admin' }, { id: 'consent' }])).not.toThrow()
        expect(() => validatePluginOrder([{ id: 'consent' }, { id: 'bearer' }])).toThrow(BetterAuthError)
    })
})
