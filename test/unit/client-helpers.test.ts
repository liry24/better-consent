import { describe, expect, it } from 'vitest'

import { hasConsent, isConsentExemptPath } from '../../packages/better-consent/src/client'
import type { ConsentStatus } from '../../packages/better-consent/src/types'

function sampleStatus(
    docs: {
        document: 'terms' | 'marketing'
        accepted: boolean
        path?: string | null | undefined
    }[],
): ConsentStatus<'terms' | 'marketing'> {
    return {
        hasPendingConsent: false,
        needsConsent: false,
        pendingDocuments: [],
        enforcedDocuments: [],
        documents: docs.map((doc) => ({
            document: doc.document,
            version: '1.0',
            required: doc.document === 'terms',
            revocable: doc.document !== 'terms',
            applicable: true,
            active: true,
            enforced: doc.document === 'terms',
            accepted: doc.accepted,
            legacyAccepted: false,
            acceptedVersion: doc.accepted ? '1.0' : null,
            acceptedAt: doc.accepted ? new Date('2026-01-01T00:00:00.000Z') : null,
            revokedAt: null,
            lastAction: doc.accepted ? 'accept' : null,
            variant: null,
            revision: null,
            revisions: null,
            acceptedRevision: null,
            effectiveAt: null,
            enforceAt: null,
            path: doc.path ?? null,
            scopes: [],
            upcoming: null,
        })),
    }
}

describe('client helpers: hasConsent & isConsentExemptPath', () => {
    it('evaluates hasConsent across accepted, unaccepted, missing, and null status', () => {
        const status = sampleStatus([
            { document: 'terms', accepted: true, path: '/terms' },
            { document: 'marketing', accepted: false, path: null },
        ])
        expect(hasConsent(status, 'terms')).toBe(true)
        expect(hasConsent(status, 'marketing')).toBe(false)
        expect(hasConsent(null, 'terms')).toBe(false)
        expect(hasConsent(undefined, 'terms')).toBe(false)
    })

    it('matches document paths, exemptPaths, and locale-prefixed routes safely', () => {
        const status = sampleStatus([{ document: 'terms', accepted: false, path: '/legal/terms' }])
        const opts = { exemptPaths: ['/settings/*', '/support', /^\/help\/.+$/u] }

        expect(isConsentExemptPath('/legal/terms', status, opts)).toBe(true)
        expect(isConsentExemptPath('/ja/legal/terms?ref=banner', status, opts)).toBe(true)
        expect(isConsentExemptPath('/en-US/settings/account', status, opts)).toBe(true)
        expect(isConsentExemptPath('/fr/support', status, opts)).toBe(true)
        expect(isConsentExemptPath('/help/faq', status, opts)).toBe(true)

        // Custom locale list normalization (whitespace, surrounding slashes, and case-insensitive matching)
        expect(
            isConsentExemptPath('/INTL-JP/legal/terms', status, {
                locales: [' //intl-jp// ', ' /Fr/ '],
            }),
        ).toBe(true)
        expect(
            isConsentExemptPath('/fr/legal/terms', status, {
                locales: [' //intl-jp// ', ' /Fr/ '],
            }),
        ).toBe(true)
        expect(isConsentExemptPath('/ja/legal/terms', status, { locales: [] })).toBe(false)

        // Valid BCP-47 locales with script/region (various cases and separators)
        expect(isConsentExemptPath('/JA/legal/terms', status, opts)).toBe(true)
        expect(isConsentExemptPath('/es-419/legal/terms', status, opts)).toBe(true)
        expect(isConsentExemptPath('/zh-hans-CN/legal/terms', status, opts)).toBe(true)
        expect(isConsentExemptPath('/zh-HANS-CN/legal/terms', status, opts)).toBe(true)
        expect(isConsentExemptPath('/pt_br/legal/terms', status, opts)).toBe(true)

        // Non-locale 2-letter/hyphenated segments and unknown/private-use subtags are never stripped
        expect(isConsentExemptPath('/in-app/legal/terms', status, opts)).toBe(false)
        expect(isConsentExemptPath('/id-123/legal/terms', status, opts)).toBe(false)
        expect(isConsentExemptPath('/zz/legal/terms', status, opts)).toBe(false)
        expect(isConsentExemptPath('/en-ZZ/legal/terms', status, opts)).toBe(false)
        expect(isConsentExemptPath('/en-Xxxx/legal/terms', status, opts)).toBe(false)
        expect(isConsentExemptPath('/en-Zzzz/legal/terms', status, opts)).toBe(false)
        expect(isConsentExemptPath('/xx-US/legal/terms', status, opts)).toBe(false)

        // Path traversal normalization, trailing slash, dot segments & prefix boundary protection
        expect(isConsentExemptPath('/legal/terms/', status, opts)).toBe(true)
        expect(isConsentExemptPath('/./legal/terms', status, opts)).toBe(true)
        expect(isConsentExemptPath('/dashboard/../legal/%74erms', status, opts)).toBe(true)
        expect(isConsentExemptPath('/legal/terms-other', status, opts)).toBe(false)
        expect(isConsentExemptPath('/settings-other', status, opts)).toBe(false)
        expect(isConsentExemptPath('/dashboard', status, opts)).toBe(false)

        // Reject external URLs, protocol-relative paths, encoded slashes/dot traversal, backslashes & null bytes
        expect(isConsentExemptPath('//ja/legal/terms', status, opts)).toBe(false)
        expect(isConsentExemptPath('//evil.com/../legal/terms', status, opts)).toBe(false)
        expect(isConsentExemptPath('https://evil.com/legal/terms', status, opts)).toBe(false)
        expect(isConsentExemptPath('legal/terms', status, opts)).toBe(false)
        expect(isConsentExemptPath('/users/foo%2F..%2F..%2Flegal/terms', status, opts)).toBe(false)
        expect(isConsentExemptPath('/users/%2e%2e/legal/terms', status, opts)).toBe(false)
        expect(isConsentExemptPath('/settings/a\\b', status, opts)).toBe(false)
        expect(isConsentExemptPath('/settings/a\0b', status, opts)).toBe(false)
        expect(isConsentExemptPath('/settings/a%2Fb', status, opts)).toBe(false)
        expect(isConsentExemptPath('/settings/a%5Cb', status, opts)).toBe(false)
        expect(isConsentExemptPath('/settings/a%00b', status, opts)).toBe(false)
        expect(isConsentExemptPath('/settings/%2e', status, opts)).toBe(false)
        expect(isConsentExemptPath('/settings/%2e%2e', status, opts)).toBe(false)

        // Invalid document.path values are ignored safely rather than matching
        const badDocStatus = sampleStatus([{ document: 'terms', accepted: false, path: '//evil.com' }])
        expect(isConsentExemptPath('/legal/terms', badDocStatus)).toBe(false)
    })
})
