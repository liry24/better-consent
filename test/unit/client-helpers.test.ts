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

        // Custom locale list
        expect(
            isConsentExemptPath('/intl-jp/legal/terms', status, {
                locales: ['intl-jp'],
            }),
        ).toBe(true)

        // Path traversal normalization & prefix boundary protection
        expect(isConsentExemptPath('/dashboard/../legal/%74erms', status, opts)).toBe(true)
        expect(isConsentExemptPath('/legal/terms-other', status, opts)).toBe(false)
        expect(isConsentExemptPath('/settings-other', status, opts)).toBe(false)
        expect(isConsentExemptPath('/dashboard', status, opts)).toBe(false)
    })
})
