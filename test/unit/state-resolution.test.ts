import { APIError } from 'better-auth/api'
import { describe, expect, it } from 'vitest'

import {
    evaluateConsentStatus,
    resolveRevisionAndVariant,
    toLedgerEvents,
} from '../../packages/better-consent/src/service'
import type { ConsentLedgerEvent } from '../../packages/better-consent/src/service'
import type { EvaluatedDocumentState, StoredConsentRecord } from '../../packages/better-consent/src/types'

function makeDoc(overrides: Partial<EvaluatedDocumentState> = {}): EvaluatedDocumentState {
    return {
        id: 'terms',
        version: '2026-01',
        required: true,
        revocable: false,
        applicable: true,
        revision: null,
        revisions: null,
        effectiveAt: null,
        enforceAt: null,
        path: '/terms',
        scopes: [],
        upcoming: null,
        ...overrides,
    }
}

function makeEvent(overrides: Partial<ConsentLedgerEvent> = {}): ConsentLedgerEvent {
    return {
        id: 'ev_1',
        userId: 'u_1',
        document: 'terms',
        version: '2026-01',
        action: 'accept',
        variant: null,
        revision: null,
        createdAt: new Date('2026-01-10T00:00:00.000Z'),
        ...overrides,
    }
}

describe('consent state resolution & revision matching', () => {
    it('handles grace periods (effectiveAt <= now < enforceAt vs now >= enforceAt)', () => {
        const effectiveAt = new Date('2026-02-01T00:00:00.000Z')
        const enforceAt = new Date('2026-03-01T00:00:00.000Z')
        const docs = [makeDoc({ effectiveAt, enforceAt })]

        // Before effectiveAt
        const before = evaluateConsentStatus(docs, [], new Date('2026-01-15T00:00:00.000Z'))
        expect(before.documents[0]?.active).toBe(false)
        expect(before.documents[0]?.enforced).toBe(false)
        expect(before.hasPendingConsent).toBe(false)
        expect(before.needsConsent).toBe(false)

        // During grace period
        const grace = evaluateConsentStatus(docs, [], new Date('2026-02-15T00:00:00.000Z'))
        expect(grace.documents[0]?.active).toBe(true)
        expect(grace.documents[0]?.enforced).toBe(false)
        expect(grace.hasPendingConsent).toBe(true)
        expect(grace.needsConsent).toBe(false)
        expect(grace.pendingDocuments).toEqual(['terms'])
        expect(grace.enforcedDocuments).toEqual([])

        // On/after enforceAt
        const enforced = evaluateConsentStatus(docs, [], enforceAt)
        expect(enforced.documents[0]?.active).toBe(true)
        expect(enforced.documents[0]?.enforced).toBe(true)
        expect(enforced.hasPendingConsent).toBe(true)
        expect(enforced.needsConsent).toBe(true)
        expect(enforced.enforcedDocuments).toEqual(['terms'])
    })

    it('excludes non-applicable and optional docs from required pending/enforced gates', () => {
        const docs = [
            makeDoc({ id: 'euOnly', applicable: false }),
            makeDoc({ id: 'marketing', required: false, revocable: true }),
            makeDoc({ id: 'privacy', version: 'v1' }),
        ]
        const events = [makeEvent({ document: 'privacy', version: 'v1' })]
        const status = evaluateConsentStatus(docs, events, new Date('2026-02-01T00:00:00.000Z'))
        expect(status.hasPendingConsent).toBe(false)
        expect(status.needsConsent).toBe(false)
        expect(status.documents.map((d) => d.document)).toEqual(['euOnly', 'marketing', 'privacy'])
    })

    it('never resurrects legacyAcceptedAt when an explicit event exists (including revoke)', () => {
        const effectiveAt = new Date('2026-01-01T00:00:00.000Z')
        const legacyAt = new Date('2026-02-01T00:00:00.000Z')
        const docs = [makeDoc({ required: true, revocable: true, effectiveAt })]

        // Zero explicit events + legacyAt >= effectiveAt => accepted via legacy
        const legacyOk = evaluateConsentStatus(docs, [], new Date('2026-03-01T00:00:00.000Z'), legacyAt)
        expect(legacyOk.documents[0]?.accepted).toBe(true)
        expect(legacyOk.documents[0]?.legacyAccepted).toBe(true)

        // legacyAt < effectiveAt => NOT accepted
        const legacyTooOld = evaluateConsentStatus(
            docs,
            [],
            new Date('2026-03-01T00:00:00.000Z'),
            new Date('2025-12-31T23:59:59.000Z'),
        )
        expect(legacyTooOld.documents[0]?.accepted).toBe(false)
        expect(legacyTooOld.documents[0]?.legacyAccepted).toBe(false)

        // Explicit revoke even older than legacyAt must keep user unaccepted
        const revoked = evaluateConsentStatus(
            docs,
            [makeEvent({ action: 'revoke', createdAt: new Date('2026-01-05T00:00:00.000Z') })],
            new Date('2026-03-01T00:00:00.000Z'),
            legacyAt,
        )
        expect(revoked.documents[0]?.accepted).toBe(false)
        expect(revoked.documents[0]?.legacyAccepted).toBe(false)
        expect(revoked.documents[0]?.lastAction).toBe('revoke')

        // Optional docs stay unaccepted under legacyAcceptedAt unless allowLegacy: true, and non-applicable docs are always excluded
        const scopedDocs = [
            makeDoc({ id: 'terms', required: true, applicable: true, effectiveAt }),
            makeDoc({ id: 'marketing', required: false, revocable: true, applicable: true, effectiveAt }),
            makeDoc({
                id: 'legacyOpt',
                required: false,
                revocable: true,
                allowLegacy: true,
                applicable: true,
                effectiveAt,
            }),
            makeDoc({ id: 'nonApp', required: true, allowLegacy: true, applicable: false, effectiveAt }),
        ]
        const scoped = evaluateConsentStatus(scopedDocs, [], new Date('2026-03-01T00:00:00.000Z'), legacyAt)
        expect(scoped.documents.map((d) => [d.document, d.accepted, d.legacyAccepted])).toEqual([
            ['terms', true, true],
            ['marketing', false, false],
            ['legacyOpt', true, true],
            ['nonApp', false, false],
        ])

        // Per-document legacy timestamp map grants only matching eligible docs
        const perDocMap = new Map<string, Date | null>([
            ['terms', legacyAt],
            ['marketing', legacyAt],
            ['legacyOpt', new Date('2025-12-31T00:00:00.000Z')],
        ])
        const mapped = evaluateConsentStatus(scopedDocs, [], new Date('2026-03-01T00:00:00.000Z'), perDocMap)
        expect(mapped.documents.map((d) => [d.document, d.accepted])).toEqual([
            ['terms', true],
            ['marketing', false],
            ['legacyOpt', false],
            ['nonApp', false],
        ])
    })

    it('breaks equal createdAt ties by later array index and invalidates stale versions', () => {
        const docs = [makeDoc({ version: '2026-02', revocable: true })]
        const ts = new Date('2026-02-01T00:00:00.000Z')
        const status = evaluateConsentStatus(
            docs,
            [
                makeEvent({ id: 'e1', version: '2026-02', action: 'accept', createdAt: ts }),
                makeEvent({ id: 'e2', version: '2026-02', action: 'revoke', createdAt: ts }),
            ],
            new Date('2026-02-02T00:00:00.000Z'),
        )
        expect(status.documents[0]?.accepted).toBe(false)
        expect(status.documents[0]?.lastAction).toBe('revoke')

        const oldAccept = evaluateConsentStatus(
            docs,
            [makeEvent({ version: '2026-01', action: 'accept', createdAt: ts })],
            new Date('2026-02-02T00:00:00.000Z'),
        )
        expect(oldAccept.documents[0]?.accepted).toBe(false)
        expect(oldAccept.documents[0]?.acceptedVersion).toBe('2026-01')

        // Reverse-ordered same-ms events with serial numeric IDs 10 vs 9 resolve deterministically via id tiebreak
        const reversedSerial = evaluateConsentStatus(
            docs,
            [
                makeEvent({ id: '10', version: '2026-02', action: 'revoke', createdAt: ts }),
                makeEvent({ id: '9', version: '2026-02', action: 'accept', createdAt: ts }),
            ],
            new Date('2026-02-02T00:00:00.000Z'),
            null,
            { serial: true },
        )
        expect(reversedSerial.documents[0]?.accepted).toBe(false)
        expect(reversedSerial.documents[0]?.lastAction).toBe('revoke')

        // Without serial flag, UTF-8 ordering picks '9' > '10'
        const reversedUtf8 = evaluateConsentStatus(
            docs,
            [
                makeEvent({ id: '10', version: '2026-02', action: 'revoke', createdAt: ts }),
                makeEvent({ id: '9', version: '2026-02', action: 'accept', createdAt: ts }),
            ],
            new Date('2026-02-02T00:00:00.000Z'),
        )
        expect(reversedUtf8.documents[0]?.accepted).toBe(true)

        // toLedgerEvents retains row id
        const ledger = toLedgerEvents([
            {
                id: 'row_42',
                userId: 'u_1',
                document: 'terms',
                version: '2026-02',
                action: 'accept',
                variant: null,
                revision: null,
                createdAt: ts,
            } satisfies StoredConsentRecord,
        ])
        expect(ledger[0]?.id).toBe('row_42')
    })

    it('enforces single revision and multi-variant revisions maps strictly', () => {
        const single = makeDoc({ revision: 'sha-1' })
        expect(resolveRevisionAndVariant(single, 'ja', 'sha-1')).toEqual({ variant: 'ja', revision: 'sha-1' })
        expect(() => resolveRevisionAndVariant(single, 'ja', null)).toThrow(APIError)
        expect(() => resolveRevisionAndVariant(single, 'ja', 'wrong')).toThrow(APIError)

        const multi = makeDoc({
            revisions: { en: 'h-en', ja: 'h-ja', en_alt: 'h-shared', ja_alt: 'h-shared' },
        })
        expect(resolveRevisionAndVariant(multi, 'ja', 'h-ja')).toEqual({ variant: 'ja', revision: 'h-ja' })
        expect(resolveRevisionAndVariant(multi, null, 'h-en')).toEqual({ variant: 'en', revision: 'h-en' })
        // Shared hash without variant resolves variant to null
        expect(resolveRevisionAndVariant(multi, null, 'h-shared')).toEqual({ variant: null, revision: 'h-shared' })
        expect(() => resolveRevisionAndVariant(multi, 'en', 'h-ja')).toThrow(APIError)
        expect(() => resolveRevisionAndVariant(multi, 'toString', 'h-ja')).toThrow(APIError)
        expect(() => resolveRevisionAndVariant(multi, 'fr', 'unknown')).toThrow(APIError)
    })
})
