import { describe, expect, it } from 'vitest'

import { consentFetchPlugin, isConsentRequest } from '../../packages/better-consent/src/client-transport'
import {
    collectConsentDatePaths,
    consentDateHeader,
    consentDateHeaderLimit,
    decodeConsentDates,
    encodeConsentDates,
    encodeConsentResponse,
    parseConsentTransport,
} from '../../packages/better-consent/src/wire'

describe('wire date transport & SSR origin checks', () => {
    it('collects, encodes, decodes, and revives Date values without corrupting ISO strings', () => {
        const now = new Date('2026-03-01T12:00:00.000Z')
        const later = new Date('2026-04-01T12:00:00.000Z')
        const payload = {
            records: [
                {
                    id: 'c1',
                    createdAt: now,
                    evidence: { signedIso: '2020-01-01T00:00:00.000Z' },
                },
                {
                    id: 'c2',
                    createdAt: later,
                    evidence: { signedIso: '2021-01-01T00:00:00.000Z' },
                },
            ],
            status: {
                documents: [
                    { document: 'terms', acceptedAt: now, revokedAt: null },
                    { document: 'privacy', acceptedAt: null, revokedAt: null },
                ],
            },
        }

        const paths = collectConsentDatePaths(payload)
        expect(paths).toContainEqual(['records', '*', 'createdAt'])
        expect(paths).toContainEqual(['status', 'documents', '*', 'acceptedAt'])

        const header = encodeConsentDates(payload)
        const decoded = decodeConsentDates(header)
        const revived = parseConsentTransport(JSON.stringify(payload), decoded) as {
            records: { createdAt: Date; evidence: { signedIso: string } }[]
            status: { documents: { acceptedAt: Date | null; revokedAt: Date | null }[] }
        }

        expect(revived.records[0]?.createdAt).toBeInstanceOf(Date)
        expect(revived.records[0]?.createdAt.getTime()).toBe(now.getTime())
        expect(revived.records[1]?.createdAt).toBeInstanceOf(Date)
        expect(typeof revived.records[0]?.evidence.signedIso).toBe('string')
        expect(revived.status.documents[0]?.acceptedAt).toBeInstanceOf(Date)
        expect(revived.status.documents[1]?.acceptedAt).toBeNull()
    })

    it('rejects missing, oversized, non-ASCII, or prototype-polluting metadata', () => {
        expect(() => decodeConsentDates(null)).toThrow(/Missing consent date metadata/u)
        expect(() => decodeConsentDates('x'.repeat(consentDateHeaderLimit + 1))).toThrow(/oversized/u)
        expect(() => decodeConsentDates('{"v":1,"paths":[["__proto__"]]}')).toThrow(/Invalid consent date path/u)
        expect(() => decodeConsentDates('{"v":2,"paths":[]}')).toThrow(/Invalid consent date metadata/u)
        expect(() =>
            parseConsentTransport(JSON.stringify({ items: [{ createdAt: '2026-01-01T00:00:00.000Z' }] }), [
                ['items', '*', '__proto__'],
            ]),
        ).toThrow(/Invalid consent date path/u)
    })

    it('fails queries over 8 KiB but degrades committed mutations safely', () => {
        const wideDates = Object.fromEntries(
            Array.from({ length: 260 }, (_, index) => [
                `custom_timestamp_field_key_${index}`,
                new Date('2026-01-01T00:00:00.000Z'),
            ]),
        )
        const oversizedRecords = [
            {
                id: 'row-1',
                createdAt: new Date('2026-01-01T00:00:00.000Z'),
                ...wideDates,
            },
        ]

        const queryEncoded = encodeConsentResponse({ documents: oversizedRecords })
        expect(queryEncoded.ok).toBe(false)

        const mutationEncoded = encodeConsentResponse(
            {
                records: oversizedRecords,
                changed: true,
                output: 'ok',
                status: {
                    hasPendingConsent: false,
                    needsConsent: false,
                    pendingDocuments: [],
                    enforcedDocuments: [],
                    documents: [],
                },
                hooks: { status: 'skipped', failed: [] },
            },
            { isMutation: true },
        )
        expect(mutationEncoded).toMatchObject({
            ok: true,
            output: {
                records: null,
                output: 'failed',
                changed: true,
            },
        })
    })

    it('guards SSR relative baseURL against matching external URLs', () => {
        expect(isConsentRequest('/api/auth/consent/status', '/api/auth')).toBe(true)
        expect(isConsentRequest('https://evil.example/api/auth/consent/status', '/api/auth')).toBe(false)
        expect(isConsentRequest('https://app.example/auth/consent/accept', 'https://app.example/auth/')).toBe(true)
        expect(
            isConsentRequest('https://app.example/custom/auth/consent/accept', 'https://app.example/custom/auth//'),
        ).toBe(true)
        expect(
            isConsentRequest('https://app.example/custom/auth/consent/status///', 'https://app.example/custom/auth//'),
        ).toBe(true)
        expect(isConsentRequest('https://app.example/consent/status', 'https://app.example//')).toBe(true)
        expect(isConsentRequest('https://app.example/auth/sign-in/email', 'https://app.example/auth')).toBe(false)
        expect(isConsentRequest('http://[invalid', '/api/auth')).toBe(false)

        const req: { url: string; baseURL?: string; jsonParser?: (text: string) => unknown } = {
            url: 'https://app.example/custom/auth/consent/status',
            baseURL: 'https://app.example/custom/auth//',
        }
        const now = new Date('2026-06-01T00:00:00.000Z')
        const body = { createdAt: now, customMeta: { signedAt: '2020-01-01T00:00:00.000Z' } }
        const header = encodeConsentDates(body)
        consentFetchPlugin.hooks.onResponse({
            request: req,
            response: new Response(null, { status: 200, headers: { [consentDateHeader]: header } }),
        } as unknown as Parameters<typeof consentFetchPlugin.hooks.onResponse>[0])
        expect(req.jsonParser).toBeTypeOf('function')
        const parsed = req.jsonParser?.(JSON.stringify(body)) as {
            createdAt: unknown
            customMeta: { signedAt: unknown }
        }
        expect(parsed.createdAt).toBeInstanceOf(Date)
        expect(typeof parsed.customMeta.signedAt).toBe('string')
    })
})
