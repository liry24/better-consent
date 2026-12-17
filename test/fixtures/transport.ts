import assert from 'node:assert/strict'

import type { BetterAuthOptions } from 'better-auth'
import { betterAuth } from 'better-auth'
import { createAuthClient } from 'better-auth/client'
import { getMigrations } from 'better-auth/db/migration'
import { testUtils } from 'better-auth/plugins'
import * as z from 'zod'

import { consentClient, consentDateHeader as clientDateHeader } from '../../packages/better-consent/src/client'
import { consent, consentDateHeader } from '../../packages/better-consent/src/index'

/** Runs unchanged against source and the emitted, installed package. */
export async function verifyConsentTransport(database: NonNullable<BetterAuthOptions['database']>) {
    assert.equal(consentDateHeader, 'x-better-consent-dates')
    assert.equal(clientDateHeader, consentDateHeader)

    const iso = '2026-10-05T01:02:03.123Z'
    const evidenceSchema = z.object({ at: z.string(), nested: z.array(z.object({ at: z.string() })) })
    const fixtures = testUtils()

    const auth = betterAuth({
        database,
        baseURL: 'http://localhost:3000',
        secret: 'consent-transport-test-secret-at-least-thirty-two-chars',
        advanced: { disableOriginCheck: false, disableCSRFCheck: false },
        logger: { disabled: true },
        plugins: [
            consent({
                documents: {
                    terms: {
                        version: '1.0.0',
                        revision: 'rev-terms-1',
                        effectiveAt: new Date(iso),
                        path: '/terms',
                    },
                    marketing: {
                        version: '1.0.0',
                        required: false,
                        revocable: true,
                    },
                },
                fields: {
                    source: { type: 'string', validate: z.string().trim() },
                    evidence: {
                        type: 'json',
                        validator: { input: evidenceSchema, output: evidenceSchema },
                    },
                    labels: { type: 'string[]' },
                    recordedDate: { type: 'date' },
                },
            }),
            {
                ...fixtures,
                init: (ctx) => {
                    const initialized = fixtures.init(ctx)
                    return { ...initialized, options: initialized.options ?? {} }
                },
            },
        ],
    })

    await (await getMigrations(auth.options)).runMigrations()
    const { test } = await auth.$context
    const saved = await test.saveUser(test.createUser({ name: 'Transport', email: 'transport@example.com' }))
    const { headers } = await test.login({ userId: saved.id })
    const cookie = headers.get('cookie') ?? ''

    let callbacks = 0
    const client = createAuthClient({
        baseURL: 'http://localhost:3000',
        plugins: [consentClient<typeof auth>()],
        fetchOptions: {
            customFetchImpl: (input, init) => {
                const request = new Request(input, init)
                request.headers.set('origin', 'http://localhost:3000')
                if (cookie) request.headers.set('cookie', cookie)
                return auth.handler(request)
            },
        },
    })

    const fields = {
        source: ' web-modal ',
        evidence: { at: iso, nested: [{ at: iso }] },
        labels: [iso],
        recordedDate: new Date(iso),
    }

    const accepted = await client.consent.accept({
        documents: [
            {
                document: 'terms',
                version: '1.0.0',
                revision: 'rev-terms-1',
                fields,
            },
        ],
        fetchOptions: {
            onSuccess: ({ data }) => {
                assert(data.records?.[0])
                assert(data.records[0].createdAt instanceof Date)
                assert(data.records[0].recordedDate instanceof Date)
                assert.equal(data.records[0].recordedDate.toISOString(), iso)
                callbacks++
            },
        },
    })

    assert.equal(accepted.error, null)
    assert.equal(accepted.data?.changed, true)
    assert.equal(accepted.data?.output, 'ok')
    assert.equal(callbacks, 1)
    const record = accepted.data?.records?.[0]
    assert(record)
    assert.equal(record.source, 'web-modal')
    assert.deepEqual(record.evidence, fields.evidence)
    assert.deepEqual(record.labels, [iso])
    assert(record.createdAt instanceof Date)
    assert(record.recordedDate instanceof Date)
    assert.equal(record.recordedDate.toISOString(), iso)

    const status = await client.consent.status()
    assert.equal(status.error, null)
    assert.equal(status.data?.needsConsent, false)
    const termsDoc = status.data?.documents.find((d) => d.document === 'terms')
    assert(termsDoc)
    assert(termsDoc.acceptedAt instanceof Date)
    assert(termsDoc.effectiveAt instanceof Date)
    assert.equal(termsDoc.effectiveAt.toISOString(), iso)
}
