import { DatabaseSync } from 'node:sqlite'

import { betterAuth } from 'better-auth'
import { drizzleAdapter } from 'better-auth/adapters/drizzle'
import { createAuthClient } from 'better-auth/client'
import { getMigrations } from 'better-auth/db/migration'
import { testUtils } from 'better-auth/plugins'
import { drizzle } from 'drizzle-orm/d1'
import { Miniflare } from 'miniflare'
import { describe, expect, it } from 'vitest'
import * as z from 'zod'

import { consentClient } from '../../packages/better-consent/src/client'
import { consent } from '../../packages/better-consent/src/index'
import * as schema from '../fixtures/d1-schema'

describe('Cloudflare D1 integration', () => {
    it.each(['native', 'drizzle'] as const)(
        'persists append-only consents, JSON columns, Dates, and releases on real Miniflare D1 (%s)',
        async (driver) => {
            const worker = new Miniflare({
                workers: [
                    {
                        config: {
                            name: 'consent-d1-test',
                            compatibilityDate: '2026-12-08',
                            manifest: {
                                mainModule: 'index.mjs',
                                modules: {
                                    'index.mjs': {
                                        type: 'esm',
                                        contents: 'export default {fetch(){return new Response("ok")}}',
                                    },
                                },
                            },
                            env: { DB: { type: 'd1', id: 'DB' } },
                        },
                    },
                ],
            })
            try {
                const database = await worker.getD1Database('DB')
                const iso = '2026-10-05T01:02:03.123Z'
                const evidenceSchema = z.object({ at: z.string(), nested: z.array(z.string()) })
                const fixtures = testUtils()

                const options = {
                    database,
                    baseURL: 'http://localhost:3000',
                    secret: 'd1-consent-secret-at-least-thirty-two-characters',
                    advanced: { disableOriginCheck: false, disableCSRFCheck: false },
                    logger: { disabled: true },
                    plugins: [
                        consent({
                            documents: {
                                terms: { version: '1.0.0', path: '/terms' },
                            },
                            releases: { enabled: true },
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
                            init: (ctx: Parameters<typeof fixtures.init>[0]) => {
                                const initialized = fixtures.init(ctx)
                                return { ...initialized, options: initialized.options ?? {} }
                            },
                        },
                    ],
                }

                const bootstrap = new DatabaseSync(':memory:')
                try {
                    const migrations = await getMigrations({ ...options, database: bootstrap })
                    await database.exec(await migrations.compileMigrations())
                } finally {
                    bootstrap.close()
                }

                const auth = betterAuth(
                    driver === 'native'
                        ? options
                        : { ...options, database: drizzleAdapter(drizzle(database), { provider: 'sqlite', schema }) },
                )

                const published = await auth.api.publishConsentRelease({
                    body: {
                        document: 'terms',
                        version: '2.0.0',
                        revisions: { en: 'd1-en', ja: 'd1-ja' },
                        effectiveAt: new Date(Date.now() - 10_000),
                    },
                })
                expect(published.release.revisions).toEqual({ en: 'd1-en', ja: 'd1-ja' })

                const { test } = await auth.$context
                const user = await test.saveUser(test.createUser({ name: 'D1', email: 'd1@example.com' }))
                const { headers } = await test.login({ userId: user.id })
                const cookie = headers.get('cookie') ?? ''

                const client = createAuthClient({
                    baseURL: 'http://localhost:3000',
                    plugins: [consentClient<typeof auth>()],
                    fetchOptions: {
                        customFetchImpl: (input, init) => {
                            const req = new Request(input, init)
                            req.headers.set('origin', 'http://localhost:3000')
                            if (cookie) req.headers.set('cookie', cookie)
                            return auth.handler(req)
                        },
                    },
                })

                const accepted = await client.consent.accept({
                    documents: [
                        {
                            document: 'terms',
                            version: '2.0.0',
                            variant: 'ja',
                            revision: 'd1-ja',
                            fields: {
                                source: ' d1-worker ',
                                evidence: { at: iso, nested: [iso] },
                                labels: [iso],
                                recordedDate: new Date(iso),
                            },
                        },
                    ],
                })
                expect(accepted.error).toBeNull()
                expect(accepted.data?.changed).toBe(true)
                expect(accepted.data?.records?.[0]).toMatchObject({
                    source: 'd1-worker',
                    variant: 'ja',
                    revision: 'd1-ja',
                    evidence: { at: iso, nested: [iso] },
                    labels: [iso],
                })
                expect(accepted.data?.records?.[0]?.createdAt).toBeInstanceOf(Date)
                expect(accepted.data?.records?.[0]?.recordedDate).toBeInstanceOf(Date)

                const list = await auth.api.listUserConsents({ body: { userId: user.id } })
                expect(list.records).toHaveLength(1)
                expect(list.records[0]?.evidence).toEqual({ at: iso, nested: [iso] })
            } finally {
                await worker.dispose()
            }
        },
        60_000,
    )
})
