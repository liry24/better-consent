import { afterEach, describe, expect, it, vi } from 'vitest'

import type { ConsentContextInput } from '../../packages/better-consent/src/index'
import { publishConsentRelease } from '../../packages/better-consent/src/releases'
import { setupConsent } from '../utils'

const cleanups: (() => void)[] = []
afterEach(() => {
    for (const close of cleanups.splice(0).toReversed()) close()
})

describe('releases, resolveCache, fail-closed errors & jurisdiction context', () => {
    it('manages consentRelease publishing, immutability, upcoming grace periods & keyset listing', async () => {
        const app = await setupConsent({
            documents: {
                terms: { version: '0.9.0' },
            },
            releases: {
                enabled: true,
                fields: {
                    summary: { type: 'string', required: false },
                },
            },
        })
        cleanups.push(app.close)

        const past = new Date(Date.now() - 60_000)
        const future = new Date(Date.now() + 3600_000)
        const laterEnforce = new Date(future.getTime() + 7200_000)

        // Zero DB rows falls back to static initial version 0.9.0
        const user = await app.createUserSession('release-user')
        const initialStatus = await app.auth.api.getUserConsentStatus({ body: { userId: user.id } })
        expect(initialStatus.documents[0]?.version).toBe('0.9.0')

        // Publish active release with multi-variant revisions
        const pubActive = await app.auth.api.publishConsentRelease({
            body: {
                document: 'terms',
                version: '1.0.0',
                revisions: { en: 'h-en-1', ja: 'h-ja-1' },
                effectiveAt: past,
                fields: { summary: 'Initial live release' },
            },
        })
        expect(pubActive.created).toBe(true)
        expect(pubActive.release.revisions).toEqual({ en: 'h-en-1', ja: 'h-ja-1' })
        expect(pubActive.release.summary).toBe('Initial live release')

        // Identical republish is idempotent
        const pubSame = await app.auth.api.publishConsentRelease({
            body: {
                document: 'terms',
                version: '1.0.0',
                revisions: { en: 'h-en-1', ja: 'h-ja-1' },
                effectiveAt: past,
                fields: { summary: 'Initial live release' },
            },
        })
        expect(pubSame.created).toBe(false)
        expect(pubSame.updated).toBe(false)

        // Editing effective release fails with 409 CONSENT_RELEASE_IMMUTABLE
        await expect(
            app.auth.api.publishConsentRelease({
                body: {
                    document: 'terms',
                    version: '1.0.0',
                    revisions: { en: 'tampered', ja: 'h-ja-1' },
                    effectiveAt: past,
                },
            }),
        ).rejects.toMatchObject({ statusCode: 409, body: { code: 'CONSENT_RELEASE_IMMUTABLE' } })

        // Schedule future release and update it while still non-effective
        const pubFuture = await app.auth.api.publishConsentRelease({
            body: {
                document: 'terms',
                version: '2.0.0',
                revision: 'v2-draft',
                effectiveAt: future,
                enforceAt: laterEnforce,
            },
        })
        expect(pubFuture.created).toBe(true)

        const updFuture = await app.auth.api.publishConsentRelease({
            body: {
                document: 'terms',
                version: '2.0.0',
                revision: 'v2-final',
                effectiveAt: future,
                enforceAt: laterEnforce,
            },
        })
        expect(updFuture.updated).toBe(true)
        expect(updFuture.release.revision).toBe('v2-final')

        // Status reflects active 1.0.0 and upcoming 2.0.0
        const statusNow = await app.auth.api.getUserConsentStatus({ body: { userId: user.id } })
        expect(statusNow.documents[0]?.version).toBe('1.0.0')
        expect(statusNow.documents[0]?.upcoming?.version).toBe('2.0.0')

        // List releases descending by effectiveAt
        const listed = await app.auth.api.listConsentReleases({ body: { document: 'terms', limit: 1 } })
        expect(listed.releases[0]?.version).toBe('2.0.0')
        expect(listed.hasMore).toBe(true)
        const page2 = await app.auth.api.listConsentReleases({
            body: { document: 'terms', limit: 1, cursor: listed.nextCursor ?? undefined },
        })
        expect(page2.releases[0]?.version).toBe('1.0.0')
        expect(page2.hasMore).toBe(false)

        // Fail-closed 503 if consentRelease table queries fail (never silently drops back to static 0.9.0)
        app.database.exec('DROP TABLE consentRelease;')
        await expect(app.auth.api.getUserConsentStatus({ body: { userId: user.id } })).rejects.toMatchObject({
            statusCode: 503,
            body: { code: 'CONSENT_SOURCE_UNAVAILABLE' },
        })
    })

    it('supports resolve + resolveCache single-flight, staleIfError, bucket isolation & jurisdiction when', async () => {
        let shouldFail = false
        let calls = 0
        const resolveSpy = vi.fn<
            (input: { context: { region: string } }) => Promise<{ terms: { version: string; revision: string } }>
        >(async ({ context }) => {
            calls++
            if (shouldFail) throw new Error('upstream CMS down')
            return {
                terms: {
                    version: context.region === 'EU' ? 'eu-v2' : 'global-v1',
                    revision: `rev-${context.region}-${calls}`,
                },
            }
        })

        const app = await setupConsent({
            documents: {
                terms: {},
                euNotice: {
                    version: 'eu-1',
                    when: (ctx) => ctx.region === 'EU',
                },
            },
            context: ({ user, headers }: ConsentContextInput) => ({
                region: (user?.name?.startsWith('EU:') ? 'EU' : undefined) ?? headers.get('x-region') ?? 'US',
            }),
            resolve: resolveSpy,
            resolveCache: {
                ttlMs: 10_000,
                staleIfError: true,
                maxEntries: 2,
                key: ({ context }) => context.region,
            },
        })
        cleanups.push(app.close)

        expect('publishConsentRelease' in app.auth.api).toBe(false)

        const euUser = await app.createUserSession('EU:marie')
        const usUser = await app.createUserSession('US:bob')

        vi.useFakeTimers({ toFake: ['Date'] })
        const baseTime = Date.now()
        vi.setSystemTime(baseTime)
        try {
            // Concurrent calls share single-flight per bucket while keeping EU/US buckets isolated
            const [eu1, eu2, us1] = await Promise.all([
                app.auth.api.getUserConsentStatus({ body: { userId: euUser.id } }),
                app.auth.api.getUserConsentStatus({ body: { userId: euUser.id } }),
                app.auth.api.getUserConsentStatus({ body: { userId: usUser.id } }),
            ])
            expect(resolveSpy).toHaveBeenCalledTimes(2)
            expect(eu1.documents.find((d) => d.document === 'terms')?.version).toBe('eu-v2')
            expect(eu2.documents.find((d) => d.document === 'euNotice')?.applicable).toBe(true)
            expect(us1.documents.find((d) => d.document === 'terms')?.version).toBe('global-v1')
            expect(us1.documents.find((d) => d.document === 'euNotice')?.applicable).toBe(false)

            // Passing a far-future input.now does NOT extend or poison resolveCache wall-clock TTL
            shouldFail = true
            const hitBeforeExpiry = await app.auth.api.getUserConsentStatus({
                body: { userId: euUser.id, now: new Date('2099-01-01T00:00:00.000Z') },
            })
            expect(hitBeforeExpiry.documents.find((d) => d.document === 'terms')?.version).toBe('eu-v2')
            expect(resolveSpy).toHaveBeenCalledTimes(2)

            // Once wall-clock advances past ttlMs, staleIfError serves EU's lastKnownGood while failing uncached JP never evicts EU
            vi.setSystemTime(baseTime + 30_000)
            await expect(
                app.auth.api.getUserConsentStatus({
                    body: { userId: usUser.id, context: { region: 'JP' } },
                }),
            ).rejects.toMatchObject({ statusCode: 503, body: { code: 'CONSENT_SOURCE_UNAVAILABLE' } })

            const staleEu = await app.auth.api.getUserConsentStatus({ body: { userId: euUser.id } })
            expect(staleEu.documents.find((d) => d.document === 'terms')?.version).toBe('eu-v2')
        } finally {
            vi.useRealTimers()
        }
    })

    it('rejects resolveCache without key when context and resolve are configured at startup', async () => {
        await expect(
            setupConsent({
                documents: { terms: {} },
                context: () => ({ region: 'US' }),
                resolve: () => ({ terms: { version: '1.0' } }),
                resolveCache: { ttlMs: 10_000 } as unknown as NonNullable<
                    Parameters<typeof setupConsent>[0]['resolveCache']
                >,
            }),
        ).rejects.toThrow(/requires resolveCache\.key/u)
    })

    it('fails with 503 CONSENT_POLICY_UNCONFIGURED when dynamic sources return nothing for a versionless document', async () => {
        const app = await setupConsent({
            documents: {
                terms: {},
            },
            releases: { enabled: true },
        })
        cleanups.push(app.close)

        const user = await app.createUserSession('unconfigured')
        await expect(app.auth.api.getUserConsentStatus({ body: { userId: user.id } })).rejects.toMatchObject({
            statusCode: 503,
            body: { code: 'CONSENT_POLICY_UNCONFIGURED' },
        })
    })

    it('canonicalizes transform, date, json, and array release fields on republish and blocks effectiveAt TOCTOU updates on SQLite', async () => {
        const app = await setupConsent({
            documents: { terms: { version: '0.9.0' } },
            releases: {
                enabled: true,
                fields: {
                    note: {
                        type: 'string',
                        transform: {
                            input: (val) => `stored:${typeof val === 'string' ? val : ''}`,
                            output: (val) =>
                                typeof val === 'string' && val.startsWith('stored:') ? val.slice(7) : val,
                        },
                    },
                    announcedAt: { type: 'date' },
                    tags: { type: 'string[]' },
                    meta: { type: 'json' },
                },
            },
        })
        cleanups.push(app.close)

        const now = new Date()
        const past = new Date(now.getTime() - 60_000)
        const announcedAt = new Date('2026-01-15T12:00:00.000Z')
        const fieldsPayload = {
            note: 'release notes',
            announcedAt,
            tags: ['legal', 'gdpr'],
            meta: { publishedAt: '2026-01-15T12:00:00.000Z', major: true },
        }

        const first = await app.auth.api.publishConsentRelease({
            body: {
                document: 'terms',
                version: '1.0.0',
                revision: 'rev-1',
                effectiveAt: past,
                fields: fieldsPayload,
            },
        })
        expect(first.created).toBe(true)
        expect(first.release.note).toBe('release notes')

        // Idempotent republish with custom transform/date/json/array columns must succeed without false 409
        const second = await app.auth.api.publishConsentRelease({
            body: {
                document: 'terms',
                version: '1.0.0',
                revision: 'rev-1',
                effectiveAt: past,
                fields: fieldsPayload,
            },
        })
        expect(second).toMatchObject({
            created: false,
            updated: false,
            release: {
                version: '1.0.0',
                note: 'release notes',
                tags: ['legal', 'gdpr'],
                meta: { publishedAt: '2026-01-15T12:00:00.000Z', major: true },
            },
        })

        // Schedule a future release, then simulate its effectiveAt becoming <= now right before adapter.update runs
        const future = new Date(now.getTime() + 60_000)
        await app.auth.api.publishConsentRelease({
            body: {
                document: 'terms',
                version: '2.0.0',
                revision: 'v2-draft',
                effectiveAt: future,
                fields: fieldsPayload,
            },
        })
        const authCtx = await app.auth.$context
        const realAdapter = authCtx.adapter as unknown as Parameters<typeof publishConsentRelease>[0]
        const racedAdapter: Parameters<typeof publishConsentRelease>[0] = {
            ...realAdapter,
            update: async (params) => {
                await realAdapter.update({
                    model: 'consentRelease',
                    where: [{ field: 'version', value: '2.0.0' }],
                    update: { effectiveAt: past },
                })
                return realAdapter.update(params)
            },
        }
        await expect(
            publishConsentRelease(
                racedAdapter,
                new Set(['terms']),
                {
                    note: {
                        type: 'string',
                        transform: {
                            input: (val) => `stored:${typeof val === 'string' ? val : ''}`,
                            output: (val) =>
                                typeof val === 'string' && val.startsWith('stored:') ? val.slice(7) : val,
                        },
                    },
                    announcedAt: { type: 'date' },
                    tags: { type: 'string[]' },
                    meta: { type: 'json' },
                },
                {
                    document: 'terms',
                    version: '2.0.0',
                    revision: 'v2-tampered',
                    effectiveAt: future,
                    fields: fieldsPayload,
                },
                now,
            ),
        ).rejects.toMatchObject({ statusCode: 409, body: { code: 'CONSENT_RELEASE_IMMUTABLE' } })

        const afterRace = await app.auth.api.listConsentReleases({ body: { document: 'terms' } })
        expect(afterRace.releases.find((r) => r.version === '2.0.0')?.revision).toBe('v2-draft')
    })

    it('rejects resolve inside releases.fields at startup', async () => {
        await expect(
            setupConsent({
                documents: { terms: { version: '1.0' } },
                releases: {
                    enabled: true,
                    fields: {
                        computed: { type: 'string', input: false, resolve: () => 'x' } as never,
                    },
                },
            }),
        ).rejects.toThrow(/do not support resolve/u)
    })

    it('preserves explicit revocable, clears stale hash on version change, rejects corrupt DB rows, and guards resolveCache LKG post-merge', async () => {
        const baseEffectiveAt = new Date('2026-06-01T00:00:00.000Z')
        let mode: 'ok' | 'bad-merge' | 'throw' = 'ok'
        const cachedApp = await setupConsent({
            documents: {
                terms: {
                    version: '1.0',
                    revision: 'sha-v1',
                    required: true,
                    revocable: true,
                    effectiveAt: baseEffectiveAt,
                },
            },
            resolve: () => {
                if (mode === 'throw') throw new Error('upstream down')
                if (mode === 'bad-merge') {
                    return {
                        terms: {
                            version: '3.0',
                            enforceAt: new Date('2026-05-01T00:00:00.000Z'),
                        },
                    }
                }
                return {
                    terms: {
                        version: '2.0',
                        required: true,
                    },
                }
            },
            resolveCache: { ttlMs: 1000, staleIfError: true },
        })
        cleanups.push(cachedApp.close)

        const user1 = await cachedApp.createUserSession('merge-hardening')
        vi.useFakeTimers({ toFake: ['Date'] })
        const startMs = new Date('2026-06-02T00:00:00.000Z').getTime()
        vi.setSystemTime(startMs)
        try {
            const firstStatus = await cachedApp.auth.api.getUserConsentStatus({ body: { userId: user1.id } })
            expect(firstStatus.documents[0]).toMatchObject({
                document: 'terms',
                version: '2.0',
                required: true,
                revocable: true,
                revision: null,
            })

            mode = 'bad-merge'
            vi.setSystemTime(startMs + 2000)
            const fallbackStatus = await cachedApp.auth.api.getUserConsentStatus({ body: { userId: user1.id } })
            expect(fallbackStatus.documents[0]?.version).toBe('2.0')

            mode = 'throw'
            vi.setSystemTime(startMs + 2500)
            const stillLkg = await cachedApp.auth.api.getUserConsentStatus({ body: { userId: user1.id } })
            expect(stillLkg.documents[0]?.version).toBe('2.0')
        } finally {
            vi.useRealTimers()
        }

        // Corrupt SQLite consentRelease rows (enforceAt < effectiveAt and invalid JSON revisions) fail closed with 503
        const relApp1 = await setupConsent({
            documents: { terms: { version: '1.0' } },
            releases: { enabled: true },
        })
        cleanups.push(relApp1.close)
        const u2 = await relApp1.createUserSession('corrupt-date-order')
        relApp1.database
            .prepare(
                'INSERT INTO consentRelease (id, document, version, revision, revisions, effectiveAt, enforceAt, createdAt) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            )
            .run(
                'bad-date-row',
                'terms',
                '2.0',
                'rev-2',
                null,
                '2026-06-02T00:00:00.000Z',
                '2026-06-01T00:00:00.000Z',
                '2026-06-01T00:00:00.000Z',
            )
        await expect(relApp1.auth.api.getUserConsentStatus({ body: { userId: u2.id } })).rejects.toMatchObject({
            statusCode: 503,
            body: { code: 'CONSENT_SOURCE_UNAVAILABLE' },
        })

        const relApp2 = await setupConsent({
            documents: { terms: { version: '1.0' } },
            releases: { enabled: true },
        })
        cleanups.push(relApp2.close)
        const u3 = await relApp2.createUserSession('corrupt-json')
        relApp2.database
            .prepare(
                'INSERT INTO consentRelease (id, document, version, revision, revisions, effectiveAt, enforceAt, createdAt) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            )
            .run(
                'bad-json-row',
                'terms',
                '2.0',
                null,
                '{"en":123}',
                '2026-06-01T00:00:00.000Z',
                '2026-06-01T00:00:00.000Z',
                '2026-06-01T00:00:00.000Z',
            )
        await expect(relApp2.auth.api.getUserConsentStatus({ body: { userId: u3.id } })).rejects.toMatchObject({
            statusCode: 503,
            body: { code: 'CONSENT_SOURCE_UNAVAILABLE' },
        })
    })
})
