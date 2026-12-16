import { admin } from 'better-auth/plugins'
import * as v from 'valibot'
import { afterEach, describe, expect, it, vi } from 'vitest'
import * as z from 'zod'

import { userReference } from '../../packages/better-consent/src/index'
import { setupConsent } from '../utils'

const cleanups: (() => void)[] = []
afterEach(() => {
    for (const close of cleanups.splice(0).toReversed()) close()
})

describe('consent lifecycle, ledger, hooks & server APIs', () => {
    it('supports unauthenticated status, 2-phase accept/revoke, idempotency, fields & resolvers', async () => {
        const beforeEvents: unknown[] = []
        const afterEvents: unknown[] = []
        const app = await setupConsent({
            documents: {
                terms: {
                    version: '2026-01',
                    revision: 'sha-terms-1',
                    path: '/terms',
                    scopes: ['app'],
                },
                marketing: {
                    version: '2026-01',
                    required: false,
                    revocable: true,
                    revisions: { en: 'mkt-en', ja: 'mkt-ja' },
                    scopes: ['comms'],
                },
            },
            context: ({ user }) => ({ tier: user?.email?.endsWith('@vip.example') ? 'vip' : 'std' }),
            fields: {
                source: {
                    type: 'string',
                    validate: z.enum(['signup', 'settings', 'modal']),
                },
                note: {
                    type: 'string',
                    required: false,
                    validate: v.pipe(v.string(), v.trim(), v.minLength(2)),
                },
                resolvedTier: {
                    type: 'string',
                    input: false,
                    resolve: ({ context, changes }) => `${context.tier}:${String(changes.source)}`,
                },
            },
            hooks: {
                accept: {
                    before: (event) => {
                        beforeEvents.push(event)
                        // Mutating cloned headers/items must not corrupt persisted records
                        event.headers.set('x-mutated-in-hook', 'yes')
                        if (event.items[0]) {
                            ;(event.items[0].fields as Record<string, unknown>).source = 'corrupted'
                        }
                    },
                    after: (event) => {
                        afterEvents.push(event)
                    },
                },
            },
        })
        cleanups.push(app.close)

        // Unauthenticated GET /consent/status returns visitor view without error
        const anonRes = await app.request('/consent/status')
        expect(anonRes.status).toBe(200)
        const anonStatus = (await anonRes.json()) as {
            hasPendingConsent: boolean
            needsConsent: boolean
            pendingDocuments: string[]
        }
        expect(anonStatus.hasPendingConsent).toBe(true)
        expect(anonStatus.needsConsent).toBe(true)
        expect(anonStatus.pendingDocuments).toEqual(['terms'])

        // Unauthenticated POST /consent/accept returns 401
        const unauthAccept = await app.request('/consent/accept', {
            body: {
                documents: [
                    { document: 'terms', version: '2026-01', revision: 'sha-terms-1', fields: { source: 'modal' } },
                ],
            },
        })
        expect(unauthAccept.status).toBe(401)

        const vip = await app.createUserSession('alice')
        app.database.prepare('UPDATE user SET email = ? WHERE id = ?').run('alice@vip.example', vip.id)

        // Mixed batch with second item failing revision check writes 0 rows (2-phase atomicity)
        const failedBatch = await app.request('/consent/accept', {
            headers: vip.headers,
            body: {
                documents: [
                    {
                        document: 'terms',
                        version: '2026-01',
                        revision: 'sha-terms-1',
                        fields: { source: 'modal', note: '  hi  ' },
                    },
                    {
                        document: 'marketing',
                        version: '2026-01',
                        variant: 'ja',
                        revision: 'wrong-hash',
                        fields: { source: 'modal' },
                    },
                ],
            },
        })
        expect(failedBatch.status).toBe(409)
        const rowsAfterFailure = app.database
            .prepare('SELECT COUNT(*) as c FROM consent WHERE userId = ?')
            .get(vip.id) as {
            c: number
        }
        expect(rowsAfterFailure.c).toBe(0)

        // Valid batch accept
        const acceptedRes = await app.request('/consent/accept', {
            headers: vip.headers,
            body: {
                documents: [
                    {
                        document: 'terms',
                        version: '2026-01',
                        revision: 'sha-terms-1',
                        fields: { source: 'modal', note: '  valid note  ' },
                    },
                    {
                        document: 'marketing',
                        version: '2026-01',
                        variant: 'ja',
                        revision: 'mkt-ja',
                        fields: { source: 'settings' },
                    },
                ],
            },
        })
        expect(acceptedRes.status).toBe(200)
        const acceptedJson = (await acceptedRes.json()) as {
            changed: boolean
            output: string
            records: {
                document: string
                source: string
                note: string | null
                resolvedTier: string
                variant: string | null
            }[]
            status: { needsConsent: boolean; hasPendingConsent: boolean }
            hooks: { status: string; failed: string[] }
        }
        expect(acceptedJson.changed).toBe(true)
        expect(acceptedJson.output).toBe('ok')
        expect(acceptedJson.hooks).toEqual({ status: 'completed', failed: [] })
        expect(acceptedJson.status.needsConsent).toBe(false)
        expect(acceptedJson.records[0]?.source).toBe('modal')
        expect(acceptedJson.records[0]?.note).toBe('valid note')
        expect(acceptedJson.records[0]?.resolvedTier).toBe('vip:modal')
        expect(acceptedJson.records[1]?.variant).toBe('ja')
        expect(beforeEvents).toHaveLength(1)
        expect(afterEvents).toHaveLength(1)

        // Idempotent repeat accept skips DB INSERT and skips hooks
        const repeatRes = await app.request('/consent/accept', {
            headers: vip.headers,
            body: {
                documents: [
                    { document: 'terms', version: '2026-01', revision: 'sha-terms-1', fields: { source: 'modal' } },
                ],
            },
        })
        expect(repeatRes.status).toBe(200)
        const repeatJson = (await repeatRes.json()) as { changed: boolean; hooks: { status: string } }
        expect(repeatJson.changed).toBe(false)
        expect(repeatJson.hooks.status).toBe('skipped')
        expect(beforeEvents).toHaveLength(1)

        // Revoking non-revocable mixed with revocable rejects with 400 and appends 0 rows
        const badRevoke = await app.request('/consent/revoke', {
            headers: vip.headers,
            body: {
                documents: [
                    { document: 'marketing', fields: { source: 'settings' } },
                    { document: 'terms', fields: { source: 'settings' } },
                ],
            },
        })
        expect(badRevoke.status).toBe(400)
        expect(app.database.prepare('SELECT COUNT(*) as c FROM consent WHERE userId = ?').get(vip.id)).toEqual({ c: 2 })

        // Revoking revocable succeeds and preserves earlier accept row append-only
        const okRevoke = await app.request('/consent/revoke', {
            headers: vip.headers,
            body: {
                documents: [{ document: 'marketing', fields: { source: 'settings' } }],
            },
        })
        expect(okRevoke.status).toBe(200)
        const okRevokeJson = (await okRevoke.json()) as {
            changed: boolean
            records: { action: string }[]
            status: { documents: { document: string; accepted: boolean; lastAction: string | null }[] }
        }
        expect(okRevokeJson.changed).toBe(true)
        expect(okRevokeJson.records[0]?.action).toBe('revoke')
        expect(okRevokeJson.status.documents.find((d) => d.document === 'marketing')?.accepted).toBe(false)

        // Idempotent repeat revoke
        const repeatRevoke = await app.request('/consent/revoke', {
            headers: vip.headers,
            body: {
                documents: [{ document: 'marketing', fields: { source: 'settings' } }],
            },
        })
        expect(repeatRevoke.status).toBe(200)
        expect((await repeatRevoke.json()) as { changed: boolean }).toMatchObject({ changed: false })
        expect(app.database.prepare('SELECT COUNT(*) as c FROM consent WHERE userId = ?').get(vip.id)).toEqual({ c: 3 })
    })

    it('uses getAuthoritativeSessionFromCtx, forbids impersonation, and isolates after-hook failures', async () => {
        const onHookError = vi.fn<() => void>()
        const nowMs = Date.now()
        const app = await setupConsent(
            {
                documents: {
                    terms: { version: '1', effectiveAt: new Date(nowMs - 86_400_000) },
                    sellerTerms: {
                        version: '1',
                        required: false,
                        revocable: true,
                        scopes: ['seller'],
                        effectiveAt: new Date(nowMs - 86_400_000),
                        enforceAt: new Date(nowMs + 86_400_000),
                    },
                },
                hooks: {
                    accept: {
                        after: () => {
                            throw new Error('webhook timeout')
                        },
                    },
                },
                onHookError,
            },
            {
                session: { cookieCache: { enabled: true, maxAge: 300 } },
                extraPlugins: [admin()],
            },
        )
        cleanups.push(app.close)

        const userA = await app.createUserSession('authoritative')
        // Impersonation rejected with 403
        app.database.prepare('UPDATE session SET impersonatedBy = ? WHERE id = ?').run('admin_1', userA.session.id)
        const impRes = await app.request('/consent/accept', {
            headers: userA.headers,
            body: { documents: [{ document: 'terms', version: '1' }] },
        })
        expect(impRes.status).toBe(403)
        expect(await impRes.json()).toMatchObject({ code: 'CONSENT_IMPERSONATION_FORBIDDEN' })

        // Clear impersonation and verify after-hook failure does not roll back committed record
        app.database.prepare('UPDATE session SET impersonatedBy = NULL WHERE id = ?').run(userA.session.id)
        const acceptRes = await app.request('/consent/accept', {
            headers: userA.headers,
            body: { documents: [{ document: 'terms', version: '1' }] },
        })
        expect(acceptRes.status).toBe(200)
        expect(await acceptRes.json()).toMatchObject({
            changed: true,
            output: 'ok',
            hooks: { status: 'failed', failed: ['accept.after'] },
        })
        expect(onHookError).toHaveBeenCalledTimes(1)

        // Server-only assertConsent Just-in-Time for optional scoped document
        await expect(
            app.auth.api.assertConsent({
                body: { userId: userA.id, documents: ['sellerTerms'], includeGracePeriod: true },
            }),
        ).rejects.toMatchObject({
            statusCode: 403,
            body: { code: 'CONSENT_REQUIRED', missingDocuments: ['sellerTerms'] },
        })

        // Without includeGracePeriod while inside grace window before enforceAt
        const graceOk = await app.auth.api.assertConsent({
            body: { userId: userA.id, scope: 'seller', includeGracePeriod: false },
        })
        expect(graceOk.documents.find((d) => d.document === 'terms')?.accepted).toBe(true)

        // Revoked DB session rejected by getAuthoritativeSessionFromCtx even if cookieCache had it
        app.database.prepare('DELETE FROM session WHERE id = ?').run(userA.session.id)
        const revokedSessionRes = await app.request('/consent/accept', {
            headers: userA.headers,
            body: { documents: [{ document: 'sellerTerms', version: '1' }] },
        })
        expect(revokedSessionRes.status).toBe(401)
    })

    it('supports listUserConsents pagination, transferUserConsents, and userReference set null', async () => {
        const transferredHook = vi.fn<() => void>()
        const app = await setupConsent({
            documents: {
                terms: { version: '1' },
                privacy: { version: '1' },
                marketing: { version: '1', required: false, revocable: true },
            },
            schema: userReference('set null'),
            hooks: {
                transfer: {
                    after: transferredHook,
                },
            },
        })
        cleanups.push(app.close)

        const guest = await app.createUserSession('guest')
        const target = await app.createUserSession('registered')

        await app.auth.api.acceptConsent({
            headers: guest.headers,
            body: {
                documents: [
                    { document: 'terms', version: '1' },
                    { document: 'privacy', version: '1' },
                    { document: 'marketing', version: '1' },
                ],
            },
        })
        await app.auth.api.revokeConsent({
            headers: guest.headers,
            body: { documents: [{ document: 'marketing' }] },
        })

        // Cursor pagination descending
        const page1 = await app.auth.api.listUserConsents({
            body: { userId: guest.id, limit: 2 },
        })
        expect(page1.records).toHaveLength(2)
        expect(page1.hasMore).toBe(true)
        const page2 = await app.auth.api.listUserConsents({
            body: { userId: guest.id, limit: 2, cursor: page1.nextCursor ?? undefined },
        })
        expect(page2.records).toHaveLength(2)
        expect(page2.hasMore).toBe(false)
        expect(new Set([...page1.records, ...page2.records].map((r) => r.id)).size).toBe(4)

        // Filtered query & invalid cursor check
        const filtered = await app.auth.api.listUserConsents({
            body: { userId: guest.id, document: 'marketing', action: 'revoke' },
        })
        expect(filtered.records).toHaveLength(1)
        await expect(
            app.auth.api.listUserConsents({ body: { userId: guest.id, cursor: 'not-valid-base64!' } }),
        ).rejects.toMatchObject({ body: { code: 'CONSENT_INVALID_CURSOR' } })

        // Transfer consents from guest -> target
        const transfer1 = await app.auth.api.transferUserConsents({
            body: { fromUserId: guest.id, toUserId: target.id },
        })
        expect(transfer1.transferred).toBe(4)
        expect(transfer1.hooks.status).toBe('completed')
        expect(transferredHook).toHaveBeenCalledTimes(1)

        // Re-running transfer is idempotent
        const transfer2 = await app.auth.api.transferUserConsents({
            body: { fromUserId: guest.id, toUserId: target.id },
        })
        expect(transfer2.transferred).toBe(0)
        expect(transfer2.hooks.status).toBe('skipped')

        const targetStatus = await app.auth.api.getUserConsentStatus({
            body: { userId: target.id },
        })
        expect(targetStatus.needsConsent).toBe(false)
        expect(targetStatus.documents.find((d) => d.document === 'marketing')?.accepted).toBe(false)

        // Deleting user sets userId = NULL cleanly via foreign key ON DELETE SET NULL
        app.database.prepare('DELETE FROM user WHERE id = ?').run(guest.id)
        const orphaned = app.database.prepare('SELECT userId FROM consent WHERE userId IS NULL').all() as {
            userId: null
        }[]
        expect(orphaned).toHaveLength(4)
    })
})
