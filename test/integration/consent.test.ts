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

    it('enforces static legacyAcceptedAt cutoff against user.createdAt and limits legacy to required/applicable or allowLegacy docs', async () => {
        const effectiveAt = new Date('2026-01-01T00:00:00.000Z')
        const cutoff = new Date('2026-06-01T00:00:00.000Z')
        const app = await setupConsent({
            documents: {
                terms: { version: '1', required: true, effectiveAt },
                marketing: { version: '1', required: false, revocable: true, effectiveAt },
                legacyOptIn: { version: '1', required: false, revocable: true, allowLegacy: true, effectiveAt },
                regional: {
                    version: '1',
                    required: true,
                    effectiveAt,
                    when: (ctx) => ctx.country === 'JP',
                },
            },
            context: () => ({ country: 'US' }),
            legacyAcceptedAt: cutoff,
        })
        cleanups.push(app.close)

        const preCutoffUser = await app.createUserSession('legacy-old')
        app.database
            .prepare('UPDATE user SET createdAt = ? WHERE id = ?')
            .run(new Date('2026-05-01T00:00:00.000Z').getTime(), preCutoffUser.id)
        const postCutoffUser = await app.createUserSession('legacy-new')
        app.database
            .prepare('UPDATE user SET createdAt = ? WHERE id = ?')
            .run(new Date('2026-06-02T00:00:00.000Z').getTime(), postCutoffUser.id)

        // Pre-cutoff user satisfies required & allowLegacy docs only (optional without allowLegacy & non-applicable stay false)
        const oldStatus = await app.auth.api.getUserConsentStatus({ body: { userId: preCutoffUser.id } })
        expect(oldStatus.needsConsent).toBe(false)
        expect(oldStatus.documents.map((d) => [d.document, d.accepted, d.legacyAccepted])).toEqual([
            ['terms', true, true],
            ['marketing', false, false],
            ['legacyOptIn', true, true],
            ['regional', false, false],
        ])

        // Post-cutoff user (e.g. OAuth signup outside signup hooks) must fail closed on static legacyAcceptedAt
        const newStatus = await app.auth.api.getUserConsentStatus({ body: { userId: postCutoffUser.id } })
        expect(newStatus.needsConsent).toBe(true)
        expect(newStatus.documents.every((d) => !d.accepted && !d.legacyAccepted)).toBe(true)

        await expect(app.auth.api.assertConsent({ body: { userId: postCutoffUser.id } })).rejects.toMatchObject({
            statusCode: 403,
            body: { code: 'CONSENT_REQUIRED', missingDocuments: ['terms'] },
        })
        await expect(app.auth.api.assertConsent({ body: { userId: preCutoffUser.id } })).resolves.toMatchObject({
            needsConsent: false,
        })

        // HTTP /consent/status also sees post-cutoff createdAt cleanly
        const httpNewRes = await app.request('/consent/status', { headers: postCutoffUser.headers })
        expect(httpNewRes.status).toBe(200)
        expect((await httpNewRes.json()) as { needsConsent: boolean }).toMatchObject({ needsConsent: true })

        // Dynamic legacyAcceptedAt callback receives document identifier and skips non-applicable / non-legacy optional docs
        const seenDocs: string[] = []
        const fnApp = await setupConsent({
            documents: {
                terms: { version: '1', required: true, effectiveAt },
                marketing: { version: '1', required: false, revocable: true, effectiveAt },
                legacyOptIn: { version: '1', required: false, revocable: true, allowLegacy: true, effectiveAt },
                regional: { version: '1', required: true, effectiveAt, when: () => false },
            },
            legacyAcceptedAt: ({ document }) => {
                seenDocs.push(document)
                return document === 'terms' ? cutoff : null
            },
        })
        cleanups.push(fnApp.close)
        const fnUser = await fnApp.createUserSession('fn-legacy')
        const fnStatus = await fnApp.auth.api.getUserConsentStatus({ body: { userId: fnUser.id } })
        expect(seenDocs).toEqual(['terms', 'legacyOptIn'])
        expect(fnStatus.documents.find((d) => d.document === 'terms')?.accepted).toBe(true)
        expect(fnStatus.documents.find((d) => d.document === 'legacyOptIn')?.accepted).toBe(false)
    })

    it('revokes an outdated accepted version after a newer release is published and triggers revoke hooks', async () => {
        const revokeHookEvents: { document: string; version: string }[] = []
        const app = await setupConsent({
            documents: {
                marketing: { version: '1.0.0', required: false, revocable: true },
            },
            releases: { enabled: true },
            hooks: {
                revoke: {
                    after: (event) => {
                        for (const r of event.records ?? []) {
                            revokeHookEvents.push({ document: r.document, version: r.version })
                        }
                    },
                },
            },
        })
        cleanups.push(app.close)

        const user = await app.createUserSession('optout-old-ver')
        const acceptRes = await app.request('/consent/accept', {
            headers: user.headers,
            body: { documents: [{ document: 'marketing', version: '1.0.0' }] },
        })
        expect(acceptRes.status).toBe(200)

        await app.auth.api.publishConsentRelease({
            body: {
                document: 'marketing',
                version: '2.0.0',
                effectiveAt: new Date(Date.now() - 1000),
            },
        })

        // Status now shows accepted: false with acceptedVersion: '1.0.0'
        const statusBefore = await app.request('/consent/status', { headers: user.headers })
        expect(statusBefore.status).toBe(200)
        expect((await statusBefore.json()) as { documents: unknown[] }).toMatchObject({
            documents: [{ document: 'marketing', version: '2.0.0', accepted: false, acceptedVersion: '1.0.0' }],
        })

        // User must still be able to revoke their v1.0.0 consent to stop communications
        const revokeRes = await app.request('/consent/revoke', {
            headers: user.headers,
            body: { documents: [{ document: 'marketing' }] },
        })
        expect(revokeRes.status).toBe(200)
        const revokeJson = (await revokeRes.json()) as {
            changed: boolean
            records: { document: string; version: string; action: string }[]
            status: {
                documents: {
                    document: string
                    accepted: boolean
                    acceptedVersion: string | null
                    lastAction: string | null
                }[]
            }
            hooks: { status: string }
        }
        expect(revokeJson.changed).toBe(true)
        expect(revokeJson.records).toHaveLength(1)
        expect(revokeJson.records[0]).toMatchObject({ document: 'marketing', version: '1.0.0', action: 'revoke' })
        expect(revokeJson.status.documents[0]).toMatchObject({
            accepted: false,
            acceptedVersion: null,
            lastAction: 'revoke',
        })
        expect(revokeJson.hooks.status).toBe('completed')
        expect(revokeHookEvents).toEqual([{ document: 'marketing', version: '1.0.0' }])

        // Subsequent revoke is idempotent
        const repeatRes = await app.request('/consent/revoke', {
            headers: user.headers,
            body: { documents: [{ document: 'marketing' }] },
        })
        expect(repeatRes.status).toBe(200)
        expect((await repeatRes.json()) as { changed: boolean; records: unknown[] }).toMatchObject({
            changed: false,
            records: [],
        })
        expect(revokeHookEvents).toHaveLength(1)
    })

    it('breaks same-millisecond ties deterministically under serial IDs and preserves order across transferUserConsents', async () => {
        const app = await setupConsent(
            {
                documents: {
                    terms: { version: '1.0', required: true },
                    marketing: { version: '1.0', required: false, revocable: true },
                },
            },
            {
                advanced: { database: { generateId: 'serial' } },
            },
        )
        cleanups.push(app.close)

        const uSerial = await app.createUserSession('serial-user')
        const uTarget = await app.createUserSession('target-user')

        // Seed 8 unrelated consent rows on uSerial so next inserts get serial IDs 9 and 10
        const sameMs = Date.UTC(2026, 5, 1, 0, 0, 0)
        for (let i = 1; i <= 8; i++) {
            app.database
                .prepare(
                    'INSERT INTO consent (userId, document, version, action, variant, revision, createdAt) VALUES (?, ?, ?, ?, ?, ?, ?)',
                )
                .run(uSerial.id, 'terms', `0.${i}`, 'accept', null, null, sameMs - 1000)
        }
        // Same-millisecond accept (id = 9) followed by revoke (id = 10)
        app.database
            .prepare(
                'INSERT INTO consent (userId, document, version, action, variant, revision, createdAt) VALUES (?, ?, ?, ?, ?, ?, ?)',
            )
            .run(uSerial.id, 'marketing', '1.0', 'accept', null, null, sameMs)
        app.database
            .prepare(
                'INSERT INTO consent (userId, document, version, action, variant, revision, createdAt) VALUES (?, ?, ?, ?, ?, ?, ?)',
            )
            .run(uSerial.id, 'marketing', '1.0', 'revoke', null, null, sameMs)

        // Numeric serial tiebreak must treat id 10 (revoke) as later than id 9 (accept)
        const serialStatus = await app.auth.api.getUserConsentStatus({ body: { userId: uSerial.id } })
        const mkt = serialStatus.documents.find((d) => d.document === 'marketing')
        expect(mkt?.accepted).toBe(false)
        expect(mkt?.lastAction).toBe('revoke')

        // Transferring preserves accept -> revoke causal ordering even if target re-assigns non-monotonic timestamps/IDs,
        // and re-running transfer remains idempotent
        const tr1 = await app.auth.api.transferUserConsents({
            body: { fromUserId: uSerial.id, toUserId: uTarget.id, documents: ['marketing'] },
        })
        expect(tr1.transferred).toBe(2)

        const targetStatus = await app.auth.api.getUserConsentStatus({ body: { userId: uTarget.id } })
        const targetMkt = targetStatus.documents.find((d) => d.document === 'marketing')
        expect(targetMkt?.accepted).toBe(false)
        expect(targetMkt?.lastAction).toBe('revoke')

        const tr2 = await app.auth.api.transferUserConsents({
            body: { fromUserId: uSerial.id, toUserId: uTarget.id, documents: ['marketing'] },
        })
        expect(tr2.transferred).toBe(0)
        expect(tr2.hooks.status).toBe('skipped')
    })

    it('copies physical transformed values without double transform, resolves toUser before insert, and preserves transfer.after on post-commit output errors', async () => {
        let strInputCalls = 0
        let strOutputCalls = 0
        let jsonInputCalls = 0
        let jsonOutputCalls = 0
        let failOutputNow = false
        let rejectContextNow = false
        const contextSeenUsers: (string | null)[] = []
        const transferAfterEvents: {
            output: string
            recordsNull: boolean
            toUserId: string
            ctxUser: string | null
        }[] = []

        const app = await setupConsent({
            documents: {
                terms: { version: '1.0', required: true },
            },
            context: ({ user }) => {
                if (rejectContextNow) throw new Error('context exploded')
                const id = user?.id ?? null
                contextSeenUsers.push(id)
                return { resolvedFor: id }
            },
            fields: {
                secretNote: {
                    type: 'string',
                    transform: {
                        input: (val) => {
                            strInputCalls++
                            if (typeof val !== 'string' || val.startsWith('enc:')) {
                                throw new Error(`unexpected re-transform input: ${JSON.stringify(val)}`)
                            }
                            return `enc:${val}`
                        },
                        output: (val) => {
                            strOutputCalls++
                            return typeof val === 'string' && val.startsWith('enc:') ? val.slice(4) : val
                        },
                    },
                    validator: {
                        output: z.string().refine(() => !failOutputNow, 'simulated output validation failure'),
                    },
                },
                payload: {
                    type: 'json',
                    transform: {
                        input: (val) => {
                            jsonInputCalls++
                            return val
                        },
                        output: (val) => {
                            jsonOutputCalls++
                            return val
                        },
                    },
                },
            },
            hooks: {
                transfer: {
                    after: (event) => {
                        transferAfterEvents.push({
                            output: event.output,
                            recordsNull: event.records === null,
                            toUserId: event.toUserId,
                            ctxUser: event.context.resolvedFor,
                        })
                    },
                },
            },
        })
        cleanups.push(app.close)

        const src1 = await app.createUserSession('tf-src1')
        const dst1 = await app.createUserSession('tf-dst1')
        const dst2 = await app.createUserSession('tf-dst2')
        const iso = '2026-08-01T12:34:56.000Z'

        const acceptRes = await app.request('/consent/accept', {
            headers: src1.headers,
            body: {
                documents: [
                    {
                        document: 'terms',
                        version: '1.0',
                        fields: { secretNote: 'confidential', payload: { at: iso } },
                    },
                ],
            },
        })
        expect(acceptRes.status).toBe(200)
        expect(strInputCalls).toBe(1)
        expect(jsonInputCalls).toBe(1)
        expect(strOutputCalls).toBe(1)
        expect(jsonOutputCalls).toBe(1)

        // Pre-insert context error must fail closed with 0 DB writes
        rejectContextNow = true
        await expect(
            app.auth.api.transferUserConsents({ body: { fromUserId: src1.id, toUserId: dst1.id } }),
        ).rejects.toMatchObject({ body: { code: 'CONSENT_CONTEXT_UNAVAILABLE' } })
        expect(
            app.database.prepare('SELECT COUNT(*) as cnt FROM consent WHERE userId = ?').get(dst1.id) as {
                cnt: number
            },
        ).toEqual({ cnt: 0 })
        expect(transferAfterEvents).toHaveLength(0)
        rejectContextNow = false

        // Normal transfer copies physical DB values without re-running transform.input and loads real toUser into context
        contextSeenUsers.length = 0
        const trOk = await app.auth.api.transferUserConsents({
            body: { fromUserId: src1.id, toUserId: dst1.id },
        })
        expect(trOk.output).toBe('ok')
        expect(trOk.transferred).toBe(1)
        expect(strInputCalls).toBe(1)
        expect(jsonInputCalls).toBe(1)
        expect(contextSeenUsers).toEqual([dst1.id])
        expect(trOk.records?.[0]?.secretNote).toBe('confidential')
        expect(trOk.records?.[0]?.payload).toEqual({ at: iso })

        // Post-commit validator.output failure still commits rows, runs transfer.after hook, and returns output: 'failed'
        failOutputNow = true
        const trFail = await app.auth.api.transferUserConsents({
            body: { fromUserId: src1.id, toUserId: dst2.id },
        })
        expect(trFail).toMatchObject({
            records: null,
            transferred: 1,
            output: 'failed',
            hooks: { status: 'completed', failed: [] },
        })
        expect(transferAfterEvents).toHaveLength(2)
        expect(transferAfterEvents[1]).toEqual({
            output: 'failed',
            recordsNull: true,
            toUserId: dst2.id,
            ctxUser: dst2.id,
        })
        failOutputNow = false

        // Idempotent retry skips because rows were persisted
        const trRetry = await app.auth.api.transferUserConsents({
            body: { fromUserId: src1.id, toUserId: dst2.id },
        })
        expect(trRetry.transferred).toBe(0)
        expect(trRetry.output).toBe('ok')
        expect(trRetry.hooks.status).toBe('skipped')
    })

    it('rejects transform.input in Phase 1, rolls back mid-batch failures atomically, and degrades post-commit output errors in accept and revoke', async () => {
        let failOutputNow = false
        const hookEvents: { op: string; output: string; recordsNull: boolean }[] = []

        const app = await setupConsent({
            documents: {
                docA: { version: '1.0', required: false, revocable: true },
                docB: { version: '1.0', required: false, revocable: true },
            },
            fields: {
                code: {
                    type: 'string',
                    transform: {
                        input: (val) => (val === 'bad-transform' ? 123 : val),
                        output: (val) => {
                            if (failOutputNow) throw new Error('output transform exploded')
                            return val
                        },
                    },
                },
            },
            hooks: {
                accept: {
                    after: (event) => {
                        hookEvents.push({
                            op: 'accept',
                            output: event.output,
                            recordsNull: event.records === null,
                        })
                    },
                },
                revoke: {
                    after: (event) => {
                        hookEvents.push({
                            op: 'revoke',
                            output: event.output,
                            recordsNull: event.records === null,
                        })
                    },
                },
            },
        })
        cleanups.push(app.close)

        const user = await app.createUserSession('tx-user')

        // 1. Phase 1 transform.input failure on second batch item writes 0 rows
        const badTransformRes = await app.request('/consent/accept', {
            headers: user.headers,
            body: {
                documents: [
                    { document: 'docA', version: '1.0', fields: { code: 'ok' } },
                    { document: 'docB', version: '1.0', fields: { code: 'bad-transform' } },
                ],
            },
        })
        expect(badTransformRes.status).toBe(400)
        expect(
            app.database.prepare('SELECT COUNT(*) as cnt FROM consent WHERE userId = ?').get(user.id) as {
                cnt: number
            },
        ).toEqual({ cnt: 0 })

        // 2. Real SQLite trigger simulates mid-batch failure on second INSERT -> first INSERT rolls back
        app.database.exec(`
            CREATE TRIGGER fail_second_doc BEFORE INSERT ON consent
            WHEN NEW.document = 'docB'
            BEGIN
                SELECT RAISE(ABORT, 'simulated second-row insert failure');
            END;
        `)
        const rolledBackRes = await app.request('/consent/accept', {
            headers: user.headers,
            body: {
                documents: [
                    { document: 'docA', version: '1.0', fields: { code: 'first' } },
                    { document: 'docB', version: '1.0', fields: { code: 'second' } },
                ],
            },
        })
        expect(rolledBackRes.status).toBe(500)
        expect(
            app.database.prepare('SELECT COUNT(*) as cnt FROM consent WHERE userId = ?').get(user.id) as {
                cnt: number
            },
        ).toEqual({ cnt: 0 })
        expect(hookEvents).toHaveLength(0)
        app.database.exec('DROP TRIGGER fail_second_doc')

        // 3. Post-commit output failure in accept still commits, runs accept.after hook, and returns output: 'failed'
        failOutputNow = true
        const acceptFailOut = await app.request('/consent/accept', {
            headers: user.headers,
            body: {
                documents: [{ document: 'docA', version: '1.0', fields: { code: 'v1' } }],
            },
        })
        expect(acceptFailOut.status).toBe(200)
        expect((await acceptFailOut.json()) as Record<string, unknown>).toMatchObject({
            changed: true,
            records: null,
            output: 'failed',
            hooks: { status: 'completed', failed: [] },
        })
        expect(hookEvents.at(-1)).toEqual({ op: 'accept', output: 'failed', recordsNull: true })

        // 4. Post-commit output failure in revoke still commits, runs revoke.after hook, and returns output: 'failed'
        const revokeFailOut = await app.request('/consent/revoke', {
            headers: user.headers,
            body: {
                documents: [{ document: 'docA', fields: { code: 'v2' } }],
            },
        })
        expect(revokeFailOut.status).toBe(200)
        expect((await revokeFailOut.json()) as Record<string, unknown>).toMatchObject({
            changed: true,
            records: null,
            output: 'failed',
            hooks: { status: 'completed', failed: [] },
        })
        expect(hookEvents.at(-1)).toEqual({ op: 'revoke', output: 'failed', recordsNull: true })
        failOutputNow = false

        // 5. Rejects control characters and invalid revision strings on hashless accept and revoke
        const badAcceptRev = await app.request('/consent/accept', {
            headers: user.headers,
            body: {
                documents: [{ document: 'docB', version: '1.0', revision: 'bad\x00rev', fields: { code: 'v3' } }],
            },
        })
        expect(badAcceptRev.status).toBe(400)
        expect((await badAcceptRev.json()) as { code?: string }).toMatchObject({ code: 'CONSENT_INVALID_REVISION' })

        const badRevokeRev = await app.request('/consent/revoke', {
            headers: user.headers,
            body: {
                documents: [{ document: 'docA', revision: 'bad\x7frev', fields: { code: 'v3' } }],
            },
        })
        expect(badRevokeRev.status).toBe(400)
        expect((await badRevokeRev.json()) as { code?: string }).toMatchObject({ code: 'CONSENT_INVALID_REVISION' })
    })

    it('rejects accept for actively banned users while allowing revoke and expired bans', async () => {
        const app = await setupConsent(
            {
                documents: {
                    terms: { version: '1.0', required: true, revocable: true },
                    marketing: { version: '1.0', required: false, revocable: true },
                },
            },
            {
                extraPlugins: [admin()],
                advanced: {
                    database: { generateId: 'serial' },
                },
            },
        )
        cleanups.push(app.close)

        const permUser = await app.createUserSession('perm-ban')
        app.database.prepare('UPDATE user SET banned = 1 WHERE id = ?').run(permUser.id)
        const permAccept = await app.request('/consent/accept', {
            headers: permUser.headers,
            body: { documents: [{ document: 'terms', version: '1.0' }] },
        })
        expect(permAccept.status).toBe(403)
        expect(await permAccept.json()).toMatchObject({ code: 'CONSENT_USER_BANNED' })

        const futureBanUser = await app.createUserSession('future-ban')
        const acceptedBeforeBan = await app.request('/consent/accept', {
            headers: futureBanUser.headers,
            body: { documents: [{ document: 'marketing', version: '1.0' }] },
        })
        expect(acceptedBeforeBan.status).toBe(200)

        const futureIso = new Date(Date.now() + 60_000).toISOString()
        app.database.prepare('UPDATE user SET banned = 1, banExpires = ? WHERE id = ?').run(futureIso, futureBanUser.id)
        const blockedAccept = await app.request('/consent/accept', {
            headers: futureBanUser.headers,
            body: { documents: [{ document: 'terms', version: '1.0' }] },
        })
        expect(blockedAccept.status).toBe(403)
        expect(await blockedAccept.json()).toMatchObject({ code: 'CONSENT_USER_BANNED' })

        // GDPR Art. 7(3): withdrawal (revoke) remains permitted while banned
        const allowedRevoke = await app.request('/consent/revoke', {
            headers: futureBanUser.headers,
            body: { documents: [{ document: 'marketing' }] },
        })
        expect(allowedRevoke.status).toBe(200)
        expect((await allowedRevoke.json()) as { changed?: boolean }).toMatchObject({ changed: true })

        // Once banExpires has elapsed, accept succeeds again
        const pastIso = new Date(Date.now() - 60_000).toISOString()
        app.database.prepare('UPDATE user SET banned = 1, banExpires = ? WHERE id = ?').run(pastIso, futureBanUser.id)
        const expiredBanAccept = await app.request('/consent/accept', {
            headers: futureBanUser.headers,
            body: { documents: [{ document: 'terms', version: '1.0' }] },
        })
        expect(expiredBanAccept.status).toBe(200)
    })

    it('preserves same-ms 3-step toggles and avoids overtaking target T0+1ms events across serial and UUID adapters', async () => {
        const appDefault = await setupConsent({
            documents: {
                terms: { version: '1.0', required: true, revocable: true },
                marketing: { version: '1.0', required: false, revocable: true },
            },
        })
        cleanups.push(appDefault.close)

        const srcToggle = await appDefault.createUserSession('src-3toggle')
        const dstEmpty = await appDefault.createUserSession('dst-empty')
        const dstNewer = await appDefault.createUserSession('dst-newer')
        const t0 = Date.UTC(2026, 6, 1, 0, 0, 0)

        const insertStmt = appDefault.database.prepare(
            'INSERT INTO consent (id, userId, document, version, action, variant, revision, createdAt) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
        )
        insertStmt.run('a_01', srcToggle.id, 'marketing', '1.0', 'accept', null, null, t0)
        insertStmt.run('a_02', srcToggle.id, 'marketing', '1.0', 'revoke', null, null, t0)
        insertStmt.run('a_03', srcToggle.id, 'marketing', '1.0', 'accept', null, null, t0)

        const trEmpty = await appDefault.auth.api.transferUserConsents({
            body: { fromUserId: srcToggle.id, toUserId: dstEmpty.id, documents: ['marketing'] },
        })
        expect(trEmpty.transferred).toBe(3)
        const dstEmptyStatus = await appDefault.auth.api.getUserConsentStatus({ body: { userId: dstEmpty.id } })
        expect(dstEmptyStatus.documents.find((d) => d.document === 'marketing')).toMatchObject({
            accepted: true,
            lastAction: 'accept',
        })

        // Target has a strictly newer accept at T0 + 1ms; source also has 2-step [accept@T0, revoke@T0] on terms.
        insertStmt.run('b_01', srcToggle.id, 'terms', '1.0', 'accept', null, null, t0)
        insertStmt.run('b_02', srcToggle.id, 'terms', '1.0', 'revoke', null, null, t0)
        insertStmt.run('target_t1', dstNewer.id, 'terms', '1.0', 'accept', null, null, t0 + 1)
        insertStmt.run('target_mkt_t1', dstNewer.id, 'marketing', '1.0', 'accept', null, null, t0 + 1)

        const trNewer1 = await appDefault.auth.api.transferUserConsents({
            body: { fromUserId: srcToggle.id, toUserId: dstNewer.id },
        })
        expect(trNewer1.transferred).toBe(4)
        const dstNewerStatus = await appDefault.auth.api.getUserConsentStatus({ body: { userId: dstNewer.id } })
        expect(dstNewerStatus.documents.find((d) => d.document === 'terms')).toMatchObject({
            accepted: true,
            lastAction: 'accept',
        })
        expect(dstNewerStatus.documents.find((d) => d.document === 'marketing')).toMatchObject({
            accepted: true,
            lastAction: 'accept',
        })
        const trNewerRetry = await appDefault.auth.api.transferUserConsents({
            body: { fromUserId: srcToggle.id, toUserId: dstNewer.id },
        })
        expect(trNewerRetry.transferred).toBe(0)

        const appSerial = await setupConsent(
            {
                documents: {
                    marketing: { version: '1.0', required: false, revocable: true },
                },
            },
            { advanced: { database: { generateId: 'serial' } } },
        )
        cleanups.push(appSerial.close)

        const sUser = await appSerial.createUserSession('serial-src-3')
        const dUser = await appSerial.createUserSession('serial-dst-3')
        const serialInsert = appSerial.database.prepare(
            'INSERT INTO consent (userId, document, version, action, variant, revision, createdAt) VALUES (?, ?, ?, ?, ?, ?, ?)',
        )
        for (let i = 1; i <= 7; i++) {
            serialInsert.run(sUser.id, 'marketing', '0.1', 'accept', null, null, t0 - 1000)
        }
        serialInsert.run(sUser.id, 'marketing', '1.0', 'accept', null, null, t0)
        serialInsert.run(sUser.id, 'marketing', '1.0', 'revoke', null, null, t0)
        serialInsert.run(sUser.id, 'marketing', '1.0', 'accept', null, null, t0)
        serialInsert.run(dUser.id, 'marketing', '1.0', 'revoke', null, null, t0 + 1)

        const trSerial = await appSerial.auth.api.transferUserConsents({
            body: { fromUserId: sUser.id, toUserId: dUser.id },
        })
        expect(trSerial.transferred).toBe(3)
        const dStatus = await appSerial.auth.api.getUserConsentStatus({ body: { userId: dUser.id } })
        expect(dStatus.documents.find((d) => d.document === 'marketing')).toMatchObject({
            accepted: false,
            lastAction: 'revoke',
        })

        // Verify target serial ID ordering (id 9 accept@t0, id 10 revoke@t0) matches [accept@t0, revoke@t0] idempotently.
        const sTieUser = await appSerial.createUserSession('serial-src-tie')
        const dTieUser = await appSerial.createUserSession('serial-dst-tie')
        for (let i = 1; i <= 7; i++) {
            serialInsert.run(dTieUser.id, 'marketing', '0.1', 'accept', null, null, t0 - 1000)
        }
        serialInsert.run(dTieUser.id, 'marketing', '1.0', 'accept', null, null, t0) // id '9'
        serialInsert.run(dTieUser.id, 'marketing', '1.0', 'revoke', null, null, t0) // id '10'
        serialInsert.run(sTieUser.id, 'marketing', '1.0', 'accept', null, null, t0)
        serialInsert.run(sTieUser.id, 'marketing', '1.0', 'revoke', null, null, t0)

        const trTie = await appSerial.auth.api.transferUserConsents({
            body: { fromUserId: sTieUser.id, toUserId: dTieUser.id },
        })
        expect(trTie.transferred).toBe(0)
        const dTieStatus = await appSerial.auth.api.getUserConsentStatus({ body: { userId: dTieUser.id } })
        expect(dTieStatus.documents.find((d) => d.document === 'marketing')).toMatchObject({
            accepted: false,
            lastAction: 'revoke',
        })
    })
})
