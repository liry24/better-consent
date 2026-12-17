import { runWithRequestState } from '@better-auth/core/context'
import { APIError } from 'better-auth/api'
import { afterEach, describe, expect, it, vi } from 'vitest'
import * as z from 'zod'

import type { ConsentContextInput } from '../../packages/better-consent/src/index'
import { setupConsent } from '../utils'

const cleanups: (() => void)[] = []
afterEach(() => {
    for (const close of cleanups.splice(0).toReversed()) close()
})

describe('signup simultaneous consent integration', () => {
    it('enforces consent during HTTP and direct auth.api signUpEmail without creating orphan users or leaking existing emails', async () => {
        const afterHook = vi.fn<() => void>()
        const app = await setupConsent(
            {
                documents: {
                    terms: { version: '1.0', revision: 't1' },
                    marketing: { version: '1.0', required: false, revocable: true },
                },
                context: ({ body, headers }: ConsentContextInput) => ({
                    channel: typeof body?.channel === 'string' ? body.channel : (headers.get('x-channel') ?? 'web'),
                }),
                fields: {
                    source: { type: 'string', validate: z.enum(['signup', 'api']) },
                    resolvedChannel: {
                        type: 'string',
                        input: false,
                        resolve: ({ context }) => context.channel,
                    },
                },
                signup: { mode: 'require' },
                hooks: {
                    accept: {
                        after: (event) => {
                            expect(event.userId).toBeTruthy()
                            afterHook()
                        },
                    },
                },
            },
            {
                emailAndPassword: { enabled: true, requireEmailVerification: true },
            },
        )
        cleanups.push(app.close)

        // Missing consent rejects before createUser
        const missingHttp = await app.request('/sign-up/email', {
            body: {
                name: 'No Consent',
                email: 'nocon@example.com',
                password: 'password1234',
            },
        })
        expect(missingHttp.status).toBe(400)
        expect(await missingHttp.json()).toMatchObject({
            code: 'CONSENT_REQUIRED',
            missingDocuments: ['terms'],
        })
        expect(app.database.prepare('SELECT COUNT(*) as c FROM user').get()).toEqual({ c: 0 })

        // Mismatched revision rejects before createUser
        const badRevision = await app.request('/sign-up/email', {
            body: {
                name: 'Bad Rev',
                email: 'badrev@example.com',
                password: 'password1234',
                consent: [{ document: 'terms', version: '1.0', revision: 'wrong', fields: { source: 'signup' } }],
            },
        })
        expect(badRevision.status).toBe(409)
        expect(app.database.prepare('SELECT COUNT(*) as c FROM user').get()).toEqual({ c: 0 })

        // Valid HTTP signup records both consent rows atomically
        const okHttp = await app.request('/sign-up/email', {
            body: {
                name: 'Alice',
                email: 'alice@example.com',
                password: 'password1234',
                channel: 'ios',
                consent: [
                    { document: 'terms', version: '1.0', revision: 't1', fields: { source: 'signup' } },
                    { document: 'marketing', version: '1.0', fields: { source: 'signup' } },
                ],
            },
        })
        expect(okHttp.status).toBe(200)
        const okJson = (await okHttp.json()) as { user: { id: string } }
        const aliceStatus = await app.auth.api.getUserConsentStatus({ body: { userId: okJson.user.id } })
        expect(aliceStatus.needsConsent).toBe(false)
        expect(aliceStatus.documents.find((d) => d.document === 'marketing')?.accepted).toBe(true)
        const aliceRows = await app.auth.api.listUserConsents({ body: { userId: okJson.user.id } })
        expect(aliceRows.records[0]).toMatchObject({ resolvedChannel: 'ios', source: 'signup' })
        expect(afterHook).toHaveBeenCalledTimes(1)

        // Duplicate email with requireEmailVerification returns synthetic 200 and creates 0 extra consent rows
        const dupHttp = await app.request('/sign-up/email', {
            body: {
                name: 'Alice Clone',
                email: 'alice@example.com',
                password: 'password1234',
                consent: [{ document: 'terms', version: '1.0', revision: 't1', fields: { source: 'signup' } }],
            },
        })
        expect(dupHttp.status).toBe(200)
        expect(app.database.prepare('SELECT COUNT(*) as c FROM consent').get()).toEqual({ c: 2 })
        expect(afterHook).toHaveBeenCalledTimes(1)

        // Direct server auth.api.signUpEmail call without ctx.request
        const directBody = {
            name: 'Bob',
            email: 'bob@example.com',
            password: 'password1234',
            consent: [{ document: 'terms', version: '1.0', revision: 't1', fields: { source: 'api' } }],
        } as unknown as NonNullable<Parameters<typeof app.auth.api.signUpEmail>[0]>['body']
        const direct = await app.auth.api.signUpEmail({
            headers: new Headers({ 'x-channel': 'cli' }),
            body: directBody,
        })
        expect(direct.user.email).toBe('bob@example.com')
        const bobRows = await app.auth.api.listUserConsents({ body: { userId: direct.user.id } })
        expect(bobRows.records).toHaveLength(1)
        expect(bobRows.records[0]).toMatchObject({ source: 'api', resolvedChannel: 'cli' })
    })

    it('supports signup accept mode without blocking signups that omit consent', async () => {
        const app = await setupConsent({
            documents: { terms: { version: '1' } },
            signup: { mode: 'accept', field: 'agreedPolicies' },
        })
        cleanups.push(app.close)

        const withoutConsent = await app.request('/sign-up/email', {
            body: { name: 'Skip', email: 'skip@example.com', password: 'password1234' },
        })
        expect(withoutConsent.status).toBe(200)
        const skipUser = (await withoutConsent.json()) as { user: { id: string } }
        const status = await app.auth.api.getUserConsentStatus({ body: { userId: skipUser.user.id } })
        expect(status.needsConsent).toBe(true)

        const withConsent = await app.request('/sign-up/email', {
            body: {
                name: 'Opted',
                email: 'opted@example.com',
                password: 'password1234',
                agreedPolicies: [{ document: 'terms', version: '1' }],
            },
        })
        expect(withConsent.status).toBe(200)
        const optedUser = (await withConsent.json()) as { user: { id: string } }
        expect((await app.auth.api.getUserConsentStatus({ body: { userId: optedUser.user.id } })).needsConsent).toBe(
            false,
        )
    })

    it('completes signup and runs accept.after hook with degraded output when post-commit output presentation fails', async () => {
        let failOutput = false
        const hookEvents: { userId: string; output: string; recordsNull: boolean; hasConsent: boolean }[] = []

        const app = await setupConsent({
            documents: {
                terms: { version: '1', required: true },
            },
            fields: {
                channel: {
                    type: 'string',
                    defaultValue: 'web',
                    validator: {
                        output: z.string().refine(() => !failOutput, 'post-commit output error'),
                    },
                },
            },
            signup: { mode: 'require' },
            hooks: {
                accept: {
                    after: (event) => {
                        hookEvents.push({
                            userId: event.userId,
                            output: event.output,
                            recordsNull: event.records === null,
                            hasConsent: event.status.documents.every((d) => d.accepted),
                        })
                    },
                },
            },
        })
        cleanups.push(app.close)

        failOutput = true
        const res = await app.request('/sign-up/email', {
            body: {
                name: 'Graceful Signup',
                email: 'degraded-signup@example.com',
                password: 'password1234',
                consent: [{ document: 'terms', version: '1' }],
            },
        })
        expect(res.status).toBe(200)
        const payload = (await res.json()) as { user: { id: string } }
        expect(hookEvents).toEqual([
            {
                userId: payload.user.id,
                output: 'failed',
                recordsNull: true,
                hasConsent: true,
            },
        ])
        expect((await app.auth.api.getUserConsentStatus({ body: { userId: payload.user.id } })).needsConsent).toBe(
            false,
        )
        failOutput = false
    })

    it('clears requestState after synthetic duplicate or failed signup so subsequent createUser in shared ALS never forges consent', async () => {
        const app = await setupConsent(
            {
                documents: { terms: { version: '1', revision: 't1' } },
                signup: { mode: 'require' },
            },
            {
                emailAndPassword: { enabled: true, requireEmailVerification: true, autoSignIn: false },
            },
        )
        cleanups.push(app.close)

        await app.auth.api.signUpEmail({
            body: {
                name: 'Alice',
                email: 'alice@example.com',
                password: 'password1234',
                consent: [{ document: 'terms', version: '1', revision: 't1' }],
            } as unknown as NonNullable<Parameters<typeof app.auth.api.signUpEmail>[0]>['body'],
        })

        const authCtx = await app.auth.$context

        // Synthetic duplicate attempt inside a shared ALS must not leak consent onto a later createUser
        const dupVictim = await runWithRequestState(new WeakMap(), async () => {
            await app.auth.api.signUpEmail({
                body: {
                    name: 'Alice Dup',
                    email: 'alice@example.com',
                    password: 'password1234',
                    consent: [{ document: 'terms', version: '1', revision: 't1' }],
                } as unknown as NonNullable<Parameters<typeof app.auth.api.signUpEmail>[0]>['body'],
            })
            return authCtx.internalAdapter.createUser(
                {
                    email: 'victim@example.com',
                    name: 'Victim',
                },
                { method: 'test' },
            )
        })
        const dupVictimConsents = await app.auth.api.listUserConsents({ body: { userId: dupVictim.id } })
        expect(dupVictimConsents.records).toHaveLength(0)

        // Failed validation (e.g. password too short) must clear requestState in hooks.after even for the same email
        const { sameEmailLater, secondVictim } = await runWithRequestState(new WeakMap(), async () => {
            await expect(
                app.auth.api.signUpEmail({
                    body: {
                        name: 'Short Pw',
                        email: 'shortpw@example.com',
                        password: '123',
                        consent: [{ document: 'terms', version: '1', revision: 't1' }],
                    } as unknown as NonNullable<Parameters<typeof app.auth.api.signUpEmail>[0]>['body'],
                }),
            ).rejects.toThrow(APIError)

            const createdSameEmail = await authCtx.internalAdapter.createUser(
                {
                    email: 'shortpw@example.com',
                    name: 'Same Email Later',
                },
                { method: 'test' },
            )
            const createdSecondVictim = await authCtx.internalAdapter.createUser(
                {
                    email: 'victim2@example.com',
                    name: 'Victim 2',
                },
                { method: 'test' },
            )
            return { sameEmailLater: createdSameEmail, secondVictim: createdSecondVictim }
        })

        expect((await app.auth.api.listUserConsents({ body: { userId: sameEmailLater.id } })).records).toHaveLength(0)
        expect((await app.auth.api.listUserConsents({ body: { userId: secondVictim.id } })).records).toHaveLength(0)
    })

    it('evaluates legacyAcceptedAt during signup and isolates throwing legacy resolvers from signup completion', async () => {
        const afterStatuses: {
            siblingAccepted: boolean
            siblingLegacy: boolean
            optionalLegacyAccepted: boolean
        }[] = []
        const seenPreSignupIds: (string | null)[] = []

        const legacyCutoffApp = await setupConsent({
            documents: {
                terms: { version: '1.0', revision: 't1' },
                sibling: { version: '1.0', effectiveAt: new Date('2025-01-01T00:00:00.000Z') },
                optLegacy: {
                    version: '1.0',
                    required: false,
                    allowLegacy: true,
                    effectiveAt: new Date('2025-01-01T00:00:00.000Z'),
                },
            },
            context: ({ user }) => {
                seenPreSignupIds.push(user?.id ?? null)
                return {}
            },
            legacyAcceptedAt: ({ session }) => {
                expect(session).toBeNull()
                return new Date('2026-01-01T00:00:00.000Z')
            },
            signup: { mode: 'accept' },
            hooks: {
                accept: {
                    after: (event) => {
                        expect(event.session).toBeNull()
                        const sibling = event.status.documents.find((d) => d.document === 'sibling')
                        const opt = event.status.documents.find((d) => d.document === 'optLegacy')
                        afterStatuses.push({
                            siblingAccepted: sibling?.accepted ?? false,
                            siblingLegacy: sibling?.legacyAccepted ?? false,
                            optionalLegacyAccepted: opt?.accepted ?? false,
                        })
                    },
                },
            },
        })
        cleanups.push(legacyCutoffApp.close)

        const okSignup = await legacyCutoffApp.request('/sign-up/email', {
            body: {
                name: 'Legacy Signup',
                email: 'legacy-signup@example.com',
                password: 'password1234',
                consent: [{ document: 'terms', version: '1.0', revision: 't1' }],
            },
        })
        expect(okSignup.status).toBe(200)
        expect(seenPreSignupIds).toEqual([null])
        expect(afterStatuses).toEqual([
            {
                siblingAccepted: true,
                siblingLegacy: true,
                optionalLegacyAccepted: true,
            },
        ])

        const throwingAfters: boolean[] = []
        const failingLegacyApp = await setupConsent({
            documents: {
                terms: { version: '1.0', revision: 't1' },
                sibling: { version: '1.0', effectiveAt: new Date('2025-01-01T00:00:00.000Z') },
            },
            legacyAcceptedAt: () => {
                throw new Error('legacy source unavailable')
            },
            signup: { mode: 'accept' },
            hooks: {
                accept: {
                    after: (event) => {
                        const sibling = event.status.documents.find((d) => d.document === 'sibling')
                        throwingAfters.push(sibling?.legacyAccepted ?? true)
                    },
                },
            },
        })
        cleanups.push(failingLegacyApp.close)

        const resilientSignup = await failingLegacyApp.request('/sign-up/email', {
            body: {
                name: 'Resilient User',
                email: 'resilient@example.com',
                password: 'password1234',
                consent: [{ document: 'terms', version: '1.0', revision: 't1' }],
            },
        })
        expect(resilientSignup.status).toBe(200)
        const resilientJson = (await resilientSignup.json()) as { user: { id: string } }
        expect(throwingAfters).toEqual([false])
        const savedRows = await failingLegacyApp.auth.api.listUserConsents({
            body: { userId: resilientJson.user.id },
        })
        expect(savedRows.records).toHaveLength(1)
    })

    it('isolates requestState across non-APIError throws in password hashing and unifies non-string revision validation', async () => {
        let throwHasherError = true
        const app = await setupConsent(
            {
                documents: {
                    terms: { version: '1.0', required: true },
                    marketing: { version: '1.0', required: false, revocable: true },
                },
                signup: { mode: 'require' },
            },
            {
                emailAndPassword: {
                    enabled: true,
                    password: {
                        hash: async (password) => {
                            if (throwHasherError) throw new Error('non-APIError password hasher crash')
                            return `plain:${password}`
                        },
                        verify: async ({ hash, password }) => hash === `plain:${password}`,
                    },
                },
            },
        )
        cleanups.push(app.close)

        // Non-string revision on a hashless document returns 400 CONSENT_INVALID_REVISION (aligned with /consent/accept).
        const badRevSignup = await app.request('/sign-up/email', {
            body: {
                name: 'Rev Type',
                email: 'revtype@example.com',
                password: 'password1234',
                consent: [
                    { document: 'terms', version: '1.0' },
                    { document: 'marketing', version: '1.0', revision: 123 },
                ],
            },
        })
        expect(badRevSignup.status).toBe(400)
        expect(await badRevSignup.json()).toMatchObject({ code: 'CONSENT_INVALID_REVISION' })

        // Non-APIError skips Better Auth hooks.after; subsequent createUser in the same ALS scope must not inherit state.
        const authCtx = await app.auth.$context
        const victim = await runWithRequestState(new WeakMap(), async () => {
            await expect(
                app.auth.api.signUpEmail({
                    body: {
                        name: 'Crash',
                        email: 'nonapi-same-email@example.com',
                        password: 'password1234',
                        consent: [{ document: 'terms', version: '1.0' }],
                    } as unknown as NonNullable<Parameters<typeof app.auth.api.signUpEmail>[0]>['body'],
                }),
            ).rejects.toThrow('non-APIError password hasher crash')

            throwHasherError = false
            return authCtx.internalAdapter.createUser(
                { email: 'nonapi-same-email@example.com', name: 'Created Directly' },
                { method: 'test' },
            )
        })
        const victimConsents = await app.auth.api.listUserConsents({ body: { userId: victim.id } })
        expect(victimConsents.records).toHaveLength(0)
    })
})
