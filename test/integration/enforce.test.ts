import type { BetterAuthPlugin } from 'better-auth'
import { createAuthEndpoint } from 'better-auth/api'
import { bearer } from 'better-auth/plugins'
import { afterEach, describe, expect, it } from 'vitest'

import { setupConsent } from '../utils'

const cleanups: (() => void)[] = []
afterEach(() => {
    for (const close of cleanups.splice(0).toReversed()) close()
})

function mergeSetCookies(headers: Headers, setCookies: readonly string[]): Headers {
    const merged = new Headers(headers)
    const pairs = new Map<string, string>()
    for (const existing of (merged.get('cookie') ?? '').split(';')) {
        const trimmed = existing.trim()
        const eq = trimmed.indexOf('=')
        if (eq > 0) pairs.set(trimmed.slice(0, eq), trimmed.slice(eq + 1))
    }
    for (const raw of setCookies) {
        const first = raw.split(';', 1)[0]?.trim() ?? ''
        const eq = first.indexOf('=')
        if (eq > 0) pairs.set(first.slice(0, eq), first.slice(eq + 1))
    }
    merged.set('cookie', [...pairs.entries()].map(([k, v]) => `${k}=${v}`).join('; '))
    return merged
}

async function makeCookieCachedApp(authoritativeSession: boolean) {
    const app = await setupConsent(
        {
            context: ({ user }) => ({
                region: user?.name?.startsWith('EU:') ? 'EU' : 'US',
            }),
            documents: {
                euPolicy: {
                    version: '1',
                    when: (ctx) => ctx.region === 'EU',
                },
            },
            enforce: {
                enabled: true,
                authoritativeSession,
            },
        },
        {
            session: {
                cookieCache: {
                    enabled: true,
                    maxAge: 300,
                },
            },
        },
    )
    cleanups.push(app.close)
    const actor = await app.createUserSession('US:alice')
    // Populate signed session_data cookieCache while DB user is still "US:alice"
    const sessionRes = await app.request('/get-session', { headers: actor.headers })
    const cachedHeaders = mergeSetCookies(actor.headers, sessionRes.headers.getSetCookie())
    // Mutate user region directly in SQLite while keeping cached session_data at "US:alice"
    app.database.prepare('UPDATE user SET name = ? WHERE id = ?').run('EU:alice', actor.id)
    return { app, headers: cachedHeaders }
}

describe('enforce middleware, hardcoded safelist & plugin ordering', () => {
    it('blocks non-safelisted routes until enforced consent is accepted while keeping auth exit paths open', async () => {
        const futureEnforce = new Date(Date.now() + 60_000)
        const app = await setupConsent(
            {
                documents: {
                    terms: { version: '1' },
                    futurePolicy: {
                        version: '1',
                        effectiveAt: new Date(Date.now() - 60_000),
                        enforceAt: futureEnforce,
                    },
                },
                enforce: {
                    enabled: true,
                    excludePaths: ['/public-info'],
                },
            },
            {
                pluginsBefore: [bearer()],
            },
        )
        cleanups.push(app.close)

        const actor = await app.createUserSession('enforced')

        // /get-session and /consent/status are always safelisted
        expect((await app.request('/get-session', { headers: actor.headers })).status).toBe(200)
        expect((await app.request('/consent/status', { headers: actor.headers })).status).toBe(200)

        // Protected route (e.g. /update-user) is blocked with 403 CONSENT_REQUIRED
        const blocked = await app.request('/update-user', {
            headers: actor.headers,
            body: { name: 'Blocked' },
        })
        expect(blocked.status).toBe(403)
        expect(await blocked.json()).toMatchObject({
            code: 'CONSENT_REQUIRED',
            missingDocuments: ['terms'],
        })

        // Excluded path /ok is never blocked
        expect((await app.request('/ok', { headers: actor.headers })).status).toBe(200)

        // Accept enforced `terms` (leaving grace-period `futurePolicy` pending)
        const acceptRes = await app.request('/consent/accept', {
            headers: actor.headers,
            body: { documents: [{ document: 'terms', version: '1' }] },
        })
        expect(acceptRes.status).toBe(200)

        // /update-user now succeeds even though grace-period `futurePolicy` is not accepted
        const allowed = await app.request('/update-user', {
            headers: actor.headers,
            body: { name: 'Updated' },
        })
        expect(allowed.status).toBe(200)
    })

    it('rejects bearer plugin registered after consent at startup', async () => {
        await expect(
            setupConsent({ documents: { terms: { version: '1' } } }, { extraPlugins: [bearer()] }),
        ).rejects.toThrow(/better-consent must be registered AFTER "bearer"/u)
    })

    it('matches enforce.paths and excludePaths against concrete request URLs on parameterized routes and keeps recovery routes open', async () => {
        const workspacePlugin: BetterAuthPlugin = {
            id: 'workspace-test',
            endpoints: {
                workspace: createAuthEndpoint('/workspace/:slug', { method: 'GET' }, async (ctx) => ({
                    slug: ctx.params.slug,
                })),
            },
        }

        const app = await setupConsent(
            {
                documents: { terms: { version: '1' } },
                enforce: {
                    enabled: true,
                    paths: ['/workspace/secret'],
                },
            },
            {
                pluginsBefore: [workspacePlugin],
            },
        )
        cleanups.push(app.close)

        const actor = await app.createUserSession('workspace-user')

        // Concrete URL matches enforce.paths even though ctx.path is "/workspace/:slug"
        const secretBlocked = await app.request('/workspace/secret', { headers: actor.headers })
        expect(secretBlocked.status).toBe(403)
        expect(await secretBlocked.json()).toMatchObject({
            code: 'CONSENT_REQUIRED',
            missingDocuments: ['terms'],
        })

        // Sibling param value not listed in enforce.paths passes through
        const publicOk = await app.request('/workspace/public', { headers: actor.headers })
        expect(publicOk.status).toBe(200)
        expect(await publicOk.json()).toEqual({ slug: 'public' })

        // Expanded deadlock-prevention safelist keeps session-management routes open
        const revokeOther = await app.request('/revoke-other-sessions', {
            method: 'POST',
            headers: actor.headers,
            body: {},
        })
        expect(revokeOther.status).toBe(200)

        // Accepting terms unblocks /workspace/secret
        const accepted = await app.request('/consent/accept', {
            headers: actor.headers,
            body: { documents: [{ document: 'terms', version: '1' }] },
        })
        expect(accepted.status).toBe(200)

        const secretOk = await app.request('/workspace/secret', { headers: actor.headers })
        expect(secretOk.status).toBe(200)
        expect(await secretOk.json()).toEqual({ slug: 'secret' })

        // excludePaths also matches concrete request URLs on parameterized routes
        const excludedApp = await setupConsent(
            {
                documents: { terms: { version: '1' } },
                enforce: {
                    enabled: true,
                    excludePaths: ['/workspace/public'],
                },
            },
            {
                pluginsBefore: [workspacePlugin],
            },
        )
        cleanups.push(excludedApp.close)
        const excludedActor = await excludedApp.createUserSession('exclude-user')
        expect((await excludedApp.request('/workspace/public', { headers: excludedActor.headers })).status).toBe(200)
        expect((await excludedApp.request('/workspace/secret', { headers: excludedActor.headers })).status).toBe(403)
    })

    it('rejects protocol-relative or unsafe document path at startup', async () => {
        await expect(
            setupConsent({
                documents: {
                    terms: { version: '1', path: '//evil.com' },
                },
            }),
        ).rejects.toThrow(/valid relative path/u)
    })

    it('supports enforce.authoritativeSession to bypass cookieCache when user attributes change in DB', async () => {
        const cached = await makeCookieCachedApp(false)
        const staleAllowed = await cached.app.request('/update-user', {
            headers: cached.headers,
            body: { name: 'EU:alice' },
        })
        expect(staleAllowed.status).toBe(200)

        const strict = await makeCookieCachedApp(true)
        const strictBlocked = await strict.app.request('/update-user', {
            headers: strict.headers,
            body: { name: 'EU:alice' },
        })
        expect(strictBlocked.status).toBe(403)
        expect(await strictBlocked.json()).toMatchObject({
            code: 'CONSENT_REQUIRED',
            missingDocuments: ['euPolicy'],
        })
    })
})
