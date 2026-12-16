import { bearer } from 'better-auth/plugins'
import { afterEach, describe, expect, it } from 'vitest'

import { setupConsent } from '../utils'

const cleanups: (() => void)[] = []
afterEach(() => {
    for (const close of cleanups.splice(0).toReversed()) close()
})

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
})
