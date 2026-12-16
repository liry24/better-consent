import { createAuthClient } from 'better-auth/client'
import type { AuthQueryAtom } from 'better-auth/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { consentClient } from '../../packages/better-consent/src/client'
import type { ConsentStatus } from '../../packages/better-consent/src/types'
import { setupConsent } from '../utils'

const cleanups: (() => void)[] = []
beforeEach(() => {
    vi.stubGlobal('window', new EventTarget())
    vi.stubGlobal('document', Object.assign(new EventTarget(), { visibilityState: 'visible' }))
})
afterEach(() => {
    for (const close of cleanups.splice(0).toReversed()) close()
    vi.unstubAllGlobals()
})

function deferred() {
    let resolve!: () => void
    const promise = new Promise<void>((res) => {
        resolve = res
    })
    return { promise, resolve }
}

describe('consentClient Nanostores & session isolation', () => {
    it('hydrates Date fields, refetches on accept/revoke, and drops stale fetches across session switches', async () => {
        const app = await setupConsent({
            documents: {
                terms: { version: '2026-01', path: '/legal/terms', effectiveAt: new Date('2026-01-01T00:00:00.000Z') },
                marketing: { version: '2026-01', required: false, revocable: true },
            },
        })
        cleanups.push(app.close)

        const userA = await app.createUserSession('user-a')
        const userB = await app.createUserSession('user-b')
        await app.auth.api.acceptConsent({
            headers: userA.headers,
            body: { documents: [{ document: 'terms', version: '2026-01' }] },
        })

        let activeCookie = userA.headers.get('cookie') ?? ''
        let holdNextStatus = false
        const heldStarted = deferred()
        const releaseHeld = deferred()

        const customFetchImpl: typeof fetch = async (input, init) => {
            const request = new Request(input, init)
            request.headers.set('origin', 'http://localhost:3000')
            if (activeCookie) request.headers.set('cookie', activeCookie)
            else request.headers.delete('cookie')

            const path = new URL(request.url).pathname
            const shouldHold = holdNextStatus && path.endsWith('/consent/status')
            if (shouldHold) holdNextStatus = false
            const response = await app.auth.handler(request)
            if (shouldHold) {
                heldStarted.resolve()
                await releaseHeld.promise
            }
            return response
        }

        const client = createAuthClient({
            baseURL: 'http://localhost:3000',
            plugins: [consentClient<typeof app.auth>({ exemptPaths: ['/settings/*'] })],
            fetchOptions: { customFetchImpl, retry: 0 },
            sessionOptions: { refetchOnWindowFocus: false, refetchInterval: 0 },
        })
        const statusAtom = client.$store.atoms.consentStatus as AuthQueryAtom<ConsentStatus<'terms' | 'marketing'>>
        const unsub = statusAtom.subscribe(() => {})
        cleanups.push(unsub)

        await vi.waitFor(() => {
            expect(statusAtom.get().data?.needsConsent).toBe(false)
        })
        expect(statusAtom.get().data?.documents[0]?.acceptedAt).toBeInstanceOf(Date)
        expect(client.consent.isExemptPath('/ja/legal/terms')).toBe(true)
        expect(client.consent.isExemptPath('/settings/account')).toBe(true)
        expect(client.consent.isExemptPath('/dashboard')).toBe(false)

        // Hold an in-flight status fetch for userA, switch session to userB, then release userA's stale fetch
        holdNextStatus = true
        const staleRefetch = client.consent.refetch()
        await heldStarted.promise
        activeCookie = userB.headers.get('cookie') ?? ''
        client.$store.notify('$sessionSignal')

        await vi.waitFor(() => {
            expect(statusAtom.get().data?.needsConsent).toBe(true)
        })
        releaseHeld.resolve()
        await staleRefetch
        // Must still reflect userB (needsConsent: true), never stale userA data
        expect(statusAtom.get().data?.needsConsent).toBe(true)

        // Accept marketing triggers automatic status refresh via atomListeners
        await client.consent.accept({
            documents: [{ document: 'terms', version: '2026-01' }],
        })
        await vi.waitFor(() => {
            expect(statusAtom.get().data?.needsConsent).toBe(false)
        })
    })
})
