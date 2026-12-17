import { createAuthClient } from 'better-auth/client'
import type { AuthQueryAtom } from 'better-auth/client'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { consentClient, hasConsent } from '../../packages/better-consent/src/client'
import type { ConsentStatusAtom } from '../../packages/better-consent/src/client'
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

    it('isolates consentStatus and isExemptPath across >2s unmount and non-$sessionSignal account switch', async () => {
        const app = await setupConsent({
            documents: {
                terms: { version: '2026-01', path: '/legal/terms', effectiveAt: new Date('2026-01-01T00:00:00.000Z') },
            },
        })
        cleanups.push(app.close)

        const userA = await app.createUserSession('unmount-a')
        const userB = await app.createUserSession('unmount-b')
        await app.auth.api.acceptConsent({
            headers: userA.headers,
            body: { documents: [{ document: 'terms', version: '2026-01' }] },
        })

        let activeCookie = userA.headers.get('cookie') ?? ''
        let failConsentStatus = false
        let holdStatus = false
        let holdStartedResolve!: () => void
        const holdStarted = new Promise<void>((res) => {
            holdStartedResolve = res
        })
        let releaseStatusResolve!: () => void
        const releaseStatus = new Promise<void>((res) => {
            releaseStatusResolve = res
        })

        const customFetchImpl: typeof fetch = async (input, init) => {
            const request = new Request(input, init)
            request.headers.set('origin', 'http://localhost:3000')
            if (activeCookie) request.headers.set('cookie', activeCookie)
            else request.headers.delete('cookie')

            const path = new URL(request.url).pathname
            if (path.endsWith('/consent/status')) {
                if (holdStatus) {
                    holdStartedResolve()
                    await releaseStatus
                }
                if (failConsentStatus) {
                    return new Response(JSON.stringify({ message: 'Service Unavailable' }), {
                        status: 503,
                        headers: { 'content-type': 'application/json' },
                    })
                }
            }
            return app.auth.handler(request)
        }

        const client = createAuthClient({
            baseURL: 'http://localhost:3000',
            plugins: [consentClient<typeof app.auth>()],
            fetchOptions: { customFetchImpl, retry: 0 },
            sessionOptions: { refetchOnWindowFocus: false, refetchInterval: 0 },
        })
        const statusAtom = client.$store.atoms.consentStatus as ConsentStatusAtom<'terms'>
        const unsubA = statusAtom.subscribe(() => {})

        await vi.waitFor(() => {
            expect(statusAtom.get().data?.needsConsent).toBe(false)
        })
        expect(client.consent.isExemptPath('/legal/terms')).toBe(true)

        // Let nanostores run its >2s unmount cleanup for $consentSignal without cleanStores.
        vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
        try {
            unsubA()
            await vi.advanceTimersByTimeAsync(2500)
        } finally {
            vi.useRealTimers()
        }

        // Simulate cross-tab / non-$sessionSignal session switch to userB while unmounted.
        activeCookie = userB.headers.get('cookie') ?? ''
        const sessionAtom = client.$store.atoms.session!
        await sessionAtom.get().refetch()
        await vi.waitFor(() => {
            expect(sessionAtom.get().data?.user?.id).toBe(userB.user.id)
        })

        // Before remounting consentStatus, User A's cached exempt status must NOT leak to User B.
        expect(client.consent.isExemptPath('/legal/terms')).toBe(false)

        // Hold & fail /consent/status on remount to verify User A's data is reset immediately.
        holdStatus = true
        failConsentStatus = true
        const unsubB = statusAtom.subscribe(() => {})
        cleanups.push(unsubB)
        await holdStarted
        expect(statusAtom.get().data).toBeNull()
        expect(statusAtom.get().isPending).toBe(true)

        releaseStatusResolve()
        await vi.waitFor(() => {
            expect(statusAtom.get().isPending).toBe(false)
        })
        expect(statusAtom.get().data).toBeNull()
        expect(client.consent.isExemptPath('/legal/terms')).toBe(false)
    })

    it('isolates SSR calls from shared consentStatus atom writes and fallbacks', async () => {
        vi.unstubAllGlobals()
        expect(typeof window).toBe('undefined')

        const app = await setupConsent({
            documents: {
                terms: { version: '2026-01', path: '/legal/terms', effectiveAt: new Date('2026-01-01T00:00:00.000Z') },
            },
        })
        cleanups.push(app.close)

        const userA = await app.createUserSession('ssr-a')
        const userB = await app.createUserSession('ssr-b')
        await app.auth.api.acceptConsent({
            headers: userA.headers,
            body: { documents: [{ document: 'terms', version: '2026-01' }] },
        })

        let statusFetches = 0
        const customFetchImpl: typeof fetch = async (input, init) => {
            const request = new Request(input, init)
            request.headers.set('origin', 'http://localhost:3000')
            if (new URL(request.url).pathname.endsWith('/consent/status')) statusFetches++
            return app.auth.handler(request)
        }

        const client = createAuthClient({
            baseURL: 'http://localhost:3000',
            plugins: [consentClient<typeof app.auth>()],
            fetchOptions: { customFetchImpl, retry: 0 },
            sessionOptions: { refetchOnWindowFocus: false, refetchInterval: 0 },
        })
        const statusAtom = client.$store.atoms.consentStatus as ConsentStatusAtom<'terms'>

        // Calling refetch() on SSR must be a no-op and must not hit the server or populate shared atom state.
        await client.consent.refetch()
        expect(statusFetches).toBe(0)
        expect(statusAtom.get().data).toBeNull()
        expect(client.consent.isExemptPath('/legal/terms')).toBe(false)

        // Stateless one-shot status() still works with per-request headers and does not contaminate the shared atom.
        const resA = await client.consent.status({
            fetchOptions: { headers: { cookie: userA.headers.get('cookie') ?? '' } },
        })
        expect(resA.data?.needsConsent).toBe(false)
        expect(hasConsent(resA.data, 'terms')).toBe(true)
        expect(client.consent.isExemptPath('/legal/terms', resA.data)).toBe(true)
        expect(statusAtom.get().data).toBeNull()
        expect(client.consent.isExemptPath('/legal/terms')).toBe(false)

        const resB = await client.consent.status({
            fetchOptions: { headers: { cookie: userB.headers.get('cookie') ?? '' } },
        })
        expect(resB.data?.needsConsent).toBe(true)
        expect(hasConsent(resB.data, 'terms')).toBe(false)
        expect(statusAtom.get().data).toBeNull()
        expect(client.consent.isExemptPath('/legal/terms')).toBe(false)
    })

    it('preserves refetch({ query }) across $consentSignal resyncs and clears on refetch({}) or sign-out', async () => {
        const app = await setupConsent({
            documents: {
                terms: { version: '2026-01', path: '/legal/terms', effectiveAt: new Date('2026-01-01T00:00:00.000Z') },
            },
        })
        cleanups.push(app.close)

        const userA = await app.createUserSession('query-a')
        const userB = await app.createUserSession('query-b')
        let activeCookie = userA.headers.get('cookie') ?? ''
        const statusSearches: string[] = []

        const customFetchImpl: typeof fetch = async (input, init) => {
            const request = new Request(input, init)
            request.headers.set('origin', 'http://localhost:3000')
            if (activeCookie) request.headers.set('cookie', activeCookie)
            else request.headers.delete('cookie')

            const url = new URL(request.url)
            if (url.pathname.endsWith('/consent/status')) {
                statusSearches.push(url.search)
            }
            return app.auth.handler(request)
        }

        const client = createAuthClient({
            baseURL: 'http://localhost:3000',
            plugins: [consentClient<typeof app.auth>()],
            fetchOptions: { customFetchImpl, retry: 0 },
            sessionOptions: { refetchOnWindowFocus: false, refetchInterval: 0 },
        })
        const statusAtom = client.$store.atoms.consentStatus as ConsentStatusAtom<'terms'>
        const unsub = statusAtom.subscribe(() => {})
        cleanups.push(unsub)

        await vi.waitFor(() => {
            expect(statusAtom.get().data?.needsConsent).toBe(true)
        })

        // Passing query params to refetch() persists into subsequent $consentSignal resyncs (after accept) and argless refetch()
        await client.consent.refetch({ query: { locale: 'ja' } })
        expect(statusSearches.at(-1)).toBe('?locale=ja')

        const countBeforeAccept = statusSearches.length
        await client.consent.accept({
            documents: [{ document: 'terms', version: '2026-01' }],
        })
        await vi.waitFor(() => {
            expect(statusSearches.length).toBeGreaterThan(countBeforeAccept)
        })
        expect(statusSearches.at(-1)).toBe('?locale=ja')

        await client.consent.refetch()
        expect(statusSearches.at(-1)).toBe('?locale=ja')

        // Passing an empty query clears persisted parameters
        await client.consent.refetch({})
        expect(statusSearches.at(-1)).toBe('')

        // Sign-out / account switch also clears persisted query parameters
        await statusAtom.get().refetch({ query: { locale: 'fr' } })
        expect(statusSearches.at(-1)).toBe('?locale=fr')

        activeCookie = ''
        client.$store.notify('$sessionSignal')
        await vi.waitFor(() => {
            expect(statusAtom.get().data).toBeNull()
        })

        const countBeforeUserB = statusSearches.length
        activeCookie = userB.headers.get('cookie') ?? ''
        client.$store.notify('$sessionSignal')
        await vi.waitFor(() => {
            expect(statusSearches.length).toBeGreaterThan(countBeforeUserB)
        })
        expect(statusSearches.at(-1)).toBe('')
    })
})
