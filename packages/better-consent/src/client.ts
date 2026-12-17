/* oxlint-disable typescript/no-unsafe-type-assertion -- Better Auth inference markers and its untyped client store require narrowing. */
import type { BetterFetchOption } from '@better-fetch/fetch'
import type { BetterAuthClientPlugin, BetterAuthPlugin, ClientStore } from 'better-auth'
import type { AuthQueryState } from 'better-auth/client'
import { useAuthQuery } from 'better-auth/client'
import { atom, onMount } from 'nanostores'
import type { PreinitializedWritableAtom, WritableAtom } from 'nanostores'

import { consentFetchPlugin } from './client-transport'
import type { consent } from './index'
import type { ConsentStatus } from './types'

export { consentDateHeader } from './wire'
export type {
    ConsentAcceptBody,
    ConsentAcceptItem,
    ConsentAcceptResult,
    ConsentAction,
    ConsentDocumentStatus,
    ConsentFieldInput,
    ConsentFieldOutput,
    ConsentFields,
    ConsentHookResult,
    ConsentHookStatus,
    ConsentJsonValue,
    ConsentRecord,
    ConsentRevokeBody,
    ConsentRevokeItem,
    ConsentRevokeResult,
    ConsentStatus,
    ConsentUpcomingRelease,
    ConsentUserIdType,
} from './types'

export interface ConsentExemptPathOptions {
    exemptPaths?: readonly (string | RegExp)[] | undefined
    /**
     * Explicit locale path prefixes to strip before matching exempt routes (case-insensitive; surrounding whitespace and
     * slashes are normalized). When omitted, only strict BCP-47 tags (`language[-script][-region]`) validated via
     * `Intl.DisplayNames` are stripped. Pass `[]` to disable implicit locale stripping or an explicit allowlist when
     * app routes share a 2-letter ISO 639-1 code (for example `/my/*` or `/id/*`).
     */
    locales?: readonly string[] | undefined
}

export interface ConsentClientOptions extends ConsentExemptPathOptions {}

export interface ConsentRefetchParams {
    query?: Record<string, unknown> | undefined
}

export type ConsentStatusAtom<TDoc extends string = string> = PreinitializedWritableAtom<
    Omit<AuthQueryState<ConsentStatus<TDoc>>, 'refetch'> & {
        refetch: (queryParams?: ConsentRefetchParams) => Promise<void>
    }
>

type AuthStatus = 'pending' | 'authenticated' | 'unauthenticated'
type ClientFetch = Parameters<NonNullable<BetterAuthClientPlugin['getAtoms']>>[0]

type DefaultAuth = { options: { plugins: readonly [ReturnType<typeof consent<string>>] } }
type AuthConstraint = { options: { plugins?: readonly BetterAuthPlugin[] | undefined } }
type ServerPlugin<A extends AuthConstraint> = Extract<NonNullable<A['options']['plugins']>[number], { id: 'consent' }>
type DocsOf<A extends AuthConstraint> =
    ServerPlugin<A> extends { $Infer: { Status: ConsentStatus<infer TDoc> } } ? TDoc : string

export function hasConsent<TDoc extends string>(
    status: ConsentStatus<TDoc> | null | undefined,
    documentId: NoInfer<TDoc>,
): boolean {
    return Boolean(status?.documents.some((doc) => doc.document === documentId && doc.accepted))
}

function normalizePathname(rawPathname: string): string | null {
    const base = rawPathname.replace(/[?#].*$/su, '')
    if (!base.startsWith('/') || base.includes('//')) {
        return null
    }
    const segments: string[] = []
    for (const rawSegment of base.split('/')) {
        if (!rawSegment || rawSegment === '.') continue
        if (rawSegment === '..') {
            segments.pop()
            continue
        }
        let decoded = rawSegment
        try {
            decoded = decodeURIComponent(rawSegment)
        } catch {
            // Leave malformed percent escapes untouched rather than throwing on user routes.
        }
        if (
            decoded.includes('/') ||
            decoded.includes('\\') ||
            decoded.includes('\0') ||
            decoded === '.' ||
            decoded === '..'
        ) {
            return null
        }
        segments.push(decoded)
    }
    return `/${segments.join('/')}`
}

const bcp47LocalePattern = /^([a-z]{2})(?:[-_]([a-z]{4}))?(?:[-_]([a-z]{2}|[0-9]{3}))?$/iu
const localeLanguageNames = new Intl.DisplayNames(['en'], { type: 'language', fallback: 'none' })
const localeScriptNames = new Intl.DisplayNames(['en'], { type: 'script', fallback: 'none' })
const localeRegionNames = new Intl.DisplayNames(['en'], { type: 'region', fallback: 'none' })

function normalizeLocaleList(locales: readonly string[]): Set<string> {
    return new Set(
        locales.map((entry) => {
            const trimmed = entry.trim()
            let start = 0
            while (trimmed[start] === '/') start++
            const stripped = trimmed.slice(start)
            let end = stripped.length
            while (stripped[end - 1] === '/') end--
            return stripped.slice(0, end).toLowerCase()
        }),
    )
}

function isValidScript(script: string): boolean {
    const titleScript = `${script[0]!.toUpperCase()}${script.slice(1).toLowerCase()}`
    return titleScript !== 'Zzzz' && Boolean(localeScriptNames.of(titleScript))
}

function isValidRegion(region: string): boolean {
    const upperRegion = region.toUpperCase()
    return upperRegion !== 'ZZ' && Boolean(localeRegionNames.of(upperRegion))
}

function isValidBcp47Locale(segment: string): boolean {
    const match = bcp47LocalePattern.exec(segment)
    return Boolean(
        match &&
        localeLanguageNames.of(match[1]!) &&
        (!match[2] || isValidScript(match[2])) &&
        (!match[3] || isValidRegion(match[3])),
    )
}

function candidatePathnames(pathname: string, locales: readonly string[] | undefined): string[] | null {
    const normalized = normalizePathname(pathname)
    if (normalized === null) return null
    const parts = normalized.slice(1).split('/').filter(Boolean)
    if (parts.length < 2) return [normalized]
    const first = parts[0]!
    const isLocale = locales ? normalizeLocaleList(locales).has(first.toLowerCase()) : isValidBcp47Locale(first)
    if (!isLocale) return [normalized]
    return [normalized, `/${parts.slice(1).join('/')}`]
}

function matchesExemptEntry(candidates: readonly string[], pattern: string | RegExp): boolean {
    if (pattern instanceof RegExp) {
        return candidates.some((candidate) => {
            pattern.lastIndex = 0
            return pattern.test(candidate)
        })
    }
    if (pattern.endsWith('/*')) {
        if (pattern === '/*') return true
        const prefix = normalizePathname(pattern.slice(0, -2))
        if (prefix === '/') return true
        return candidates.some((candidate) => candidate === prefix || candidate.startsWith(`${prefix}/`))
    }
    const target = normalizePathname(pattern)
    return candidates.some((candidate) => candidate === target)
}

export function isConsentExemptPath<TDoc extends string = string>(
    pathname: string,
    status?: ConsentStatus<TDoc> | null,
    options?: ConsentExemptPathOptions,
): boolean {
    const candidates = candidatePathnames(pathname, options?.locales)
    if (candidates === null) return false
    for (const doc of status?.documents ?? []) {
        if (doc.path && matchesExemptEntry(candidates, doc.path)) return true
    }
    for (const pattern of options?.exemptPaths ?? []) {
        if (matchesExemptEntry(candidates, pattern)) return true
    }
    return false
}

interface ConsentController<TDoc extends string> {
    readonly consentStatus: ConsentStatusAtom<TDoc>
    readonly bindAuth: (next: () => AuthStatus) => void
    readonly refetch: (queryParams?: ConsentRefetchParams) => Promise<void>
    readonly reset: () => void
    readonly clear: () => void
}

const defaultAuthStatus = (): AuthStatus => 'pending'
const isServer = () => typeof window === 'undefined'

function createConsentController<TDoc extends string>(
    $fetch: ClientFetch,
    signal: WritableAtom<boolean>,
    epoch: WritableAtom<number>,
): ConsentController<TDoc> {
    let manual = 0
    let getAuthStatus: () => AuthStatus = defaultAuthStatus
    let requestCounter = 0
    let lastQuery: Record<string, unknown> = {}

    const runManual = <T>(fn: () => T): T => {
        manual++
        try {
            return fn()
        } finally {
            manual--
        }
    }

    const scopedFetch = (async (url: string, options?: BetterFetchOption) => {
        if (isServer()) return
        const authStatus = getAuthStatus()
        if (authStatus === 'unauthenticated') {
            if (
                consentStatus.value.isPending ||
                consentStatus.value.data !== null ||
                consentStatus.value.error !== null ||
                consentStatus.value.isRefetching
            ) {
                consentStatus.set({
                    ...consentStatus.value,
                    data: null,
                    error: null,
                    isPending: false,
                    isRefetching: false,
                })
            }
            return
        }
        if (authStatus === 'pending' && manual === 0) return
        const startedEpoch = epoch.get()
        const reqId = ++requestCounter
        const isCurrent = () => startedEpoch === epoch.get() && reqId === requestCounter

        try {
            await $fetch(url, {
                ...options,
                onSuccess: (event) => (isCurrent() ? options!.onSuccess!(event) : undefined),
                onError: (event) => (isCurrent() ? options!.onError!(event) : undefined),
                onRequest: (event) => (isCurrent() ? options!.onRequest!(event) : undefined),
            })
        } catch (error: unknown) {
            if (isCurrent()) throw error
        }
    }) as ClientFetch

    const consentStatus = useAuthQuery<ConsentStatus<TDoc>>(signal, '/consent/status', scopedFetch, () => ({
        method: 'GET',
        query: { ...lastQuery },
    }))
    const rawRefetch = consentStatus.value.refetch
    const refetch = async (queryParams?: ConsentRefetchParams): Promise<void> => {
        if (isServer()) return
        if (queryParams !== undefined) {
            lastQuery = { ...queryParams.query }
        }
        await runManual(() => rawRefetch())
    }
    consentStatus.value.refetch = refetch

    const settle = (pending: boolean) => {
        epoch.set(epoch.get() + 1)
        lastQuery = {}
        consentStatus.set({
            ...consentStatus.value,
            data: null,
            error: null,
            isPending: pending,
            isRefetching: false,
        })
    }

    return {
        consentStatus: consentStatus as unknown as ConsentStatusAtom<TDoc>,
        bindAuth(next) {
            getAuthStatus = next
            if (getAuthStatus() === 'unauthenticated') settle(false)
        },
        refetch,
        reset() {
            settle(true)
        },
        clear() {
            settle(false)
        },
    }
}

interface ConsentClientPlugin<A extends AuthConstraint> {
    id: 'consent'
    $InferServerPlugin: ServerPlugin<A>
    pathMethods: {
        '/consent/status': 'GET'
        '/consent/accept': 'POST'
        '/consent/revoke': 'POST'
    }
    getAtoms: ($fetch: ClientFetch) => {
        $consentSignal: WritableAtom<boolean>
        $consentEpoch: WritableAtom<number>
        $consentController: WritableAtom<ConsentController<DocsOf<A>>>
        consentStatus: ConsentStatusAtom<DocsOf<A>>
    }
    getActions: (
        $fetch: ClientFetch,
        store: ClientStore,
    ) => {
        consent: {
            readonly $InferServerPlugin?: ServerPlugin<A> | undefined
            refetch: (queryParams?: ConsentRefetchParams) => Promise<void>
            isExemptPath: (pathname: string, status?: ConsentStatus<DocsOf<A>> | null) => boolean
        }
    }
    atomListeners: { matcher: (path: string) => boolean; signal: '$consentSignal' }[]
    fetchPlugins: (typeof consentFetchPlugin)[]
}

/** Pass `typeof auth` through a type-only import. This module contains no server runtime imports. */
export function consentClient<A extends AuthConstraint = DefaultAuth>(
    options?: ConsentClientOptions,
): ConsentClientPlugin<A> {
    type TDoc = DocsOf<A>
    return {
        id: 'consent',
        $InferServerPlugin: {} as ServerPlugin<A>,
        pathMethods: {
            '/consent/status': 'GET',
            '/consent/accept': 'POST',
            '/consent/revoke': 'POST',
        },
        fetchPlugins: [consentFetchPlugin],
        getAtoms($fetch) {
            const signal = atom(false)
            const epoch = atom(0)
            const controller = createConsentController<TDoc>($fetch, signal, epoch)
            return {
                $consentSignal: signal,
                $consentEpoch: epoch,
                $consentController: atom(controller),
                consentStatus: controller.consentStatus,
            }
        },
        getActions(_$fetch, store) {
            const signal = store.atoms.$consentSignal as WritableAtom<boolean>
            const controller = (store.atoms.$consentController as WritableAtom<ConsentController<TDoc>>).get()
            const session = store.atoms.session as WritableAtom<
                AuthQueryState<{ user?: { id?: string } | null }> | undefined
            >

            let signalMounted = false
            let refreshingSession = false
            let cachedUserId: string | null | undefined

            const activeAuth = (): string | null | undefined => {
                const state = session.value
                if (state?.isPending || refreshingSession) return undefined
                return state?.data?.user?.id || null
            }

            const authStatus = (): AuthStatus => {
                const id = activeAuth()
                return id === undefined ? 'pending' : id ? 'authenticated' : 'unauthenticated'
            }

            controller.bindAuth(authStatus)

            onMount(signal, () => {
                if (isServer()) return undefined
                signalMounted = true
                const unsubscribe = session.subscribe((state) => {
                    if (!state || state.isPending || (refreshingSession && state.isRefetching)) return
                    const wasRefreshing = refreshingSession
                    refreshingSession = false
                    const nextUserId = state.data?.user?.id ?? null
                    if (nextUserId === null) {
                        if (cachedUserId !== null || wasRefreshing) {
                            cachedUserId = null
                            controller.clear()
                        }
                        return
                    }
                    if (nextUserId !== cachedUserId || wasRefreshing) {
                        const switched = cachedUserId !== undefined || wasRefreshing
                        cachedUserId = nextUserId
                        if (switched) controller.reset()
                        store.notify('$consentSignal')
                    }
                })
                return () => {
                    signalMounted = false
                    refreshingSession = false
                    unsubscribe()
                }
            })

            let initializedSessionSignal = false
            store.listen('$sessionSignal', () => {
                if (!initializedSessionSignal) {
                    initializedSessionSignal = true
                    return
                }
                if (signalMounted) refreshingSession = true
                cachedUserId = undefined
                controller.reset()
            })

            return {
                consent: {
                    async refetch(queryParams?: ConsentRefetchParams) {
                        if (isServer()) return
                        const activeId = activeAuth()
                        if (activeId !== undefined && activeId !== cachedUserId) {
                            const switched = cachedUserId !== undefined
                            cachedUserId = activeId
                            if (switched) {
                                if (activeId !== null) controller.reset()
                                else controller.clear()
                            }
                        }
                        await controller.refetch(queryParams)
                    },
                    isExemptPath(pathname: string, status?: ConsentStatus<TDoc> | null) {
                        const activeId = activeAuth()
                        const fallback =
                            !isServer() && typeof activeId === 'string' && activeId === cachedUserId
                                ? controller.consentStatus.value.data
                                : null
                        return isConsentExemptPath(pathname, status ?? fallback, options)
                    },
                },
            }
        },
        atomListeners: [
            {
                matcher: (path) => path === '/consent/accept' || path === '/consent/revoke',
                signal: '$consentSignal',
            },
        ],
    } satisfies BetterAuthClientPlugin
}
