import type { BetterFetchPlugin } from '@better-fetch/fetch'

import { consentDateHeader, decodeConsentDates, isConsentPath, parseConsentTransport } from './wire'

export function isConsentRequest(url: string | URL, baseURL?: string): boolean {
    const hasOrigin =
        typeof location !== 'undefined' && typeof location.origin === 'string' && location.origin !== 'null'
    const origin = hasOrigin ? location.origin : 'http://consent.invalid'
    let target: URL
    try {
        target = new URL(url, origin)
    } catch {
        return false
    }
    const pathname = target.pathname.replace(/\/+$/u, '')
    if (baseURL !== undefined && baseURL.trim() !== '') {
        let base: URL
        try {
            base = new URL(baseURL.trim(), origin)
        } catch {
            return false
        }
        const prefix = base.pathname.replace(/\/+$/u, '')
        return (
            target.origin === base.origin &&
            pathname.startsWith(`${prefix}/`) &&
            isConsentPath(pathname.slice(prefix.length))
        )
    }
    if (target.origin !== origin) return false
    const index = pathname.lastIndexOf('/consent/')
    return index >= 0 && isConsentPath(pathname.slice(index))
}

export const consentFetchPlugin = {
    id: 'consent-transport',
    name: 'Consent transport',
    hooks: {
        onResponse({ request, response }) {
            if (!response.ok || !isConsentRequest(request.url, request.baseURL)) return
            const paths = decodeConsentDates(response.headers.get(consentDateHeader))
            request.jsonParser = (text) => parseConsentTransport(text, paths)
        },
    },
} satisfies BetterFetchPlugin
