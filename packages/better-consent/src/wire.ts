export const consentDateHeader = 'x-better-consent-dates'
export const consentDateHeaderLimit = 8192
export const consentDateDepthLimit = 32
export const consentDatePathLimit = 512
export const consentDateNodeLimit = 100_000
export const unsafePathKeys = new Set(['__proto__', 'constructor', 'prototype'])

const consentRoutes = new Set(['/consent/status', '/consent/accept', '/consent/revoke'])

export function isConsentPath(path: string | undefined): boolean {
    return path !== undefined && consentRoutes.has(path)
}

export function objectValue(value: unknown): value is Record<string, unknown> {
    return value !== null && typeof value === 'object'
}

function isDateValue(value: unknown): value is Date {
    return value instanceof Date || Object.prototype.toString.call(value) === '[object Date]'
}

function isSafePathKey(key: unknown): key is string {
    return typeof key === 'string' && !unsafePathKeys.has(key)
}

function isCompatiblePath(target: unknown, path: readonly string[], index = 0): boolean {
    if (index === path.length) {
        return target === null || target === undefined || (isDateValue(target) && Number.isFinite(target.getTime()))
    }
    const key = path[index]!
    return key === '*'
        ? Array.isArray(target) && target.every((item) => isCompatiblePath(item, path, index + 1))
        : objectValue(target) &&
              (!Array.isArray(target) || /^(?:0|[1-9]\d*)$/u.test(key)) &&
              (!Object.hasOwn(target, key) ||
                  target[key] === undefined ||
                  isCompatiblePath(target[key], path, index + 1))
}

export function collectConsentDatePaths(value: unknown): string[][] {
    const ancestors = new Set<object>()
    let nodes = 0

    function visit(node: unknown, depth: number): string[][] {
        if (depth > consentDateDepthLimit) throw new RangeError('Consent date metadata exceeds depth limit')
        nodes++
        if (nodes > consentDateNodeLimit) throw new RangeError('Consent date metadata exceeds node limit')
        if (isDateValue(node)) {
            if (depth === 0 || !Number.isFinite(node.getTime()) || node.toJSON !== Date.prototype.toJSON) {
                throw new RangeError('Unsupported consent date output')
            }
            return [[]]
        }
        if (node === null || node === undefined || typeof node === 'string' || typeof node === 'boolean') return []
        if (typeof node === 'number') {
            if (Number.isFinite(node)) return []
            throw new RangeError('Unsupported non-finite number in consent output')
        }
        if (
            !objectValue(node) ||
            ancestors.has(node) ||
            (!Array.isArray(node) &&
                Object.getPrototypeOf(node) !== Object.prototype &&
                Object.getPrototypeOf(node) !== null)
        ) {
            throw new RangeError('Unsupported consent output value')
        }
        const ownKeys = Reflect.ownKeys(node)
        if (ownKeys.length !== (Array.isArray(node) ? node.length + 1 : Object.keys(node).length)) {
            throw new RangeError('Unsupported consent output properties')
        }
        ancestors.add(node)
        try {
            if (!Array.isArray(node)) {
                const paths: string[][] = []
                for (const [key, child] of Object.entries(node)) {
                    const childPaths = visit(child, depth + 1)
                    if (childPaths.length > 0 && (key === '*' || !isSafePathKey(key))) {
                        throw new RangeError('Invalid consent date path key')
                    }
                    for (const path of childPaths) paths.push([key, ...path])
                }
                return paths
            }
            const children: { key: string; paths: string[][] }[] = []
            for (let index = 0; index < node.length; index++) {
                if (node[index] === undefined) {
                    throw new RangeError('Unsupported consent array output')
                }
                children.push({ key: String(index), paths: visit(node[index], depth + 1) })
            }
            const merged = new Map<string, string[]>()
            const checked = new Set<string>()
            for (const { paths } of children) {
                for (const path of paths) {
                    const identity = JSON.stringify(path)
                    if (checked.has(identity)) continue
                    checked.add(identity)
                    if (node.every((child: unknown) => isCompatiblePath(child, path))) {
                        merged.set(identity, path)
                    }
                }
            }
            return [
                ...[...merged.values()].map((path) => ['*', ...path]),
                ...children.flatMap(({ key, paths }) =>
                    paths.filter((path) => !merged.has(JSON.stringify(path))).map((path) => [key, ...path]),
                ),
            ]
        } finally {
            ancestors.delete(node)
        }
    }

    const paths = visit(value, 0)
    if (paths.length > consentDatePathLimit) throw new RangeError('Consent date metadata exceeds path limit')
    return paths
}

export function encodeConsentDates(value: unknown): string {
    const metadata = JSON.stringify({ v: 1, paths: collectConsentDatePaths(value) }).replace(
        /[^\x20-\x7e]/gu,
        (characters) =>
            characters
                .split('')
                .map((character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`)
                .join(''),
    )
    if (metadata.length > consentDateHeaderLimit) throw new RangeError('Consent date metadata exceeds 8 KiB')
    return metadata
}

export function decodeConsentDates(header: string | null): string[][] {
    if (header === null || header === '') {
        throw new TypeError(
            `Missing consent date metadata (${consentDateHeader}). If calling cross-origin, ensure Access-Control-Expose-Headers includes ${consentDateHeader}.`,
        )
    }
    if (header.length > consentDateHeaderLimit || /[^\x20-\x7e]/u.test(header)) {
        throw new TypeError('Missing or oversized consent date metadata')
    }
    let metadata: unknown
    try {
        metadata = JSON.parse(header)
    } catch {
        throw new TypeError('Invalid consent date metadata')
    }
    if (
        !objectValue(metadata) ||
        metadata.v !== 1 ||
        !Array.isArray(metadata.paths) ||
        Object.keys(metadata).some((key) => key !== 'v' && key !== 'paths')
    ) {
        throw new TypeError('Invalid consent date metadata')
    }
    const paths: unknown[] = metadata.paths
    if (paths.length > consentDatePathLimit) throw new TypeError('Invalid consent date metadata')
    if (
        !paths.every(
            (path): path is string[] =>
                Array.isArray(path) &&
                path.length > 0 &&
                path.length <= consentDateDepthLimit &&
                path.every(isSafePathKey),
        )
    ) {
        throw new TypeError('Invalid consent date path')
    }
    return paths
}

export function parseConsentTransport(text: string, paths: readonly (readonly string[])[]): unknown {
    if (paths.length > consentDatePathLimit) throw new TypeError('Invalid consent date path')
    const data: unknown = JSON.parse(text)
    const targets: { parent: object; key: string; date: Date }[] = []
    const seen = new Set<string>()

    function recordLeaf(parent: object, key: string, raw: unknown, resolved: readonly string[], nullable: boolean) {
        const identity = JSON.stringify(resolved)
        if (seen.has(identity)) throw new TypeError('Invalid consent date path')
        seen.add(identity)
        if (nullable && raw === null) return
        if (typeof raw !== 'string') throw new TypeError('Invalid consent date value')
        const date = new Date(raw)
        if (!Number.isFinite(date.getTime()) || date.toISOString() !== raw) {
            throw new TypeError('Invalid consent date value')
        }
        targets.push({ parent, key, date })
    }

    function visit(value: unknown, path: readonly string[], resolved: string[], nullable = false) {
        const key = path[0]!
        const rest = path.slice(1)
        if (key === '*') {
            if (!Array.isArray(value)) throw new TypeError('Invalid consent date path')
            for (let index = 0; index < value.length; index++) {
                const indexKey = String(index)
                const nextResolved = [...resolved, indexKey]
                if (rest.length > 0) visit(value[index], rest, nextResolved, true)
                else recordLeaf(value, indexKey, value[index], nextResolved, true)
            }
            return
        }
        if (!objectValue(value)) throw new TypeError('Invalid consent date path')
        if (Array.isArray(value) && !/^(?:0|[1-9]\d*)$/u.test(key)) {
            throw new TypeError('Invalid consent date path')
        }
        if (!Object.hasOwn(value, key)) {
            if (nullable) return
            throw new TypeError('Invalid consent date path')
        }
        const nextResolved = [...resolved, key]
        if (rest.length > 0) visit(value[key], rest, nextResolved, nullable)
        else recordLeaf(value, key, value[key], nextResolved, nullable)
    }

    for (const path of paths) {
        if (path.length === 0 || path.length > consentDateDepthLimit || !path.every(isSafePathKey)) {
            throw new TypeError('Invalid consent date path')
        }
        const before = targets.length
        visit(data, path, [])
        if (targets.length === before) throw new TypeError('Consent date path has no dates')
    }

    for (const target of targets) {
        Object.defineProperty(target.parent, target.key, { value: target.date })
    }
    return data
}

export type EncodedConsentResponse<T extends object> =
    | { ok: true; output: T; metadata: string }
    | { ok: false; message: string }

function buildMutationFallback<T extends object>(result: T): T | null {
    if (!Object.hasOwn(result, 'records') || !Object.hasOwn(result, 'output')) return null
    return { ...result, records: null, output: 'failed' }
}

function tryEncodeConsentDates<T extends object>(output: T): EncodedConsentResponse<T> | null {
    try {
        return { ok: true, output, metadata: encodeConsentDates(output) }
    } catch (error) {
        if (error instanceof RangeError) return null
        throw error
    }
}

export function encodeConsentResponse<T extends object>(
    result: T,
    options?: { isMutation?: boolean | undefined },
): EncodedConsentResponse<T> {
    const direct = tryEncodeConsentDates(result)
    if (direct !== null) return direct
    if (!options?.isMutation) {
        return {
            ok: false,
            message: 'Consent date metadata exceeds 8 KiB; reduce custom date fields or document count',
        }
    }
    // Already-committed mutations must never turn a transport limit into a failed write.
    const firstFallback = buildMutationFallback(result)
    if (firstFallback === null) {
        return { ok: false, message: 'Consent date metadata exceeds 8 KiB' }
    }
    const fallbackEncoded = tryEncodeConsentDates(firstFallback)
    if (fallbackEncoded !== null) return fallbackEncoded
    if (Object.hasOwn(firstFallback, 'status')) {
        const minimalFallback = { ...firstFallback, status: null }
        const minimalEncoded = tryEncodeConsentDates(minimalFallback)
        if (minimalEncoded !== null) return minimalEncoded
    }
    return { ok: false, message: 'Consent date metadata exceeds 8 KiB' }
}
