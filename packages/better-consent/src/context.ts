import type { DBAdapter } from '@better-auth/core/db/adapter'
import { APIError } from 'better-auth/api'

import { normalizeAuthPath } from './enforce'
import { isPlainObject, normalizeRevisionsMap } from './fields'
import { parseStoredRevisions, resolveReleasesFromDb, toDate } from './releases'
import type {
    ConsentContextInput,
    ConsentNormalizedReleasesMap,
    ConsentResolvedDocumentOverride,
    ConsentResolvedDocuments,
    ConsentRuntimeOptions,
    ConsentUpcomingRelease,
    EvaluatedDocumentState,
    NormalizedConsentDocument,
} from './types'

interface CacheBucket {
    cached?: { value: ConsentResolvedDocuments; expiresAt: number } | undefined
    lastKnownGood: ConsentResolvedDocuments
}

export async function resolveUserContext(
    resolver: ConsentRuntimeOptions['context'],
    input: ConsentContextInput,
): Promise<unknown> {
    if (!resolver) return undefined
    try {
        return await resolver(input)
    } catch (error) {
        if (error instanceof APIError) throw error
        throw new APIError('SERVICE_UNAVAILABLE', {
            code: 'CONSENT_CONTEXT_UNAVAILABLE',
            message: 'Failed to resolve consent context',
        })
    }
}

function validateUpcoming(raw: unknown, docId: string): ConsentUpcomingRelease | null {
    if (raw === null) return null
    if (!isPlainObject(raw) || typeof raw.version !== 'string' || !raw.version.length || raw.version.length > 128) {
        throw new APIError('SERVICE_UNAVAILABLE', {
            code: 'CONSENT_SOURCE_UNAVAILABLE',
            message: `Consent resolve() returned invalid upcoming release for "${docId}"`,
        })
    }
    try {
        const effectiveAt = toDate(raw.effectiveAt, 'upcoming effectiveAt')
        const enforceAt =
            raw.enforceAt !== undefined && raw.enforceAt !== null
                ? toDate(raw.enforceAt, 'upcoming enforceAt')
                : effectiveAt
        if (enforceAt.getTime() < effectiveAt.getTime()) {
            throw new Error('Invalid enforceAt')
        }
        let revision: string | null = null
        if (raw.revision !== undefined && raw.revision !== null) {
            if (typeof raw.revision !== 'string' || !raw.revision.length || raw.revision.length > 512) {
                throw new Error('Invalid revision')
            }
            revision = raw.revision
        }
        const revisions = parseStoredRevisions(raw.revisions)
        if (revision !== null && revisions !== null) {
            throw new Error('Release cannot define both revision and revisions')
        }
        return { version: raw.version, revision, revisions, effectiveAt, enforceAt }
    } catch {
        throw new APIError('SERVICE_UNAVAILABLE', {
            code: 'CONSENT_SOURCE_UNAVAILABLE',
            message: `Consent resolve() returned invalid upcoming release for "${docId}"`,
        })
    }
}

function validateResolvedOverrides(raw: unknown, documentIds: ReadonlySet<string>): ConsentResolvedDocuments {
    if (raw === undefined || raw === null) return {}
    if (!isPlainObject(raw)) {
        throw new APIError('SERVICE_UNAVAILABLE', {
            code: 'CONSENT_SOURCE_UNAVAILABLE',
            message: 'Consent resolve() returned a non-object value',
        })
    }
    const out: ConsentResolvedDocuments = {}
    for (const [docId, entry] of Object.entries(raw)) {
        if (!documentIds.has(docId)) continue
        if (!isPlainObject(entry)) {
            throw new APIError('SERVICE_UNAVAILABLE', {
                code: 'CONSENT_SOURCE_UNAVAILABLE',
                message: `Consent resolve() returned invalid entry for "${docId}"`,
            })
        }
        const version = entry.version
        if (typeof version !== 'string' || !version.length || version.length > 128) {
            throw new APIError('SERVICE_UNAVAILABLE', {
                code: 'CONSENT_SOURCE_UNAVAILABLE',
                message: `Consent resolve() returned invalid version for "${docId}"`,
            })
        }
        if (
            entry.revision !== undefined &&
            entry.revision !== null &&
            entry.revisions !== undefined &&
            entry.revisions !== null
        ) {
            throw new APIError('SERVICE_UNAVAILABLE', {
                code: 'CONSENT_SOURCE_UNAVAILABLE',
                message: `Consent resolve() returned both revision and revisions for "${docId}"`,
            })
        }
        let revision: string | null | undefined = undefined
        if (entry.revision === null) {
            revision = null
        } else if (entry.revision !== undefined) {
            if (typeof entry.revision !== 'string' || !entry.revision.length || entry.revision.length > 512) {
                throw new APIError('SERVICE_UNAVAILABLE', {
                    code: 'CONSENT_SOURCE_UNAVAILABLE',
                    message: `Consent resolve() returned invalid revision for "${docId}"`,
                })
            }
            revision = entry.revision
        }
        let revisions: Record<string, string> | null | undefined = undefined
        if (entry.revisions !== undefined) {
            try {
                revisions = normalizeRevisionsMap(entry.revisions)
            } catch {
                throw new APIError('SERVICE_UNAVAILABLE', {
                    code: 'CONSENT_SOURCE_UNAVAILABLE',
                    message: `Consent resolve() returned invalid revisions map for "${docId}"`,
                })
            }
        }
        let effectiveAt: Date | null | undefined = undefined
        if (entry.effectiveAt === null) effectiveAt = null
        else if (entry.effectiveAt !== undefined) {
            try {
                effectiveAt = toDate(entry.effectiveAt, 'resolved effectiveAt')
            } catch {
                throw new APIError('SERVICE_UNAVAILABLE', {
                    code: 'CONSENT_SOURCE_UNAVAILABLE',
                    message: `Consent resolve() returned invalid effectiveAt for "${docId}"`,
                })
            }
        }
        let enforceAt: Date | null | undefined = undefined
        if (entry.enforceAt === null) enforceAt = null
        else if (entry.enforceAt !== undefined) {
            try {
                enforceAt = toDate(entry.enforceAt, 'resolved enforceAt')
            } catch {
                throw new APIError('SERVICE_UNAVAILABLE', {
                    code: 'CONSENT_SOURCE_UNAVAILABLE',
                    message: `Consent resolve() returned invalid enforceAt for "${docId}"`,
                })
            }
        }
        if (effectiveAt && enforceAt && enforceAt.getTime() < effectiveAt.getTime()) {
            throw new APIError('SERVICE_UNAVAILABLE', {
                code: 'CONSENT_SOURCE_UNAVAILABLE',
                message: `Consent resolve() returned enforceAt before effectiveAt for "${docId}"`,
            })
        }
        let path: string | null | undefined = undefined
        if (entry.path === null) path = null
        else if (entry.path !== undefined) {
            if (typeof entry.path !== 'string' || normalizeAuthPath(entry.path) === null) {
                throw new APIError('SERVICE_UNAVAILABLE', {
                    code: 'CONSENT_SOURCE_UNAVAILABLE',
                    message: `Consent resolve() returned invalid path for "${docId}"`,
                })
            }
            path = entry.path
        }
        let scopes: string[] | undefined = undefined
        if (entry.scopes !== undefined) {
            if (!Array.isArray(entry.scopes) || entry.scopes.some((s) => typeof s !== 'string' || !s.length)) {
                throw new APIError('SERVICE_UNAVAILABLE', {
                    code: 'CONSENT_SOURCE_UNAVAILABLE',
                    message: `Consent resolve() returned invalid scopes for "${docId}"`,
                })
            }
            scopes = [...entry.scopes]
        }
        const override: ConsentResolvedDocumentOverride = {
            version,
            ...(revision !== undefined ? { revision } : {}),
            ...(revisions !== undefined ? { revisions } : {}),
            ...(effectiveAt !== undefined ? { effectiveAt } : {}),
            ...(enforceAt !== undefined ? { enforceAt } : {}),
            ...(entry.required !== undefined ? { required: Boolean(entry.required) } : {}),
            ...(entry.revocable !== undefined ? { revocable: Boolean(entry.revocable) } : {}),
            ...(path !== undefined ? { path } : {}),
            ...(scopes !== undefined ? { scopes } : {}),
            ...(entry.upcoming !== undefined ? { upcoming: validateUpcoming(entry.upcoming, docId) } : {}),
        }
        out[docId] = override
    }
    return out
}

function mergeDocumentDefinitions(
    documents: readonly NormalizedConsentDocument<unknown>[],
    dbReleases: Map<string, ConsentNormalizedReleasesMap> | null,
    resolvedOverrides: ConsentResolvedDocuments,
): Omit<EvaluatedDocumentState, 'applicable'>[] {
    const merged: Omit<EvaluatedDocumentState, 'applicable'>[] = []
    for (const doc of documents) {
        let version = doc.version
        let revision = doc.revision
        let revisions = doc.revisions
        let effectiveAt = doc.effectiveAt
        let enforceAt = doc.enforceAt
        let required = doc.required
        let revocable = doc.revocable
        let path = doc.path
        let scopes = doc.scopes
        let upcoming = null

        const dbRelease = dbReleases?.get(doc.id)
        if (dbRelease) {
            upcoming = dbRelease.upcoming
            if (dbRelease.active) {
                version = dbRelease.active.version
                revision = dbRelease.active.revision
                revisions = dbRelease.active.revisions
                effectiveAt = dbRelease.active.effectiveAt
                enforceAt = dbRelease.active.enforceAt
            } else if (version === null && dbRelease.upcoming) {
                version = dbRelease.upcoming.version
                revision = dbRelease.upcoming.revision
                revisions = dbRelease.upcoming.revisions
                effectiveAt = dbRelease.upcoming.effectiveAt
                enforceAt = dbRelease.upcoming.enforceAt
            }
        }

        const override = resolvedOverrides[doc.id]
        if (override) {
            if (override.version !== version) {
                revision = null
                revisions = null
            }
            version = override.version
            if (override.revisions !== undefined) {
                revisions = override.revisions
                if (override.revisions !== null) revision = null
            }
            if (override.revision !== undefined) {
                revision = override.revision
                if (override.revision !== null) revisions = null
            }
            if (override.effectiveAt !== undefined) {
                effectiveAt = override.effectiveAt
                enforceAt = override.effectiveAt
            }
            if (override.enforceAt !== undefined) enforceAt = override.enforceAt
            if (override.required !== undefined) {
                required = override.required
                if (!doc.explicitRevocable) revocable = !required
            }
            if (override.revocable !== undefined) revocable = override.revocable
            if (override.path !== undefined) path = override.path
            if (override.scopes !== undefined) scopes = override.scopes
            if (override.upcoming !== undefined) upcoming = override.upcoming
        }

        if (version === null) {
            throw new APIError('SERVICE_UNAVAILABLE', {
                code: 'CONSENT_POLICY_UNCONFIGURED',
                message: `No active or initial consent policy configured for document "${doc.id}"`,
            })
        }

        if (effectiveAt !== null && enforceAt !== null && enforceAt.getTime() < effectiveAt.getTime()) {
            throw new APIError('SERVICE_UNAVAILABLE', {
                code: 'CONSENT_SOURCE_UNAVAILABLE',
                message: `Resolved enforceAt precedes effectiveAt for document "${doc.id}"`,
            })
        }

        merged.push({
            id: doc.id,
            version,
            required,
            revocable,
            allowLegacy: Boolean(doc.allowLegacy),
            revision,
            revisions,
            effectiveAt,
            enforceAt: enforceAt ?? effectiveAt,
            path,
            scopes,
            upcoming,
        })
    }
    return merged
}

export function createDocumentResolver(
    documents: readonly NormalizedConsentDocument<unknown>[],
    documentMap: Map<string, NormalizedConsentDocument<unknown>>,
    releasesEnabled: boolean,
    resolveFn: ConsentRuntimeOptions['resolve'],
    resolveCache: ConsentRuntimeOptions['resolveCache'],
) {
    const cache = new Map<string, CacheBucket>()
    const inFlight = new Map<string, Promise<ConsentResolvedDocuments>>()
    const documentIds = documents.map((doc) => doc.id)
    const documentIdSet = new Set(documentMap.keys())
    const maxEntries = resolveCache?.maxEntries ?? 1000

    function writeCacheBucket(bucketKey: string, resolved: ConsentResolvedDocuments, writtenAtMs: number): void {
        if (cache.has(bucketKey)) {
            cache.delete(bucketKey)
        } else if (cache.size >= maxEntries) {
            for (const oldestKey of cache.keys()) {
                cache.delete(oldestKey)
                break
            }
        }
        cache.set(bucketKey, {
            lastKnownGood: structuredClone(resolved),
            cached:
                resolveCache!.ttlMs > 0
                    ? { value: structuredClone(resolved), expiresAt: writtenAtMs + resolveCache!.ttlMs }
                    : undefined,
        })
    }

    async function callResolveSource(
        context: unknown,
        headers: Headers,
        dbReleases: Map<string, ConsentNormalizedReleasesMap> | null,
    ): Promise<ConsentResolvedDocuments> {
        if (!resolveFn) return {}
        const runUncached = async (): Promise<ConsentResolvedDocuments> => {
            try {
                const raw = await resolveFn({ context, headers: new Headers(headers), documents: [...documentIds] })
                return validateResolvedOverrides(raw, documentIdSet)
            } catch (error) {
                if (error instanceof APIError) throw error
                throw new APIError('SERVICE_UNAVAILABLE', {
                    code: 'CONSENT_SOURCE_UNAVAILABLE',
                    message: 'Failed to resolve consent document definitions',
                })
            }
        }

        if (!resolveCache) return runUncached()

        let bucketKey = 'default'
        if (resolveCache.key) {
            try {
                bucketKey = resolveCache.key({ context, headers: new Headers(headers) })
            } catch (error) {
                if (error instanceof APIError) throw error
                throw new APIError('SERVICE_UNAVAILABLE', {
                    code: 'CONSENT_CONTEXT_UNAVAILABLE',
                    message: 'Failed to compute consent resolveCache key',
                })
            }
        }

        const nowMs = Date.now()
        const existingBucket = cache.get(bucketKey)
        if (existingBucket?.cached && nowMs < existingBucket.cached.expiresAt) {
            cache.delete(bucketKey)
            cache.set(bucketKey, existingBucket)
            return structuredClone(existingBucket.cached.value)
        }

        const pending = inFlight.get(bucketKey)
        if (pending) {
            return structuredClone(await pending)
        }

        const promise = (async () => {
            try {
                const resolved = await runUncached()
                mergeDocumentDefinitions(documents, dbReleases, resolved)
                writeCacheBucket(bucketKey, resolved, Date.now())
                return resolved
            } catch (error) {
                if (resolveCache.staleIfError && existingBucket) {
                    return structuredClone(existingBucket.lastKnownGood)
                }
                throw error
            } finally {
                inFlight.delete(bucketKey)
            }
        })()

        inFlight.set(bucketKey, promise)
        return structuredClone(await promise)
    }

    return async function resolveDocuments(input: {
        adapter: DBAdapter
        context: unknown
        headers: Headers
        now: Date
        serial?: boolean | undefined
    }): Promise<EvaluatedDocumentState[]> {
        const dbReleases: Map<string, ConsentNormalizedReleasesMap> | null = releasesEnabled
            ? await resolveReleasesFromDb(input.adapter, documentIds, input.now, Boolean(input.serial))
            : null
        const resolvedOverrides = await callResolveSource(input.context, input.headers, dbReleases)
        const applicabilities = await Promise.all(
            documents.map(async (doc) => {
                if (!doc.when) return true
                try {
                    return await doc.when(input.context)
                } catch (error) {
                    if (error instanceof APIError) throw error
                    throw new APIError('SERVICE_UNAVAILABLE', {
                        code: 'CONSENT_CONTEXT_UNAVAILABLE',
                        message: `Failed to evaluate applicability for document "${doc.id}"`,
                    })
                }
            }),
        )

        const merged = mergeDocumentDefinitions(documents, dbReleases, resolvedOverrides)
        return merged.map((state, index) => ({
            ...state,
            applicable: applicabilities[index]!,
        }))
    }
}
