/* oxlint-disable no-await-in-loop -- Prepared signup consent records are appended in deterministic declaration order. */
import {
    defineRequestState,
    getCurrentAdapter,
    hasRequestState,
    runWithTransaction,
    tryGetCurrentAuthEndpointContext,
} from '@better-auth/core/context'
import type { DBAdapter } from '@better-auth/core/db/adapter'
import type { BetterAuthPlugin } from 'better-auth'
import { APIError, createAuthMiddleware } from 'better-auth/api'

import { resolveUserContext } from './context'
import { normalizeAuthPath } from './enforce'
import { DEFAULT_MAX_FIELD_BYTES, isPlainObject, prepareFields } from './fields'
import { runAfterHook, runBeforeHook } from './lifecycle'
import type { buildConsentConfig } from './schema'
import type { createConsentService } from './service'
import {
    evaluateConsentStatus,
    resolveLegacyDates,
    resolveRevisionAndVariant,
    toLedgerEvents,
    tryPresentConsentRecords,
} from './service'
import type {
    ConsentHookBeforeItem,
    ConsentRuntimeOptions,
    ConsentSignupOptions,
    ConsentUser,
    EvaluatedDocumentState,
    StoredConsentRecord,
} from './types'

interface PreparedSignupState {
    planned: {
        document: string
        version: string
        variant: string | null
        revision: string | null
        fields: Record<string, unknown>
    }[]
    evaluatedDocs: EvaluatedDocumentState[]
    context: unknown
    headers: [string, string][]
    now: Date
    expectedEmail: string | null
    expectedPhone: string | null
    endpointContext: object | null
    endpointPath: string | null
}

function matchesPreparedUser(prepared: PreparedSignupState, user: ConsentUser): boolean {
    const emailOk =
        prepared.expectedEmail === null ||
        (typeof user.email === 'string' && user.email.trim().toLowerCase() === prepared.expectedEmail)
    const phoneOk =
        prepared.expectedPhone === null ||
        (typeof user['phoneNumber'] === 'string' && user['phoneNumber'].trim() === prepared.expectedPhone)
    return emailOk && phoneOk
}

function extractSignupConsentItems(raw: unknown): unknown[] {
    if (Array.isArray(raw)) return raw
    if (isPlainObject(raw) && Array.isArray(raw.documents) && Object.keys(raw).length === 1) {
        return raw.documents
    }
    throw new APIError('BAD_REQUEST', {
        code: 'CONSENT_INVALID_BATCH',
        message: 'Signup consent payload must be an array of consent items',
    })
}

function isDocumentActive(doc: EvaluatedDocumentState, now: Date): boolean {
    return doc.effectiveAt === null || now.getTime() >= doc.effectiveAt.getTime()
}

function sanitizeSignupBody(body: unknown, consentField: string): Record<string, unknown> | undefined {
    if (!isPlainObject(body)) return undefined
    const sanitized: Record<string, unknown> = {}
    for (const [key, value] of Object.entries(body)) {
        if (key === 'password' || key === consentField) continue
        sanitized[key] = value
    }
    return sanitized
}

export function createSignupIntegration(
    options: ConsentRuntimeOptions,
    config: ReturnType<typeof buildConsentConfig>,
    service: ReturnType<typeof createConsentService>,
    signup: ConsentSignupOptions | undefined,
) {
    if (!signup?.mode || signup.mode === 'off') {
        return { beforeHook: null, afterHook: null, createAfterDatabaseHook: undefined }
    }

    const mode = signup.mode
    const fieldName = signup.field ?? 'consent'
    const targetPaths = new Set((signup.paths ?? ['/sign-up/email']).map(normalizeAuthPath))
    const maxBytes = options.limits?.maxBytes ?? DEFAULT_MAX_FIELD_BYTES
    const maxBatch = options.limits?.maxBatch ?? 50
    const requestState = defineRequestState<PreparedSignupState | null>(() => null)
    const matchesSignupPath = (ctx: { path?: string | undefined }) => {
        if (!ctx.path) return false
        const normalized = normalizeAuthPath(ctx.path)
        return normalized !== null && targetPaths.has(normalized)
    }

    const beforeHook: NonNullable<NonNullable<BetterAuthPlugin['hooks']>['before']>[number] = {
        matcher: matchesSignupPath,
        handler: createAuthMiddleware(async (ctx) => {
            if (await hasRequestState()) {
                await requestState.set(null)
            }

            const now = new Date()
            const headers = new Headers(ctx.headers)
            const bodyObj = isPlainObject(ctx.body) ? ctx.body : undefined
            const sanitizedBody = sanitizeSignupBody(ctx.body, fieldName)
            const hasRawConsent = Boolean(
                bodyObj && Object.hasOwn(bodyObj, fieldName) && bodyObj[fieldName] !== undefined,
            )
            const rawConsent = hasRawConsent ? bodyObj![fieldName] : undefined

            const context = await resolveUserContext(options.context, {
                user: null,
                session: null,
                headers,
                body: sanitizedBody,
            })
            const evaluatedDocs = await service.resolveDocuments({
                adapter: ctx.context.adapter,
                context,
                headers,
                now,
                serial: ctx.context.options?.advanced?.database?.generateId === 'serial',
            })

            const activeRequired = evaluatedDocs.filter(
                (doc) => doc.applicable && doc.required && isDocumentActive(doc, now),
            )

            if (!hasRawConsent) {
                if (mode === 'require' && activeRequired.length > 0) {
                    throw new APIError('BAD_REQUEST', {
                        code: 'CONSENT_REQUIRED',
                        message: `Consent required for: ${activeRequired.map((d) => d.id).join(', ')}`,
                        missingDocuments: activeRequired.map((d) => d.id),
                    })
                }
                return
            }

            const rawItems = extractSignupConsentItems(rawConsent)
            if (rawItems.length > maxBatch) {
                throw new APIError('BAD_REQUEST', {
                    code: 'CONSENT_INVALID_BATCH',
                    message: `Signup consent batch cannot exceed ${maxBatch} documents`,
                })
            }

            const docById = new Map(evaluatedDocs.map((d) => [d.id, d]))
            const seenDocs = new Set<string>()
            const planned: PreparedSignupState['planned'] = []
            const hookItems: ConsentHookBeforeItem[] = []

            for (const rawItem of rawItems) {
                if (
                    !isPlainObject(rawItem) ||
                    typeof rawItem.document !== 'string' ||
                    typeof rawItem.version !== 'string'
                ) {
                    throw new APIError('BAD_REQUEST', {
                        code: 'CONSENT_INVALID_BATCH',
                        message: 'Each signup consent item must specify document and version',
                    })
                }
                const docId = rawItem.document
                if (!config.documentMap.has(docId)) {
                    throw new APIError('BAD_REQUEST', {
                        code: 'CONSENT_UNKNOWN_DOCUMENT',
                        message: `Unknown consent document: ${docId}`,
                    })
                }
                if (seenDocs.has(docId)) {
                    throw new APIError('BAD_REQUEST', {
                        code: 'CONSENT_DUPLICATE_DOCUMENT',
                        message: `Duplicate consent document in signup batch: ${docId}`,
                    })
                }
                seenDocs.add(docId)

                const doc = docById.get(docId)!
                if (!doc.applicable) {
                    throw new APIError('BAD_REQUEST', {
                        code: 'CONSENT_NOT_APPLICABLE',
                        message: `Document "${doc.id}" is not applicable to this user context`,
                    })
                }
                if (!isDocumentActive(doc, now)) {
                    throw new APIError('CONFLICT', {
                        code: 'CONSENT_NOT_ACTIVE',
                        message: `Document "${doc.id}" is not yet effective`,
                    })
                }
                if (rawItem.version !== doc.version) {
                    throw new APIError('CONFLICT', {
                        code: 'CONSENT_VERSION_MISMATCH',
                        message: `Expected version "${doc.version}" for document "${doc.id}"`,
                    })
                }
                const { variant, revision } = resolveRevisionAndVariant(doc, rawItem.variant, rawItem.revision)
                const preparedFields = await prepareFields(
                    config.consentFields,
                    rawItem.fields,
                    {
                        document: doc.id,
                        version: doc.version,
                        action: 'accept',
                        variant,
                        revision,
                        userId: '',
                        session: null,
                        headers,
                        context,
                    },
                    { maxBytes },
                )

                planned.push({
                    document: doc.id,
                    version: doc.version,
                    variant,
                    revision,
                    fields: preparedFields,
                })
                hookItems.push({
                    document: doc.id,
                    version: doc.version,
                    action: 'accept',
                    variant,
                    revision,
                    fields: preparedFields,
                })
            }

            if (mode === 'require') {
                const missing = activeRequired.filter((doc) => !seenDocs.has(doc.id)).map((doc) => doc.id)
                if (missing.length > 0) {
                    throw new APIError('BAD_REQUEST', {
                        code: 'CONSENT_REQUIRED',
                        message: `Consent required for: ${missing.join(', ')}`,
                        missingDocuments: missing,
                    })
                }
            }

            if (planned.length === 0) return

            await runBeforeHook(options.hooks?.accept?.before, {
                operation: 'accept',
                userId: '',
                session: null,
                headers,
                context,
                items: hookItems,
            })

            const rawEmail = typeof bodyObj!.email === 'string' ? bodyObj!.email.trim() : ''
            const rawPhone = typeof bodyObj!.phoneNumber === 'string' ? bodyObj!.phoneNumber.trim() : ''
            const expectedEmail = rawEmail ? rawEmail.toLowerCase() : null
            const expectedPhone = rawPhone || null

            const currentEndpoint = tryGetCurrentAuthEndpointContext()
            await requestState.set({
                planned,
                evaluatedDocs,
                context,
                headers: [...headers.entries()],
                now,
                expectedEmail,
                expectedPhone,
                endpointContext: currentEndpoint?.context ?? null,
                endpointPath: currentEndpoint?.path ? normalizeAuthPath(currentEndpoint.path) : null,
            })
        }),
    }

    const afterHook: NonNullable<NonNullable<BetterAuthPlugin['hooks']>['after']>[number] = {
        matcher: matchesSignupPath,
        handler: createAuthMiddleware(async () => {
            if (await hasRequestState()) {
                await requestState.set(null)
            }
        }),
    }

    const createAfterDatabaseHook = (authContext: {
        adapter: DBAdapter
        logger: Parameters<typeof runAfterHook>[0]
        options?: { advanced?: { database?: { generateId?: unknown } | undefined } | undefined } | undefined
    }) => {
        return async (user: ConsentUser) => {
            if (!(await hasRequestState())) return
            const prepared = await requestState.get()
            if (!prepared) return
            await requestState.set(null)
            const currentEndpoint = tryGetCurrentAuthEndpointContext()
            const currentEndpointContext = currentEndpoint?.context ?? null
            const currentEndpointPath = currentEndpoint?.path ? normalizeAuthPath(currentEndpoint.path) : null
            if (
                currentEndpointContext !== prepared.endpointContext ||
                currentEndpointPath !== prepared.endpointPath ||
                !matchesPreparedUser(prepared, user)
            ) {
                return
            }

            const insertedRows = await runWithTransaction(authContext.adapter, async () => {
                const tx = await getCurrentAdapter(authContext.adapter)
                const rows: StoredConsentRecord[] = []
                for (const item of prepared.planned) {
                    const created = await tx.create<Record<string, unknown>, StoredConsentRecord>({
                        model: 'consent',
                        data: {
                            userId: user.id,
                            document: item.document,
                            version: item.version,
                            action: 'accept',
                            variant: item.variant,
                            revision: item.revision,
                            createdAt: prepared.now,
                            ...item.fields,
                        },
                    })
                    rows.push(created)
                }
                return rows
            })

            let legacyAt: Date | null | ReadonlyMap<string, Date | null> = null
            try {
                legacyAt = await resolveLegacyDates(options.legacyAcceptedAt, prepared.evaluatedDocs, {
                    userId: user.id,
                    user,
                    session: null,
                    context: prepared.context,
                    headers: new Headers(prepared.headers),
                })
            } catch (error) {
                authContext.logger.error('[better-consent] Failed to evaluate legacyAcceptedAt during signup', error)
            }

            const status = evaluateConsentStatus(
                prepared.evaluatedDocs,
                toLedgerEvents(insertedRows),
                prepared.now,
                legacyAt,
                { serial: authContext.options?.advanced?.database?.generateId === 'serial' },
            )
            const { records, output } = await tryPresentConsentRecords(config.consentFields, insertedRows)

            await runAfterHook(
                authContext.logger,
                options.hooks?.accept?.after,
                {
                    operation: 'accept',
                    userId: user.id,
                    session: null,
                    headers: new Headers(prepared.headers),
                    context: prepared.context,
                    records,
                    output,
                    status,
                },
                'accept',
                user.id,
                'accept.after',
                options.onHookError,
            )
        }
    }

    return { beforeHook, afterHook, createAfterDatabaseHook }
}
