/* oxlint-disable no-await-in-loop -- Append-only consent writes are ordered sequentially with monotonic timestamps. */
import { getCurrentAdapter, runWithTransaction } from '@better-auth/core/context'
import type { DBAdapter, Where } from '@better-auth/core/db/adapter'
import type { InternalLogger } from '@better-auth/core/env'
import { APIError } from 'better-auth/api'

import { createDocumentResolver, resolveUserContext } from './context'
import { DEFAULT_MAX_FIELD_BYTES, prepareFields, presentFields } from './fields'
import { runAfterHook, runBeforeHook } from './lifecycle'
import { compareId, pageKeysetDesc, toDate } from './releases'
import type { buildConsentConfig } from './schema'
import type {
    ConsentAcceptBody,
    ConsentAcceptResult,
    ConsentAction,
    ConsentDocumentStatus,
    ConsentFields,
    ConsentHookResult,
    ConsentRecord,
    ConsentRevokeBody,
    ConsentRevokeResult,
    ConsentRuntimeOptions,
    ConsentSession,
    ConsentStatus,
    ConsentUser,
    EvaluatedDocumentState,
    StoredConsentRecord,
} from './types'

export interface ConsentLedgerEvent {
    id?: string
    userId?: string | null
    document: string
    version: string
    action: ConsentAction
    variant: string | null
    revision: string | null
    createdAt: Date
}

function isLaterEvent(candidate: ConsentLedgerEvent, existing: ConsentLedgerEvent, serial: boolean): boolean {
    const candMs = candidate.createdAt.getTime()
    const existMs = existing.createdAt.getTime()
    if (candMs === existMs && candidate.id !== undefined && existing.id !== undefined) {
        return compareId(candidate.id, existing.id, serial) >= 0
    }
    return candMs >= existMs
}

export function evaluateConsentStatus(
    documents: readonly EvaluatedDocumentState[],
    events: readonly ConsentLedgerEvent[],
    now: Date,
    legacyAcceptedAt: Date | null | ReadonlyMap<string, Date | null> = null,
    options?: { serial?: boolean | undefined },
): ConsentStatus {
    const serial = Boolean(options?.serial)
    const latestByDoc = new Map<string, ConsentLedgerEvent>()
    for (const event of events) {
        const existing = latestByDoc.get(event.document)
        if (!existing || isLaterEvent(event, existing, serial)) {
            latestByDoc.set(event.document, event)
        }
    }

    const nowMs = now.getTime()
    const docStatuses: ConsentDocumentStatus[] = []
    const pendingDocuments: string[] = []
    const enforcedDocuments: string[] = []

    for (const doc of documents) {
        const docId = doc.id
        const active = doc.effectiveAt === null || nowMs >= doc.effectiveAt.getTime()
        const effectiveEnforceAt = doc.enforceAt ?? doc.effectiveAt
        const enforced = active && (effectiveEnforceAt === null || nowMs >= effectiveEnforceAt.getTime())
        const latest = latestByDoc.get(doc.id)
        const validLegacyAt = asValidDate(
            legacyAcceptedAt instanceof Map ? legacyAcceptedAt.get(doc.id) : legacyAcceptedAt,
        )

        let accepted = false
        let legacyAccepted = false
        let acceptedVersion: string | null = null
        let acceptedAt: Date | null = null
        let revokedAt: Date | null = null
        let lastAction: ConsentAction | null = null
        let variant: string | null = null
        let acceptedRevision: string | null = null

        if (latest) {
            lastAction = latest.action
            variant = latest.variant
            if (latest.action === 'accept') {
                accepted = latest.version === doc.version
                acceptedVersion = latest.version
                acceptedAt = latest.createdAt
                acceptedRevision = latest.revision
            } else {
                revokedAt = latest.createdAt
            }
        } else if (
            doc.applicable &&
            (doc.required || doc.allowLegacy) &&
            doc.effectiveAt !== null &&
            validLegacyAt !== null &&
            validLegacyAt.getTime() >= doc.effectiveAt.getTime()
        ) {
            // Legacy fallback applies only to applicable required (or explicitly allowLegacy) documents with zero explicit events.
            legacyAccepted = true
            accepted = true
            acceptedVersion = doc.version
            acceptedAt = validLegacyAt
        }

        const status: ConsentDocumentStatus = {
            document: docId,
            version: doc.version,
            required: doc.required,
            revocable: doc.revocable,
            applicable: doc.applicable,
            active,
            enforced,
            accepted,
            legacyAccepted,
            acceptedVersion,
            acceptedAt,
            revokedAt,
            lastAction,
            variant,
            revision: doc.revision,
            revisions: doc.revisions ? { ...doc.revisions } : null,
            acceptedRevision,
            effectiveAt: doc.effectiveAt,
            enforceAt: effectiveEnforceAt,
            path: doc.path,
            scopes: [...doc.scopes],
            upcoming: doc.upcoming,
        }
        docStatuses.push(status)

        if (doc.applicable && doc.required && active && !accepted) {
            pendingDocuments.push(docId)
        }
        if (doc.applicable && doc.required && enforced && !accepted) {
            enforcedDocuments.push(docId)
        }
    }

    return {
        hasPendingConsent: pendingDocuments.length > 0,
        needsConsent: enforcedDocuments.length > 0,
        pendingDocuments,
        enforcedDocuments,
        documents: docStatuses,
    }
}

export async function loadUserConsentRows(
    adapter: DBAdapter,
    userId: string,
    serial = false,
): Promise<StoredConsentRecord[]> {
    const rows: StoredConsentRecord[] = []
    let cursor: string | undefined
    for (let page = 0; page < 200; page++) {
        const batch = await adapter.findMany<StoredConsentRecord>({
            model: 'consent',
            where: [
                { field: 'userId', value: userId },
                ...(cursor === undefined ? [] : [{ field: 'id', operator: 'gt' as const, value: cursor }]),
            ],
            limit: 500,
            sortBy: { field: 'id', direction: 'asc' },
        })
        rows.push(...batch)
        const next = batch.at(-1)?.id
        if (batch.length < 500 || !next || next === cursor) break
        cursor = next
    }
    return rows.toSorted(
        (a, b) =>
            toDate(a.createdAt, 'consent createdAt').getTime() - toDate(b.createdAt, 'consent createdAt').getTime() ||
            compareId(a.id, b.id, serial),
    )
}

export function toLedgerEvents(rows: readonly StoredConsentRecord[]): ConsentLedgerEvent[] {
    return rows.map((row) => ({
        id: row.id,
        document: row.document,
        version: row.version,
        action: row.action,
        variant: row.variant ?? null,
        revision: row.revision ?? null,
        createdAt: toDate(row.createdAt, 'consent createdAt'),
    }))
}

function nextMonotonicTimestamp(prev: Date | undefined, baseTime: Date): Date {
    const baseMs = baseTime.getTime()
    return prev && prev.getTime() >= baseMs ? new Date(prev.getTime() + 1) : baseTime
}

function transferSignatureWithDate(row: StoredConsentRecord, createdAt: Date): string {
    return `${row.document}\u0000${row.version}\u0000${row.action}\u0000${row.variant ?? ''}\u0000${row.revision ?? ''}\u0000${createdAt.getTime()}`
}

function asValidDate(value: unknown): Date | null {
    return value instanceof Date && Number.isFinite(value.getTime()) ? value : null
}

export async function resolveLegacyDates(
    legacyAcceptedAt: ConsentRuntimeOptions['legacyAcceptedAt'],
    evaluatedDocs: readonly EvaluatedDocumentState[],
    input: {
        userId: string
        user: ConsentUser | null
        session: ConsentSession
        context: unknown
        headers: Headers
    },
): Promise<Date | null | ReadonlyMap<string, Date | null>> {
    if (!legacyAcceptedAt) return null
    if (legacyAcceptedAt instanceof Date) {
        const cutoff = asValidDate(legacyAcceptedAt)
        if (!cutoff) return null
        const rawCreatedAt = input.user?.createdAt
        let userCreatedAt: Date
        try {
            userCreatedAt = toDate(rawCreatedAt)
        } catch {
            return null
        }
        return userCreatedAt.getTime() > cutoff.getTime() ? null : cutoff
    }
    const perDoc = new Map<string, Date | null>()
    for (const doc of evaluatedDocs) {
        if (!doc.applicable || (!doc.required && !doc.allowLegacy)) continue
        try {
            perDoc.set(doc.id, asValidDate(await legacyAcceptedAt({ ...input, document: doc.id })))
        } catch (error) {
            if (error instanceof APIError) throw error
            throw new APIError('SERVICE_UNAVAILABLE', {
                code: 'CONSENT_CONTEXT_UNAVAILABLE',
                message: 'Failed to resolve legacy consent timestamp',
            })
        }
    }
    return perDoc
}

// oxlint-disable-next-line no-control-regex -- Explicitly rejects ASCII C0 (0x00-0x1F) and DEL (0x7F) control characters in client metadata.
const controlCharPattern = /[\u0000-\u001f\u007f]/u

function validateVariant(rawVariant: unknown, docId: string): string | null {
    if (rawVariant === undefined || rawVariant === null) return null
    if (
        typeof rawVariant !== 'string' ||
        !rawVariant.length ||
        rawVariant.length > 64 ||
        controlCharPattern.test(rawVariant)
    ) {
        throw new APIError('BAD_REQUEST', {
            code: 'CONSENT_INVALID_VARIANT',
            message: `Invalid consent variant for document "${docId}"`,
        })
    }
    return rawVariant
}

function validateRevision(rawRevision: unknown, docId: string): string | null {
    if (rawRevision === undefined || rawRevision === null) return null
    if (
        typeof rawRevision !== 'string' ||
        !rawRevision.length ||
        rawRevision.length > 512 ||
        controlCharPattern.test(rawRevision)
    ) {
        throw new APIError('BAD_REQUEST', {
            code: 'CONSENT_INVALID_REVISION',
            message: `Invalid consent revision for document "${docId}"`,
        })
    }
    return rawRevision
}

export function resolveRevisionAndVariant(
    doc: EvaluatedDocumentState,
    rawVariant: string | null | undefined,
    rawRevision: string | null | undefined,
): { variant: string | null; revision: string | null } {
    const variant = validateVariant(rawVariant, doc.id)
    const revision = validateRevision(rawRevision, doc.id)
    if (doc.revisions !== null) {
        if (revision === null) {
            throw new APIError('CONFLICT', {
                code: 'CONSENT_REVISION_MISMATCH',
                message: `Document "${doc.id}" requires a matching revision`,
            })
        }
        if (variant !== null) {
            if (!Object.hasOwn(doc.revisions, variant) || doc.revisions[variant] !== revision) {
                throw new APIError('CONFLICT', {
                    code: 'CONSENT_REVISION_MISMATCH',
                    message: `Revision mismatch for document "${doc.id}" variant "${variant}"`,
                })
            }
            return { variant, revision }
        }
        const matches = Object.entries(doc.revisions).filter(([, expected]) => expected === revision)
        if (matches.length === 0) {
            throw new APIError('CONFLICT', {
                code: 'CONSENT_REVISION_MISMATCH',
                message: `Revision mismatch for document "${doc.id}"`,
            })
        }
        return {
            variant: matches.length === 1 ? matches[0]![0] : null,
            revision,
        }
    }
    if (doc.revision !== null) {
        if (revision === null || revision !== doc.revision) {
            throw new APIError('CONFLICT', {
                code: 'CONSENT_REVISION_MISMATCH',
                message: `Revision mismatch for document "${doc.id}"`,
            })
        }
        return { variant, revision: doc.revision }
    }
    return { variant, revision }
}

export async function presentConsentRecord(
    fields: ConsentFields<unknown>,
    row: StoredConsentRecord,
): Promise<ConsentRecord<ConsentFields<unknown>, string, string | null>> {
    const custom = await presentFields(fields, row)
    return {
        ...custom,
        id: row.id,
        userId: row.userId ?? null,
        document: row.document,
        version: row.version,
        action: row.action,
        variant: row.variant ?? null,
        revision: row.revision ?? null,
        createdAt: toDate(row.createdAt, 'consent createdAt'),
    }
}

export async function tryPresentConsentRecords(
    fields: ConsentFields<unknown>,
    rows: readonly StoredConsentRecord[],
): Promise<{
    records: ConsentRecord<ConsentFields<unknown>, string, string | null>[] | null
    output: 'ok' | 'failed'
}> {
    try {
        return {
            records: await Promise.all(rows.map((row) => presentConsentRecord(fields, row))),
            output: 'ok',
        }
    } catch {
        return { records: null, output: 'failed' }
    }
}

export interface PlannedConsentWrite {
    document: string
    version: string
    action: ConsentAction
    variant: string | null
    revision: string | null
    fields: Record<string, unknown>
}

function assertNotBanned(user: ConsentUser | null | undefined, now: Date): void {
    if (user?.banned !== true) return
    const rawExpires = user.banExpires
    const expires =
        rawExpires instanceof Date
            ? rawExpires
            : typeof rawExpires === 'string' || typeof rawExpires === 'number'
              ? new Date(rawExpires)
              : null
    if (expires === null || !Number.isFinite(expires.getTime()) || expires.getTime() > now.getTime()) {
        throw new APIError('FORBIDDEN', {
            code: 'CONSENT_USER_BANNED',
            message: 'Banned users cannot accept consent documents',
        })
    }
}

export function createConsentService(options: ConsentRuntimeOptions, config: ReturnType<typeof buildConsentConfig>) {
    const maxBytes = options.limits?.maxBytes ?? DEFAULT_MAX_FIELD_BYTES
    const maxBatch = options.limits?.maxBatch ?? 50
    const resolveDocuments = createDocumentResolver(
        config.documents,
        config.documentMap,
        config.releasesEnabled,
        options.resolve,
        options.resolveCache,
    )

    function assertBatchNotImpersonated(session: ConsentSession): void {
        if (session?.session.impersonatedBy && !options.allowImpersonation) {
            throw new APIError('FORBIDDEN', {
                code: 'CONSENT_IMPERSONATION_FORBIDDEN',
                message: 'Impersonated sessions cannot accept or revoke user consent',
            })
        }
    }

    async function getStatusForActor(
        adapter: DBAdapter,
        actor: {
            userId: string | null
            user: ConsentUser | null
            session: ConsentSession
            headers: Headers
            context?: unknown
            hasExplicitContext?: boolean | undefined
            serial?: boolean | undefined
        },
        now = new Date(),
    ): Promise<{
        status: ConsentStatus
        evaluatedDocs: EvaluatedDocumentState[]
        events: ConsentLedgerEvent[]
        context: unknown
        legacyAt: Date | null | ReadonlyMap<string, Date | null>
    }> {
        const serial = Boolean(actor.serial)
        const context = actor.hasExplicitContext
            ? actor.context
            : await resolveUserContext(options.context, {
                  user: actor.user,
                  session: actor.session,
                  headers: actor.headers,
              })
        const evaluatedDocs = await resolveDocuments({ adapter, context, headers: actor.headers, now, serial })
        const rows = actor.userId ? await loadUserConsentRows(adapter, actor.userId, serial) : []
        const events = toLedgerEvents(rows)
        const legacyAt = actor.userId
            ? await resolveLegacyDates(options.legacyAcceptedAt, evaluatedDocs, {
                  userId: actor.userId,
                  user: actor.user,
                  session: actor.session,
                  context,
                  headers: actor.headers,
              })
            : null
        const status = evaluateConsentStatus(evaluatedDocs, events, now, legacyAt, { serial })
        return { status, evaluatedDocs, events, context, legacyAt }
    }

    function assertBatchDocuments(documents: readonly { document: string }[]): void {
        if (!Array.isArray(documents) || documents.length === 0 || documents.length > maxBatch) {
            throw new APIError('BAD_REQUEST', {
                code: 'CONSENT_INVALID_BATCH',
                message: `Consent batch must contain between 1 and ${maxBatch} documents`,
            })
        }
        const seenDocs = new Set<string>()
        for (const item of documents) {
            if (!config.documentMap.has(item.document)) {
                throw new APIError('BAD_REQUEST', {
                    code: 'CONSENT_UNKNOWN_DOCUMENT',
                    message: `Unknown consent document: ${item.document}`,
                })
            }
            if (seenDocs.has(item.document)) {
                throw new APIError('BAD_REQUEST', {
                    code: 'CONSENT_DUPLICATE_DOCUMENT',
                    message: `Duplicate consent document in batch: ${item.document}`,
                })
            }
            seenDocs.add(item.document)
        }
    }

    function prepareItemFields(
        docId: string,
        version: string,
        action: ConsentAction,
        variant: string | null,
        revision: string | null,
        rawFields: unknown,
        session: NonNullable<ConsentSession>,
        headers: Headers,
        context: unknown,
    ) {
        return prepareFields(
            config.consentFields,
            rawFields,
            {
                document: docId,
                version,
                action,
                variant,
                revision,
                userId: session.user.id,
                session,
                headers,
                context,
            },
            { maxBytes },
        )
    }

    async function commitConsentBatch(params: {
        adapter: DBAdapter
        logger: InternalLogger
        operation: ConsentAction
        session: NonNullable<ConsentSession>
        headers: Headers
        now: Date
        evaluatedDocs: EvaluatedDocumentState[]
        events: ConsentLedgerEvent[]
        context: unknown
        legacyAt: Date | null | ReadonlyMap<string, Date | null>
        currentStatus: ConsentStatus
        planned: PlannedConsentWrite[]
        hooksConfig: NonNullable<ConsentRuntimeOptions['hooks']>[ConsentAction] | undefined
        serial: boolean
    }): Promise<ConsentAcceptResult<string, ConsentFields<unknown>, string | null>> {
        if (params.planned.length === 0) {
            return {
                records: [],
                changed: false,
                output: 'ok',
                status: params.currentStatus,
                hooks: { status: 'skipped', failed: [] },
            }
        }

        await runBeforeHook(params.hooksConfig?.before, {
            operation: params.operation,
            userId: params.session.user.id,
            session: params.session,
            headers: params.headers,
            context: params.context,
            items: params.planned,
        })

        // Phase 2: Append immutable ledger events (rows are pre-sorted ascending by loadUserConsentRows).
        const latestEventTimeByDoc = new Map<string, Date>()
        for (const event of params.events) latestEventTimeByDoc.set(event.document, event.createdAt)

        const insertedRows = await runWithTransaction(params.adapter, async () => {
            const tx = await getCurrentAdapter(params.adapter)
            const rows: StoredConsentRecord[] = []
            for (const write of params.planned) {
                const createdAt = nextMonotonicTimestamp(latestEventTimeByDoc.get(write.document), params.now)
                const created = await tx.create<Record<string, unknown>, StoredConsentRecord>({
                    model: 'consent',
                    data: {
                        userId: params.session.user.id,
                        document: write.document,
                        version: write.version,
                        action: params.operation,
                        variant: write.variant,
                        revision: write.revision,
                        createdAt,
                        ...write.fields,
                    },
                })
                rows.push(created)
            }
            return rows
        })

        const allEvents = [...params.events, ...toLedgerEvents(insertedRows)]
        const nextStatus = evaluateConsentStatus(params.evaluatedDocs, allEvents, params.now, params.legacyAt, {
            serial: params.serial,
        })
        const { records, output } = await tryPresentConsentRecords(config.consentFields, insertedRows)

        const hooks = await runAfterHook(
            params.logger,
            params.hooksConfig?.after,
            {
                operation: params.operation,
                userId: params.session.user.id,
                session: params.session,
                headers: params.headers,
                context: params.context,
                records,
                output,
                status: nextStatus,
            },
            params.operation,
            params.session.user.id,
            `${params.operation}.after`,
            options.onHookError,
        )

        return {
            records,
            changed: true,
            output,
            status: nextStatus,
            hooks,
        }
    }

    async function acceptConsent(
        adapter: DBAdapter,
        logger: InternalLogger,
        session: NonNullable<ConsentSession>,
        headers: Headers,
        body: ConsentAcceptBody<string, ConsentFields<unknown>>,
        now = new Date(),
        serial = false,
    ): Promise<ConsentAcceptResult<string, ConsentFields<unknown>, string | null>> {
        assertBatchNotImpersonated(session)
        assertNotBanned(session?.user, now)
        assertBatchDocuments(body.documents)

        const {
            status: currentStatus,
            evaluatedDocs,
            events,
            context,
            legacyAt,
        } = await getStatusForActor(
            adapter,
            { userId: session.user.id, user: session.user, session, headers, serial },
            now,
        )
        const docById = new Map(evaluatedDocs.map((d) => [d.id, d]))
        const statusById = new Map(currentStatus.documents.map((s) => [s.document, s]))
        const planned: PlannedConsentWrite[] = []

        // Phase 1: Validate every precondition, field validator, and resolver before any INSERT.
        for (const item of body.documents) {
            const doc = docById.get(item.document)!
            const docStatus = statusById.get(item.document)!
            if (!doc.applicable) {
                throw new APIError('BAD_REQUEST', {
                    code: 'CONSENT_NOT_APPLICABLE',
                    message: `Document "${doc.id}" is not applicable to this user context`,
                })
            }
            if (!docStatus.active) {
                throw new APIError('CONFLICT', {
                    code: 'CONSENT_NOT_ACTIVE',
                    message: `Document "${doc.id}" is not yet effective`,
                })
            }
            if (item.version !== doc.version) {
                throw new APIError('CONFLICT', {
                    code: 'CONSENT_VERSION_MISMATCH',
                    message: `Expected version "${doc.version}" for document "${doc.id}"`,
                })
            }
            const { variant, revision } = resolveRevisionAndVariant(doc, item.variant, item.revision)
            const preparedFields = await prepareItemFields(
                doc.id,
                doc.version,
                'accept',
                variant,
                revision,
                'fields' in item ? item.fields : undefined,
                session,
                headers,
                context,
            )

            if (docStatus.accepted && !docStatus.legacyAccepted) {
                continue
            }

            planned.push({
                document: doc.id,
                version: doc.version,
                action: 'accept',
                variant,
                revision,
                fields: preparedFields,
            })
        }

        return commitConsentBatch({
            adapter,
            logger,
            operation: 'accept',
            session,
            headers,
            now,
            evaluatedDocs,
            events,
            context,
            legacyAt,
            currentStatus,
            planned,
            hooksConfig: options.hooks?.accept,
            serial,
        })
    }

    async function revokeConsent(
        adapter: DBAdapter,
        logger: InternalLogger,
        session: NonNullable<ConsentSession>,
        headers: Headers,
        body: ConsentRevokeBody<string, ConsentFields<unknown>>,
        now = new Date(),
        serial = false,
    ): Promise<ConsentRevokeResult<string, ConsentFields<unknown>, string | null>> {
        assertBatchNotImpersonated(session)
        assertBatchDocuments(body.documents)

        const {
            status: currentStatus,
            evaluatedDocs,
            events,
            context,
            legacyAt,
        } = await getStatusForActor(
            adapter,
            { userId: session.user.id, user: session.user, session, headers, serial },
            now,
        )
        const docById = new Map(evaluatedDocs.map((d) => [d.id, d]))
        const statusById = new Map(currentStatus.documents.map((s) => [s.document, s]))
        const planned: PlannedConsentWrite[] = []

        // Phase 1: Validate every item's revocability, version (if passed), and fields before any INSERT.
        for (const item of body.documents) {
            const doc = docById.get(item.document)!
            const docStatus = statusById.get(item.document)!
            if (!doc.revocable) {
                throw new APIError('BAD_REQUEST', {
                    code: 'CONSENT_NOT_REVOCABLE',
                    message: `Document "${doc.id}" is not revocable`,
                })
            }
            const targetVersion = docStatus.acceptedVersion ?? doc.version
            if (item.version !== undefined && item.version !== targetVersion && item.version !== doc.version) {
                throw new APIError('CONFLICT', {
                    code: 'CONSENT_VERSION_MISMATCH',
                    message: `Version mismatch when revoking document "${doc.id}"`,
                })
            }
            const variant = validateVariant(item.variant, doc.id)
            const revision =
                validateRevision(item.revision, doc.id) ?? docStatus.acceptedRevision ?? doc.revision ?? null
            const preparedFields = await prepareItemFields(
                doc.id,
                targetVersion,
                'revoke',
                variant,
                revision,
                'fields' in item ? item.fields : undefined,
                session,
                headers,
                context,
            )

            if (docStatus.acceptedVersion === null) continue

            planned.push({
                document: doc.id,
                version: targetVersion,
                action: 'revoke',
                variant,
                revision,
                fields: preparedFields,
            })
        }

        return commitConsentBatch({
            adapter,
            logger,
            operation: 'revoke',
            session,
            headers,
            now,
            evaluatedDocs,
            events,
            context,
            legacyAt,
            currentStatus,
            planned,
            hooksConfig: options.hooks?.revoke,
            serial,
        })
    }

    async function assertConsentForActor(
        adapter: DBAdapter,
        input: {
            userId: string
            user: ConsentUser | null
            session: ConsentSession
            headers: Headers
            context?: unknown
            hasExplicitContext?: boolean | undefined
            documents?: readonly string[] | undefined
            scope?: string | undefined
            scopes?: readonly string[] | undefined
            includeGracePeriod?: boolean | undefined
            serial?: boolean | undefined
        },
        now = new Date(),
    ): Promise<ConsentStatus> {
        if (input.documents) {
            for (const docId of input.documents) {
                if (!config.documentMap.has(docId)) {
                    throw new APIError('BAD_REQUEST', {
                        code: 'CONSENT_UNKNOWN_DOCUMENT',
                        message: `Unknown consent document: ${docId}`,
                    })
                }
            }
        }
        const { status } = await getStatusForActor(adapter, input, now)
        const requestedScopes = new Set([...(input.scope ? [input.scope] : []), ...(input.scopes ?? [])])
        const requestedDocs = input.documents ? new Set(input.documents) : null
        const explicitTarget = requestedDocs !== null || requestedScopes.size > 0

        const missingDocuments: string[] = []
        for (const doc of status.documents) {
            if (!doc.applicable) continue
            if (requestedDocs !== null && !requestedDocs.has(doc.document)) continue
            if (requestedScopes.size > 0 && !doc.scopes.some((s) => requestedScopes.has(s))) continue
            if (!explicitTarget && !doc.required) continue
            const gateActive = input.includeGracePeriod ? doc.active : doc.enforced
            if (gateActive && !doc.accepted) {
                missingDocuments.push(doc.document)
            }
        }

        if (missingDocuments.length > 0) {
            throw new APIError('FORBIDDEN', {
                code: 'CONSENT_REQUIRED',
                message: `Consent required for: ${missingDocuments.join(', ')}`,
                missingDocuments,
            })
        }

        return status
    }

    async function listUserConsents(
        adapter: DBAdapter,
        query: {
            userId: string
            document?: string | undefined
            action?: ConsentAction | undefined
            limit?: number | undefined
            cursor?: string | undefined
        },
        serial: boolean,
    ): Promise<{
        records: ConsentRecord<ConsentFields<unknown>, string, string | null>[]
        hasMore: boolean
        nextCursor: string | null
    }> {
        if (query.document && !config.documentMap.has(query.document)) {
            throw new APIError('BAD_REQUEST', {
                code: 'CONSENT_UNKNOWN_DOCUMENT',
                message: `Unknown consent document: ${query.document}`,
            })
        }
        const limit = query.limit ?? 50
        const where: Where[] = [{ field: 'userId', value: query.userId }]
        if (query.document) where.push({ field: 'document', value: query.document })
        if (query.action) where.push({ field: 'action', value: query.action })

        const page = await pageKeysetDesc<StoredConsentRecord>(
            adapter,
            'consent',
            where,
            'createdAt',
            (row) => toDate(row.createdAt, 'consent createdAt'),
            limit,
            serial,
            query.cursor,
            'CONSENT_INVALID_CURSOR',
        )
        return {
            records: await Promise.all(page.rows.map((row) => presentConsentRecord(config.consentFields, row))),
            hasMore: page.hasMore,
            nextCursor: page.nextCursor,
        }
    }

    async function transferUserConsents(
        adapter: DBAdapter,
        logger: InternalLogger,
        input: {
            fromUserId: string
            toUserId: string
            headers: Headers
            documents?: readonly string[] | undefined
            serial?: boolean | undefined
        },
    ): Promise<{
        records: ConsentRecord<ConsentFields<unknown>, string, string | null>[] | null
        transferred: number
        output: 'ok' | 'failed'
        hooks: ConsentHookResult
    }> {
        const filterSet = input.documents ? new Set(input.documents) : null
        if (filterSet) {
            for (const docId of filterSet) {
                if (!config.documentMap.has(docId)) {
                    throw new APIError('BAD_REQUEST', {
                        code: 'CONSENT_UNKNOWN_DOCUMENT',
                        message: `Unknown consent document: ${docId}`,
                    })
                }
            }
        }
        if (input.fromUserId === input.toUserId) {
            return { records: [], transferred: 0, output: 'ok', hooks: { status: 'skipped', failed: [] } }
        }

        const serial = Boolean(input.serial)
        const sourceRows = (await loadUserConsentRows(adapter, input.fromUserId, serial)).filter(
            (row) => !filterSet || filterSet.has(row.document),
        )
        if (sourceRows.length === 0) {
            return { records: [], transferred: 0, output: 'ok', hooks: { status: 'skipped', failed: [] } }
        }

        const targetRows = await loadUserConsentRows(adapter, input.toUserId, serial)
        const targetSigs = new Set<string>()
        const targetMsByDoc = new Map<string, Set<number>>()
        const targetSigsByDocMs = new Map<string, string[]>()
        for (const row of targetRows) {
            const targetCreatedAt = toDate(row.createdAt, 'consent createdAt')
            const targetMs = targetCreatedAt.getTime()
            const sig = transferSignatureWithDate(row, targetCreatedAt)
            targetSigs.add(sig)
            let msSet = targetMsByDoc.get(row.document)
            if (!msSet) {
                msSet = new Set<number>()
                targetMsByDoc.set(row.document, msSet)
            }
            msSet.add(targetMs)
            const docMsKey = `${row.document}\u0000${targetMs}`
            const sigList = targetSigsByDocMs.get(docMsKey)
            if (sigList) sigList.push(sig)
            else targetSigsByDocMs.set(docMsKey, [sig])
        }

        // Collapse only consecutive identical events per document so non-consecutive same-ms toggles survive.
        const prevSourceRawSigByDoc = new Map<string, string>()
        const sourceGroupsByDoc = new Map<string, { rawMs: number; rows: StoredConsentRecord[] }[]>()
        for (const row of sourceRows) {
            const rawCreatedAt = toDate(row.createdAt, 'consent createdAt')
            const rawMs = rawCreatedAt.getTime()
            const rawSig = transferSignatureWithDate(row, rawCreatedAt)
            if (prevSourceRawSigByDoc.get(row.document) === rawSig) continue
            prevSourceRawSigByDoc.set(row.document, rawSig)

            let groups = sourceGroupsByDoc.get(row.document)
            if (!groups) {
                groups = []
                sourceGroupsByDoc.set(row.document, groups)
            }
            const lastGroup = groups.at(-1)
            if (lastGroup && lastGroup.rawMs === rawMs) lastGroup.rows.push(row)
            else groups.push({ rawMs, rows: [row] })
        }

        const toInsert: Record<string, unknown>[] = []
        const pushInsert = (row: StoredConsentRecord, createdAt: Date): void => {
            const customData: Record<string, unknown> = {}
            for (const [key] of Object.entries(config.consentFields)) {
                if (Object.hasOwn(row, key)) customData[key] = row[key]
            }
            toInsert.push({
                ...customData,
                userId: input.toUserId,
                document: row.document,
                version: row.version,
                action: row.action,
                variant: row.variant ?? null,
                revision: row.revision ?? null,
                createdAt,
            })
        }

        for (const [docId, groups] of sourceGroupsByDoc) {
            const docTargetMs = targetMsByDoc.get(docId)
            for (let groupIndex = 0; groupIndex < groups.length; groupIndex++) {
                const { rawMs, rows } = groups[groupIndex]!
                const nextGroupMs = groups[groupIndex + 1]?.rawMs ?? Infinity
                const targetAtRawMs = targetSigsByDocMs.get(`${docId}\u0000${rawMs}`) ?? []

                let prevTs: number | undefined
                let lastAction: ConsentAction | null = null
                let targetCursor = 0
                const bumpedPlan: { row: StoredConsentRecord; createdAt: Date }[] = []
                const rawDate = new Date(rawMs)

                for (const row of rows) {
                    const rawSig = transferSignatureWithDate(row, rawDate)
                    const bumpedMs = prevTs === undefined ? rawMs : prevTs + 1
                    const bumpedDate = new Date(bumpedMs)
                    const bumpedSig = transferSignatureWithDate(row, bumpedDate)

                    if (prevTs !== undefined && targetSigs.has(bumpedSig)) {
                        prevTs = bumpedMs
                        lastAction = row.action
                        continue
                    }
                    if (bumpedPlan.length === 0 && (prevTs === undefined || prevTs === rawMs)) {
                        const matchIdx = targetAtRawMs.indexOf(rawSig, targetCursor)
                        if (matchIdx !== -1) {
                            targetCursor = matchIdx + 1
                            prevTs = rawMs
                            lastAction = row.action
                            continue
                        }
                    }
                    if (lastAction === row.action && targetSigs.has(rawSig)) {
                        continue
                    }
                    prevTs = bumpedMs
                    lastAction = row.action
                    bumpedPlan.push({ row, createdAt: bumpedDate })
                }

                if (bumpedPlan.length === 0) continue

                const maxEndMs = rawMs + rows.length - 1
                let blocked = maxEndMs >= nextGroupMs
                if (!blocked && docTargetMs) {
                    for (const targetMs of docTargetMs) {
                        if (targetMs > rawMs && targetMs <= maxEndMs) {
                            blocked = true
                            break
                        }
                    }
                }
                if (!blocked) {
                    for (const planned of bumpedPlan) {
                        pushInsert(planned.row, planned.createdAt)
                    }
                    continue
                }

                const plannedRaw = new Set<string>()
                for (const row of rows) {
                    const rawSig = transferSignatureWithDate(row, rawDate)
                    if (targetSigs.has(rawSig) || plannedRaw.has(rawSig)) continue
                    plannedRaw.add(rawSig)
                    pushInsert(row, rawDate)
                }
            }
        }

        if (toInsert.length === 0) {
            return { records: [], transferred: 0, output: 'ok', hooks: { status: 'skipped', failed: [] } }
        }

        let context: unknown
        if (options.context !== undefined) {
            const toUser = await adapter.findOne<ConsentUser>({
                model: 'user',
                where: [{ field: 'id', value: input.toUserId }],
            })
            context = await resolveUserContext(options.context, {
                user: toUser ?? null,
                session: null,
                headers: input.headers,
            })
        }

        const inserted = await runWithTransaction(adapter, async () => {
            const tx = await getCurrentAdapter(adapter)
            const rows: StoredConsentRecord[] = []
            for (const data of toInsert) {
                rows.push(
                    await tx.create<Record<string, unknown>, StoredConsentRecord>({
                        model: 'consent',
                        data,
                    }),
                )
            }
            return rows
        })

        const { records, output } = await tryPresentConsentRecords(config.consentFields, inserted)
        const hooks = await runAfterHook(
            logger,
            options.hooks?.transfer?.after,
            {
                fromUserId: input.fromUserId,
                toUserId: input.toUserId,
                headers: input.headers,
                context,
                records,
                output,
            },
            'transfer',
            input.toUserId,
            'transfer.after',
            options.onHookError,
        )

        return { records, transferred: inserted.length, output, hooks }
    }

    return {
        resolveDocuments,
        getStatusForActor,
        acceptConsent,
        revokeConsent,
        assertConsentForActor,
        listUserConsents,
        transferUserConsents,
    }
}
