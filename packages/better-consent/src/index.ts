/* oxlint-disable typescript/no-unsafe-type-assertion -- Runtime schemas and shared service validate dynamic document fields while preserving generic inference on plugin endpoints. */
import type { BetterAuthPlugin } from 'better-auth'
import { APIError, createAuthEndpoint, getAuthoritativeSessionFromCtx, getSessionFromCtx } from 'better-auth/api'
import * as z from 'zod'

import { createEnforceHook, validatePluginOrder } from './enforce'
import { listConsentReleases, publishConsentRelease } from './releases'
import { buildConsentConfig } from './schema'
import { createConsentService } from './service'
import { createSignupIntegration } from './signup'
import type {
    AssertConsentBody,
    ConsentAcceptBody,
    ConsentAcceptResult,
    ConsentFields,
    ConsentFieldsConstraint,
    ConsentOptions,
    ConsentReleaseFields,
    ConsentRevokeBody,
    ConsentRevokeResult,
    ConsentRuntimeOptions,
    ConsentSchemaOptions,
    ConsentStatus,
    ConsentUser,
    ConsentUserIdType,
    GetUserConsentStatusBody,
    ListConsentReleasesBody,
    ListConsentReleasesResult,
    ListUserConsentsBody,
    ListUserConsentsResult,
    PublishConsentReleaseBody,
    PublishConsentReleaseResult,
    TransferUserConsentsBody,
    TransferUserConsentsResult,
} from './types'
import { consentDateHeader, encodeConsentResponse } from './wire'

export { isHardcodedSafelistPath, shouldEnforcePath, validatePluginOrder } from './enforce'
export { userReference } from './schema'
export { consentDateHeader } from './wire'
export type {
    AssertConsentBody,
    ConsentAcceptBody,
    ConsentAcceptItem,
    ConsentAcceptResult,
    ConsentAction,
    ConsentAfterHook,
    ConsentBaseFieldOverride,
    ConsentContextInput,
    ConsentDocumentConfig,
    ConsentDocumentConstraint,
    ConsentDocumentStatus,
    ConsentDocuments,
    ConsentDocumentsConstraint,
    ConsentEnforceOptions,
    ConsentField,
    ConsentFieldConstraint,
    ConsentFieldInput,
    ConsentFieldOutput,
    ConsentFields,
    ConsentFieldsConstraint,
    ConsentHookBeforeItem,
    ConsentHookErrorEvent,
    ConsentHookResult,
    ConsentHookStatus,
    ConsentHooks,
    ConsentJsonValue,
    ConsentKeyedResolveCacheOptions,
    ConsentLegacyAcceptedInput,
    ConsentLimits,
    ConsentMutationAfterContext,
    ConsentMutationBeforeContext,
    ConsentOptions,
    ConsentRecord,
    ConsentReleaseField,
    ConsentReleaseFields,
    ConsentReleaseRecord,
    ConsentReleasesOptions,
    ConsentResolveCacheOptions,
    ConsentResolveContext,
    ConsentResolvedDocumentOverride,
    ConsentResolvedDocuments,
    ConsentRevokeBody,
    ConsentRevokeItem,
    ConsentRevokeResult,
    ConsentSchemaOptions,
    ConsentSession,
    ConsentSessionData,
    ConsentSignupOptions,
    ConsentStatus,
    ConsentTransferContext,
    ConsentUpcomingRelease,
    ConsentUser,
    ConsentUserIdFieldOverride,
    ConsentUserIdType,
    GetUserConsentStatusBody,
    ListConsentReleasesBody,
    ListConsentReleasesResult,
    ListUserConsentsBody,
    ListUserConsentsResult,
    PublishConsentReleaseBody,
    PublishConsentReleaseResult,
    TransferUserConsentsBody,
    TransferUserConsentsResult,
    UserDeleteAction,
} from './types'

const identifier = z.string().min(1).max(256)
const versionSchema = z.string().min(1).max(128)
const variantSchema = z.string().min(1).max(64)
const revisionSchema = z.string().min(1).max(512)

function typed<T>(schema: z.ZodType) {
    return z.custom<T>((value) => schema.safeParse(value).success)
}

function respond<T extends object>(
    ctx: {
        request?: Request | undefined
        setHeader: (name: string, value: string) => void
        responseHeaders: Headers
    },
    result: T,
    options?: { isMutation?: boolean | undefined },
): T {
    if (!ctx.request) return result
    const encoded = encodeConsentResponse(result, options)
    if (!encoded.ok) {
        throw new APIError('INTERNAL_SERVER_ERROR', {
            code: 'CONSENT_TRANSPORT_LIMIT',
            message: encoded.message,
        })
    }
    ctx.setHeader(consentDateHeader, encoded.metadata)
    const exposed = ctx.responseHeaders.get('access-control-expose-headers')
    const items = exposed
        ? exposed
              .split(',')
              .map((header) => header.trim())
              .filter(Boolean)
        : []
    if (!items.some((header) => header.toLowerCase() === consentDateHeader)) {
        ctx.setHeader(
            'access-control-expose-headers',
            items.length ? `${items.join(', ')}, ${consentDateHeader}` : consentDateHeader,
        )
    }
    return encoded.output
}

const acceptBodySchema = z.strictObject({
    documents: z
        .array(
            z.strictObject({
                document: identifier,
                version: versionSchema,
                variant: variantSchema.nullable().optional(),
                revision: revisionSchema.nullable().optional(),
                fields: z.unknown().optional(),
            }),
        )
        .min(1),
})

const revokeBodySchema = z.strictObject({
    documents: z
        .array(
            z.strictObject({
                document: identifier,
                version: versionSchema.optional(),
                variant: variantSchema.nullable().optional(),
                revision: revisionSchema.nullable().optional(),
                fields: z.unknown().optional(),
            }),
        )
        .min(1),
})

const assertBodySchema = z
    .strictObject({
        session: z.unknown().optional(),
        userId: identifier.optional(),
        user: z.unknown().optional(),
        context: z.unknown().optional(),
        documents: z.array(identifier).optional(),
        scope: identifier.optional(),
        scopes: z.array(identifier).optional(),
        includeGracePeriod: z.boolean().optional(),
    })
    .optional()

const getUserStatusSchema = z.strictObject({
    userId: identifier,
    user: z.unknown().optional(),
    context: z.unknown().optional(),
    now: z.union([z.date(), z.iso.datetime()]).optional(),
})

const listUserConsentsSchema = z.strictObject({
    userId: identifier,
    document: identifier.optional(),
    action: z.enum(['accept', 'revoke']).optional(),
    limit: z.number().int().min(1).max(100).optional(),
    cursor: z.string().min(1).max(1024).optional(),
})

const transferUserConsentsSchema = z.strictObject({
    fromUserId: identifier,
    toUserId: identifier,
    documents: z.array(identifier).optional(),
})

const publishReleaseSchema = z.strictObject({
    document: identifier,
    version: versionSchema,
    revision: revisionSchema.nullable().optional(),
    revisions: z.record(variantSchema, revisionSchema).nullable().optional(),
    effectiveAt: z.union([z.date(), z.iso.datetime()]),
    enforceAt: z.union([z.date(), z.iso.datetime()]).nullable().optional(),
    fields: z.unknown().optional(),
})

const listReleasesSchema = z.strictObject({
    document: identifier.optional(),
    limit: z.number().int().min(1).max(100).optional(),
    cursor: z.string().min(1).max(1024).optional(),
})

function isSerialId(ctx: {
    context: {
        options?: { advanced?: { database?: { generateId?: unknown } | undefined } | undefined } | undefined
    }
}): boolean {
    return ctx.context.options?.advanced?.database?.generateId === 'serial'
}

export function consent<
    const TDoc extends string,
    TContext = undefined,
    const F extends ConsentFieldsConstraint = {},
    const RF extends ConsentReleaseFields = {},
    const TSchema extends ConsentSchemaOptions | undefined = undefined,
    const TReleasesEnabled extends boolean = false,
>(options: ConsentOptions<TDoc, TContext, F, RF, TSchema, TReleasesEnabled>) {
    type TUserId = ConsentUserIdType<TSchema>

    const runtimeOptions = options as unknown as ConsentRuntimeOptions
    const config = buildConsentConfig(runtimeOptions)
    const service = createConsentService(runtimeOptions, config)
    const enforceHook = createEnforceHook(options.enforce, service)
    const signupIntegration = createSignupIntegration(runtimeOptions, config, service, options.signup)
    const documentIdSet = new Set(config.documentMap.keys())

    const baseEndpoints = {
        getConsentStatus: createAuthEndpoint(
            '/consent/status',
            {
                method: 'GET',
                metadata: { noStore: true },
            },
            async (ctx) => {
                const session = await getSessionFromCtx(ctx)
                const headers = new Headers(ctx.headers)
                const { status } = await service.getStatusForActor(ctx.context.adapter, {
                    userId: session?.user?.id ?? null,
                    user: session?.user ?? null,
                    session: session ?? null,
                    headers,
                    serial: isSerialId(ctx),
                })
                return respond(ctx, status as ConsentStatus<TDoc>)
            },
        ),
        acceptConsent: createAuthEndpoint(
            '/consent/accept',
            {
                method: 'POST',
                metadata: { noStore: true },
                body: typed<ConsentAcceptBody<TDoc, F>>(acceptBodySchema),
            },
            async (ctx) => {
                const session = await getAuthoritativeSessionFromCtx(ctx)
                if (!session?.session?.userId || !session.user?.id) {
                    throw new APIError('UNAUTHORIZED', { code: 'UNAUTHORIZED', message: 'Unauthorized' })
                }
                const result = await service.acceptConsent(
                    ctx.context.adapter,
                    ctx.context.logger,
                    session,
                    new Headers(ctx.headers),
                    ctx.body,
                    new Date(),
                    isSerialId(ctx),
                )
                return respond(ctx, result as ConsentAcceptResult<TDoc, F, TUserId>, { isMutation: true })
            },
        ),
        revokeConsent: createAuthEndpoint(
            '/consent/revoke',
            {
                method: 'POST',
                metadata: { noStore: true },
                body: typed<ConsentRevokeBody<TDoc, F>>(revokeBodySchema),
            },
            async (ctx) => {
                const session = await getAuthoritativeSessionFromCtx(ctx)
                if (!session?.session?.userId || !session.user?.id) {
                    throw new APIError('UNAUTHORIZED', { code: 'UNAUTHORIZED', message: 'Unauthorized' })
                }
                const result = await service.revokeConsent(
                    ctx.context.adapter,
                    ctx.context.logger,
                    session,
                    new Headers(ctx.headers),
                    ctx.body,
                    new Date(),
                    isSerialId(ctx),
                )
                return respond(ctx, result as ConsentRevokeResult<TDoc, F, TUserId>, { isMutation: true })
            },
        ),
        assertConsent: createAuthEndpoint.serverOnly(
            {
                method: 'POST',
                body: typed<AssertConsentBody<TDoc, NoInfer<TContext>> | undefined>(assertBodySchema),
            },
            async (ctx): Promise<ConsentStatus<TDoc>> => {
                const body = ctx.body ?? {}
                const headers = new Headers(ctx.headers)
                let session = body.session ?? null
                if (!session && !body.userId && ctx.headers) {
                    session = await getSessionFromCtx(ctx)
                }
                const userId = body.userId ?? session?.user?.id
                if (!userId) {
                    throw new APIError('UNAUTHORIZED', { code: 'UNAUTHORIZED', message: 'Unauthorized' })
                }
                const hasExplicitContext = Object.hasOwn(body, 'context') && body.context !== undefined
                let user: ConsentUser | null = body.user ?? session?.user ?? null
                if (
                    !user &&
                    ((!hasExplicitContext && options.context !== undefined) || options.legacyAcceptedAt !== undefined)
                ) {
                    user = await ctx.context.adapter.findOne<ConsentUser>({
                        model: 'user',
                        where: [{ field: 'id', value: userId }],
                    })
                }
                const result = (await service.assertConsentForActor(ctx.context.adapter, {
                    userId,
                    user,
                    session,
                    headers,
                    context: body.context,
                    hasExplicitContext,
                    documents: body.documents,
                    scope: body.scope,
                    scopes: body.scopes,
                    includeGracePeriod: body.includeGracePeriod,
                    serial: isSerialId(ctx),
                })) as ConsentStatus<TDoc>
                return result
            },
        ),
        getUserConsentStatus: createAuthEndpoint.serverOnly(
            {
                method: 'POST',
                body: typed<GetUserConsentStatusBody<NoInfer<TContext>>>(getUserStatusSchema),
            },
            async (ctx): Promise<ConsentStatus<TDoc>> => {
                const body = ctx.body
                const headers = new Headers(ctx.headers)
                const hasExplicitContext = Object.hasOwn(body, 'context') && body.context !== undefined
                let user: ConsentUser | null = body.user ?? null
                if (
                    !user &&
                    ((!hasExplicitContext && options.context !== undefined) || options.legacyAcceptedAt !== undefined)
                ) {
                    user = await ctx.context.adapter.findOne<ConsentUser>({
                        model: 'user',
                        where: [{ field: 'id', value: body.userId }],
                    })
                }
                const now = body.now instanceof Date ? body.now : body.now ? new Date(body.now) : new Date()
                const { status } = await service.getStatusForActor(
                    ctx.context.adapter,
                    {
                        userId: body.userId,
                        user,
                        session: null,
                        headers,
                        context: body.context,
                        hasExplicitContext,
                        serial: isSerialId(ctx),
                    },
                    now,
                )
                const typedStatus = status as ConsentStatus<TDoc>
                return typedStatus
            },
        ),
        listUserConsents: createAuthEndpoint.serverOnly(
            {
                method: 'POST',
                body: typed<ListUserConsentsBody<TDoc>>(listUserConsentsSchema),
            },
            async (ctx) =>
                (await service.listUserConsents(
                    ctx.context.adapter,
                    ctx.body,
                    isSerialId(ctx),
                )) as ListUserConsentsResult<F, TDoc, TUserId>,
        ),
        transferUserConsents: createAuthEndpoint.serverOnly(
            {
                method: 'POST',
                body: typed<TransferUserConsentsBody<TDoc>>(transferUserConsentsSchema),
            },
            async (ctx) =>
                (await service.transferUserConsents(ctx.context.adapter, ctx.context.logger, {
                    fromUserId: ctx.body.fromUserId,
                    toUserId: ctx.body.toUserId,
                    headers: new Headers(ctx.headers),
                    documents: ctx.body.documents,
                    serial: isSerialId(ctx),
                })) as TransferUserConsentsResult<F, TDoc, TUserId>,
        ),
    }

    const releaseEndpoints = {
        publishConsentRelease: createAuthEndpoint.serverOnly(
            {
                method: 'POST',
                body: typed<PublishConsentReleaseBody<TDoc, RF>>(publishReleaseSchema),
            },
            async (ctx) =>
                (await publishConsentRelease(
                    ctx.context.adapter,
                    documentIdSet,
                    config.releaseFields,
                    ctx.body as PublishConsentReleaseBody<string, ConsentFields>,
                )) as PublishConsentReleaseResult<RF, TDoc>,
        ),
        listConsentReleases: createAuthEndpoint.serverOnly(
            {
                method: 'POST',
                body: typed<ListConsentReleasesBody<TDoc>>(listReleasesSchema),
            },
            async (ctx) =>
                (await listConsentReleases(
                    ctx.context.adapter,
                    config.releaseFields,
                    ctx.body,
                    isSerialId(ctx),
                )) as ListConsentReleasesResult<RF, TDoc>,
        ),
    }

    type Endpoints = typeof baseEndpoints & ([TReleasesEnabled] extends [true] ? typeof releaseEndpoints : {})

    const beforeHooks = [
        ...(enforceHook ? [enforceHook] : []),
        ...(signupIntegration.beforeHook ? [signupIntegration.beforeHook] : []),
    ]
    const afterHooks = signupIntegration.afterHook ? [signupIntegration.afterHook] : []

    return {
        id: 'consent' as const,
        options,
        schema: config.schema,
        ...(beforeHooks.length > 0 || afterHooks.length > 0
            ? {
                  hooks: {
                      ...(beforeHooks.length > 0 ? { before: beforeHooks } : {}),
                      ...(afterHooks.length > 0 ? { after: afterHooks } : {}),
                  },
              }
            : {}),
        init(authContext) {
            validatePluginOrder(authContext.options.plugins)
            if (!signupIntegration.createAfterDatabaseHook) return undefined
            const afterUserCreate = signupIntegration.createAfterDatabaseHook(authContext)
            return {
                options: {
                    databaseHooks: {
                        user: {
                            create: {
                                after: async (user) => {
                                    await afterUserCreate(user)
                                },
                            },
                        },
                    },
                },
            }
        },
        endpoints: (config.releasesEnabled ? { ...baseEndpoints, ...releaseEndpoints } : baseEndpoints) as Endpoints,
        $Infer: {} as {
            Status: ConsentStatus<TDoc>
            AcceptResult: ConsentAcceptResult<TDoc, F, TUserId>
            RevokeResult: ConsentRevokeResult<TDoc, F, TUserId>
        },
    } satisfies BetterAuthPlugin
}

declare module '@better-auth/core' {
    interface BetterAuthPluginRegistry<AuthOptions, Options> {
        consent: { creator: typeof consent }
    }
}
