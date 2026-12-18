import type { DBFieldAttribute } from '@better-auth/core/db'
import type { StandardSchemaV1 } from '@standard-schema/spec'

export type ConsentAction = 'accept' | 'revoke'
export type UserDeleteAction = 'cascade' | 'set null' | 'restrict' | 'no action'

export type ConsentJsonValue =
    | null
    | string
    | number
    | boolean
    | ConsentJsonValue[]
    | { [key: string]: ConsentJsonValue }

export type ConsentNativeValue<T extends DBFieldAttribute['type']> = T extends 'json'
    ? ConsentJsonValue[] | { [key: string]: ConsentJsonValue }
    : T extends 'string'
      ? string
      : T extends 'number'
        ? number
        : T extends 'boolean'
          ? boolean
          : T extends 'date'
            ? Date
            : T extends 'string[]'
              ? string[]
              : T extends 'number[]'
                ? number[]
                : T extends readonly (infer U extends string)[]
                  ? U
                  : never

export type ConsentUser = {
    id: string
    email?: string | undefined
    name?: string | undefined
    createdAt?: Date | undefined
    banned?: boolean | null | undefined
    banExpires?: Date | string | number | null | undefined
    [key: string]: unknown
}

export type ConsentSessionData = {
    id: string
    userId: string
    token?: string | undefined
    expiresAt?: Date | undefined
    impersonatedBy?: string | null | undefined
    [key: string]: unknown
}

export type ConsentSession = {
    user: ConsentUser
    session: ConsentSessionData
} | null

/**
 * Resolver context passed to custom field `resolve` functions.
 *
 * During simultaneous signup pre-validation (`hooks.before`), the user row does not exist yet, so `userId` is `''` and
 * `session` is `null`. After `createUser`, regular authenticated endpoints receive the persisted `userId` and active
 * `session`.
 */
export interface ConsentResolveContext<TContext = undefined, TDoc extends string = string> {
    document: TDoc
    version: string
    action: ConsentAction
    variant: string | null
    revision: string | null
    userId: string
    session: ConsentSession
    headers: Headers
    context: TContext
    changes: Readonly<Record<string, unknown>>
}

type BivariantTransformFn = {
    bivarianceHack(this: void, value: unknown): unknown
}['bivarianceHack']

export type ConsentFieldTransform = {
    input?: BivariantTransformFn | undefined
    output?: BivariantTransformFn | undefined
}

type ConsentFieldBase = Omit<DBFieldAttribute, 'transform'> & {
    transform?: ConsentFieldTransform | undefined
}

export type ConsentField<TContext = undefined> = ConsentFieldBase & {
    validate?: StandardSchemaV1 | undefined
    resolve?: ((context: ConsentResolveContext<TContext>) => unknown) | undefined
}

export type ConsentFieldConstraint = ConsentFieldBase & {
    validate?: StandardSchemaV1 | undefined
    resolve?: unknown
}

export type ConsentFieldsConstraint = Record<string, ConsentFieldConstraint>

type DecodedOutput<A extends ConsentFieldBase, R> = A extends { references: { field: 'id' } }
    ? R extends null | undefined
        ? R
        : string
    : A['type'] extends 'json' | 'string[]' | 'number[]'
      ? R extends string
          ? ConsentNativeValue<A['type']>
          : R
      : A['type'] extends 'date'
        ? R extends string
            ? R | Date
            : R
        : A['type'] extends 'boolean'
          ? R extends number
              ? R | boolean
              : R
          : R

type AdapterOutput<A extends ConsentFieldBase> = A extends {
    transform: { output: (...args: never[]) => infer R }
}
    ? Awaited<R>
    : DecodedOutput<A, ConsentNativeValue<A['type']>>

type ValidatedOutput<A extends ConsentFieldBase, V extends StandardSchemaV1> = A['type'] extends 'date'
    ? | Exclude<StandardSchemaV1.InferOutput<V>, string>
      | (Extract<StandardSchemaV1.InferOutput<V>, string> extends never ? never : Date)
    : StandardSchemaV1.InferOutput<V>

type TransformInputValue<A extends ConsentFieldBase> = A extends {
    transform: { input: (value: infer I) => unknown }
}
    ? Exclude<I, null | undefined>
    : ConsentNativeValue<A['type']>

type InputValue<A extends ConsentFieldBase> =
    | (A extends { validate: infer V extends StandardSchemaV1 }
          ? StandardSchemaV1.InferInput<V>
          : A extends { validator: { input: infer V extends StandardSchemaV1 } }
            ? StandardSchemaV1.InferInput<V>
            : TransformInputValue<A>)
    | (A['required'] extends false ? null : never)

type OutputValue<A extends ConsentFieldBase> = A extends { validator: { output: infer V extends StandardSchemaV1 } }
    ? StandardSchemaV1.InferOutput<V>
    : A extends { validate: infer V extends StandardSchemaV1 }
      ? A extends { transform: { input: unknown } } | { transform: { output: unknown } }
          ? AdapterOutput<A>
          : ValidatedOutput<A, V>
      : A extends { validator: { input: infer V extends StandardSchemaV1 } }
        ? A extends { transform: { input: unknown } } | { transform: { output: unknown } }
            ? AdapterOutput<A>
            : ValidatedOutput<A, V>
        : AdapterOutput<A>

type HasDefault<A> = A extends { defaultValue: infer D }
    ? [Exclude<D, undefined>] extends [never]
        ? false
        : true
    : false

type OptionalInputKey<A extends ConsentFieldBase> =
    HasDefault<A> extends true
        ? true
        : A['required'] extends false
          ? true
          : undefined extends InputValue<A>
            ? true
            : false

type ConcreteKey<K> = string extends K ? never : K

type RequiredInputKeys<F extends Record<string, ConsentFieldBase>> = {
    [K in keyof F]: ConcreteKey<K> extends never
        ? never
        : F[K]['input'] extends false
          ? never
          : OptionalInputKey<F[K]> extends true
            ? never
            : K
}[keyof F]

export type ConsentFieldInput<F extends Record<string, ConsentFieldBase>> = {
    [K in keyof F as K extends RequiredInputKeys<F> ? K : never]: Exclude<InputValue<F[K]>, undefined>
} & {
    [
        K in keyof F as ConcreteKey<K> extends never
            ? never
            : F[K]['input'] extends false
              ? never
              : K extends RequiredInputKeys<F>
                ? never
                : K
    ]?: InputValue<F[K]> | undefined
}

export type ConsentFieldOutput<F extends Record<string, ConsentFieldBase>> = {
    [
        K in keyof F as ConcreteKey<K> extends never ? never : F[K]['returned'] extends false ? never : K
    ]: F[K]['required'] extends false ? OutputValue<F[K]> | null : OutputValue<F[K]>
}

export type ConsentUserIdType<TSchema extends ConsentSchemaOptions | undefined> = TSchema extends {
    consent: { fields: { userId: { required: false } } }
}
    ? string | null
    : TSchema extends {
            consent: { fields: { userId: { references: { onDelete: 'set null' } } } }
        }
      ? string | null
      : string

export type ConsentRecord<
    F extends Record<string, ConsentFieldBase> = {},
    TDoc extends string = string,
    TUserId extends string | null = string,
> = {
    id: string
    userId: TUserId
    document: TDoc
    version: string
    action: ConsentAction
    variant: string | null
    revision: string | null
    createdAt: Date
} & ConsentFieldOutput<F>

export type StoredConsentRecord = {
    id: string
    userId: string | null
    document: string
    version: string
    action: ConsentAction
    variant: string | null
    revision: string | null
    createdAt: Date
} & Record<string, unknown>

export interface ConsentUpcomingRelease {
    version: string
    revision: string | null
    revisions: Readonly<Record<string, string>> | null
    effectiveAt: Date
    enforceAt: Date
}

export type ConsentReleaseRecord<RF extends Record<string, ConsentFieldBase> = {}, TDoc extends string = string> = {
    id: string
    document: TDoc
    version: string
    revision: string | null
    revisions: Readonly<Record<string, string>> | null
    effectiveAt: Date
    enforceAt: Date
    createdAt: Date
} & ConsentFieldOutput<RF>

export type StoredConsentReleaseRecord = {
    id: string
    document: string
    version: string
    revision: string | null
    revisions: Record<string, string> | null
    effectiveAt: Date
    enforceAt: Date | null
    createdAt: Date
} & Record<string, unknown>

export type ConsentFields<TContext = undefined> = Record<string, ConsentField<TContext>>

export type ConsentReleaseField = ConsentFieldBase & {
    validate?: StandardSchemaV1 | undefined
    resolve?: never
}

export type ConsentReleaseFields = Record<string, ConsentReleaseField>

export type ConsentDocumentConstraint = {
    version?: string | undefined
    required?: boolean | undefined
    revocable?: boolean | undefined
    allowLegacy?: boolean | undefined
    revision?: string | undefined
    revisions?: Readonly<Record<string, string>> | undefined
    effectiveAt?: Date | undefined
    enforceAt?: Date | undefined
    path?: string | undefined
    scopes?: readonly string[] | undefined
    when?: unknown
}

export type ConsentDocumentsConstraint = Record<string, ConsentDocumentConstraint>

export interface ConsentDocumentConfig<TContext = undefined> {
    version?: string | undefined
    required?: boolean | undefined
    revocable?: boolean | undefined
    /** Allow `legacyAcceptedAt` to mark an optional (`required: false`) document accepted before any explicit event. */
    allowLegacy?: boolean | undefined
    revision?: string | undefined
    revisions?: Readonly<Record<string, string>> | undefined
    effectiveAt?: Date | undefined
    enforceAt?: Date | undefined
    path?: string | undefined
    scopes?: readonly string[] | undefined
    when?: ((context: TContext) => boolean | Promise<boolean>) | undefined
}

export type ConsentDocuments<TContext = undefined> = Record<string, ConsentDocumentConfig<TContext>>

export interface ConsentResolvedDocumentOverride {
    version: string
    revision?: string | null | undefined
    revisions?: Readonly<Record<string, string>> | null | undefined
    effectiveAt?: Date | null | undefined
    enforceAt?: Date | null | undefined
    required?: boolean | undefined
    revocable?: boolean | undefined
    path?: string | null | undefined
    scopes?: readonly string[] | undefined
    upcoming?: ConsentUpcomingRelease | null | undefined
}

export type ConsentResolvedDocuments<TDoc extends string = string> = Partial<
    Record<TDoc, ConsentResolvedDocumentOverride>
>

export interface ConsentResolveCacheOptions<TContext = undefined> {
    ttlMs: number
    staleIfError?: boolean | undefined
    maxEntries?: number | undefined
    key?: ((input: { context: TContext; headers: Headers }) => string) | undefined
}

export interface ConsentKeyedResolveCacheOptions<TContext = undefined> extends ConsentResolveCacheOptions<TContext> {
    key: (input: { context: TContext; headers: Headers }) => string
}

export interface ConsentDocumentStatus<TDoc extends string = string> {
    document: TDoc
    version: string
    required: boolean
    revocable: boolean
    applicable: boolean
    active: boolean
    enforced: boolean
    accepted: boolean
    legacyAccepted: boolean
    acceptedVersion: string | null
    acceptedAt: Date | null
    revokedAt: Date | null
    lastAction: ConsentAction | null
    variant: string | null
    revision: string | null
    revisions: Readonly<Record<string, string>> | null
    acceptedRevision: string | null
    effectiveAt: Date | null
    enforceAt: Date | null
    path: string | null
    scopes: readonly string[]
    upcoming: ConsentUpcomingRelease | null
}

export interface ConsentStatus<TDoc extends string = string> {
    hasPendingConsent: boolean
    needsConsent: boolean
    pendingDocuments: TDoc[]
    enforcedDocuments: TDoc[]
    documents: ConsentDocumentStatus<TDoc>[]
}

export type ConsentHookStatus = 'completed' | 'skipped' | 'failed'
export type ConsentAfterHook = 'accept.after' | 'revoke.after' | 'transfer.after'

export interface ConsentHookResult {
    status: ConsentHookStatus
    failed: ConsentAfterHook[]
}

export type ConsentItemFieldsProp<F extends Record<string, ConsentFieldBase>> = [RequiredInputKeys<F>] extends [never]
    ? { fields?: ConsentFieldInput<F> | undefined }
    : { fields: ConsentFieldInput<F> }

export type ConsentAcceptItem<TDoc extends string = string, F extends Record<string, ConsentFieldBase> = {}> = {
    document: TDoc
    version: string
    variant?: string | null | undefined
    revision?: string | null | undefined
} & ConsentItemFieldsProp<F>

export type ConsentAcceptBody<TDoc extends string = string, F extends Record<string, ConsentFieldBase> = {}> = {
    documents: ConsentAcceptItem<TDoc, F>[]
}

export interface ConsentAcceptResult<
    TDoc extends string = string,
    F extends Record<string, ConsentFieldBase> = {},
    TUserId extends string | null = string,
> {
    records: ConsentRecord<F, TDoc, TUserId>[] | null
    changed: boolean
    output: 'ok' | 'failed'
    status: ConsentStatus<TDoc> | null
    hooks: ConsentHookResult
}

export type ConsentRevokeItem<TDoc extends string = string, F extends Record<string, ConsentFieldBase> = {}> = {
    document: TDoc
    version?: string | undefined
    variant?: string | null | undefined
    revision?: string | null | undefined
} & ConsentItemFieldsProp<F>

export type ConsentRevokeBody<TDoc extends string = string, F extends Record<string, ConsentFieldBase> = {}> = {
    documents: ConsentRevokeItem<TDoc, F>[]
}

export interface ConsentRevokeResult<
    TDoc extends string = string,
    F extends Record<string, ConsentFieldBase> = {},
    TUserId extends string | null = string,
> {
    records: ConsentRecord<F, TDoc, TUserId>[] | null
    changed: boolean
    output: 'ok' | 'failed'
    status: ConsentStatus<TDoc> | null
    hooks: ConsentHookResult
}

export interface ConsentEnforceOptions {
    enabled?: boolean | undefined
    paths?: readonly (string | RegExp)[] | undefined
    excludePaths?: readonly (string | RegExp)[] | undefined
    /** Bypass Better Auth cookieCache in enforce middleware so user jurisdiction updates take effect immediately. */
    authoritativeSession?: boolean | undefined
}

/** Options for simultaneous consent capture during Better Auth signup endpoints. */
export interface ConsentSignupOptions {
    /**
     * `'off'` disables signup capture; `'accept'` validates and persists provided consent items; `'require'` also
     * rejects signups missing any active required applicable document.
     *
     * Note: Because `hooks.before` validates before the user record is inserted, `context`, field `resolve`, and
     * `hooks.accept.before` run with `user: null`, `userId: ''`, and `session: null`. Once `databaseHooks.user.create.after`
     * commits the consent rows, `legacyAcceptedAt` and `hooks.accept.after` run with the created `user` (`session: null`).
     */
    mode?: 'off' | 'accept' | 'require' | undefined
    paths?: readonly string[] | undefined
    field?: string | undefined
}

export interface ConsentReleasesOptions<RF extends ConsentReleaseFields = {}, TEnabled extends boolean = boolean> {
    enabled: TEnabled
    fields?: (RF & { [K in keyof NoInfer<RF>]: ConsentReleaseField }) | undefined
}

export interface ConsentBaseFieldOverride {
    fieldName?: string | undefined
}

export interface ConsentUserIdFieldOverride {
    fieldName?: string | undefined
    required?: boolean | undefined
    references?:
        | {
              model: 'user'
              field: 'id'
              onDelete?: UserDeleteAction | undefined
          }
        | undefined
}

export interface ConsentSchemaOptions {
    consent?:
        | {
              modelName?: string | undefined
              fields?:
                  | (Partial<
                        Record<
                            'document' | 'version' | 'action' | 'variant' | 'revision' | 'createdAt',
                            ConsentBaseFieldOverride
                        >
                    > & {
                        userId?: ConsentUserIdFieldOverride | undefined
                    })
                  | undefined
          }
        | undefined
    consentRelease?:
        | {
              modelName?: string | undefined
              fields?:
                  | Partial<
                        Record<
                            | 'document'
                            | 'version'
                            | 'revision'
                            | 'revisions'
                            | 'effectiveAt'
                            | 'enforceAt'
                            | 'createdAt',
                            ConsentBaseFieldOverride
                        >
                    >
                  | undefined
          }
        | undefined
}

/** Input passed to `options.context(...)`. During signup pre-validation (`hooks.before`), `user` and `session` are `null`. */
export interface ConsentContextInput {
    user: ConsentUser | null
    session: ConsentSession
    headers: Headers
    body?: Readonly<Record<string, unknown>> | undefined
}

export interface ConsentLegacyAcceptedInput<TContext = undefined, TDoc extends string = string> {
    userId: string
    user: ConsentUser | null
    session: ConsentSession
    context: TContext
    headers: Headers
    document: TDoc
}

export interface ConsentHookBeforeItem<TDoc extends string = string> {
    document: TDoc
    version: string
    action: ConsentAction
    variant: string | null
    revision: string | null
    fields: Readonly<Record<string, unknown>>
}

/**
 * Payload passed to `hooks.accept.before` and `hooks.revoke.before`. During simultaneous signup (`hooks.before`), the
 * user row does not exist yet, so `userId` is `''` and `session` is `null`.
 */
export interface ConsentMutationBeforeContext<TDoc extends string = string, TContext = undefined> {
    operation: ConsentAction
    userId: string
    session: ConsentSession
    headers: Headers
    context: TContext
    items: readonly ConsentHookBeforeItem<TDoc>[]
}

/**
 * Payload passed to `hooks.accept.after` and `hooks.revoke.after`. For simultaneous signup completions, `userId` is the
 * newly created user's ID and `session` is `null` (because signup may complete before a session is issued).
 */
export interface ConsentMutationAfterContext<
    TDoc extends string = string,
    TContext = undefined,
    F extends Record<string, ConsentFieldBase> = {},
    TUserId extends string | null = string,
> {
    operation: ConsentAction
    userId: string
    session: ConsentSession
    headers: Headers
    context: TContext
    records: readonly ConsentRecord<F, TDoc, TUserId>[] | null
    output: 'ok' | 'failed'
    status: ConsentStatus<TDoc>
}

export interface ConsentTransferContext<
    TContext = undefined,
    F extends Record<string, ConsentFieldBase> = {},
    TDoc extends string = string,
    TUserId extends string | null = string,
> {
    fromUserId: string
    toUserId: string
    headers: Headers
    context: TContext
    records: readonly ConsentRecord<F, TDoc, TUserId>[] | null
    output: 'ok' | 'failed'
}

export interface ConsentHooks<
    TDoc extends string = string,
    TContext = undefined,
    F extends Record<string, ConsentFieldBase> = {},
    TUserId extends string | null = string,
> {
    accept?:
        | {
              before?: ((event: ConsentMutationBeforeContext<TDoc, TContext>) => void | Promise<void>) | undefined
              after?:
                  | ((event: ConsentMutationAfterContext<TDoc, TContext, F, TUserId>) => void | Promise<void>)
                  | undefined
          }
        | undefined
    revoke?:
        | {
              before?: ((event: ConsentMutationBeforeContext<TDoc, TContext>) => void | Promise<void>) | undefined
              after?:
                  | ((event: ConsentMutationAfterContext<TDoc, TContext, F, TUserId>) => void | Promise<void>)
                  | undefined
          }
        | undefined
    transfer?:
        | {
              after?: ((event: ConsentTransferContext<TContext, F, TDoc, TUserId>) => void | Promise<void>) | undefined
          }
        | undefined
}

export interface ConsentHookErrorEvent {
    operation: ConsentAction | 'transfer'
    userId: string
    hook: ConsentAfterHook
    error: unknown
}

export interface ConsentLimits {
    maxBytes?: number | undefined
    maxBatch?: number | undefined
}

export type ConsentOptions<
    TDoc extends string = string,
    TContext = undefined,
    F extends ConsentFieldsConstraint = {},
    RF extends ConsentReleaseFields = {},
    TSchema extends ConsentSchemaOptions | undefined = undefined,
    TReleasesEnabled extends boolean = boolean,
> = {
    documents: Record<TDoc, ConsentDocumentConfig<NoInfer<TContext>>>
    context?: ((input: ConsentContextInput) => TContext | Promise<TContext>) | undefined
    fields?: (F & { [K in keyof NoInfer<F>]: ConsentField<NoInfer<TContext>> }) | undefined
    releases?: ConsentReleasesOptions<RF, TReleasesEnabled> | undefined
    resolve?:
        | ((input: {
              context: NoInfer<TContext>
              headers: Headers
              documents: readonly NoInfer<TDoc>[]
          }) => ConsentResolvedDocuments<NoInfer<TDoc>> | Promise<ConsentResolvedDocuments<NoInfer<TDoc>>>)
        | undefined
    resolveCache?:
        | ([TContext] extends [undefined]
              ? ConsentResolveCacheOptions<NoInfer<TContext>>
              : ConsentKeyedResolveCacheOptions<NoInfer<TContext>>)
        | undefined
    legacyAcceptedAt?:
        | Date
        | ((
              input: ConsentLegacyAcceptedInput<NoInfer<TContext>, NoInfer<TDoc>>,
          ) => Date | null | undefined | Promise<Date | null | undefined>)
        | undefined
    enforce?: ConsentEnforceOptions | undefined
    signup?: ConsentSignupOptions | undefined
    allowImpersonation?: boolean | undefined
    schema?: TSchema | undefined
    limits?: ConsentLimits | undefined
    hooks?: ConsentHooks<NoInfer<TDoc>, NoInfer<TContext>, NoInfer<F>, ConsentUserIdType<TSchema>> | undefined
    onHookError?: ((event: ConsentHookErrorEvent) => void | Promise<void>) | undefined
}

export interface NormalizedConsentDocument<TContext = undefined> {
    id: string
    version: string | null
    required: boolean
    revocable: boolean
    explicitRevocable?: boolean | undefined
    allowLegacy?: boolean | undefined
    revision: string | null
    revisions: Readonly<Record<string, string>> | null
    effectiveAt: Date | null
    enforceAt: Date | null
    path: string | null
    scopes: readonly string[]
    when: ((context: TContext) => boolean | Promise<boolean>) | undefined
}

export interface ConsentNormalizedReleasesMap {
    totalRows: number
    active: {
        version: string
        revision: string | null
        revisions: Readonly<Record<string, string>> | null
        effectiveAt: Date
        enforceAt: Date
    } | null
    upcoming: ConsentUpcomingRelease | null
}

export interface EvaluatedDocumentState {
    id: string
    version: string
    required: boolean
    revocable: boolean
    allowLegacy?: boolean | undefined
    applicable: boolean
    revision: string | null
    revisions: Readonly<Record<string, string>> | null
    effectiveAt: Date | null
    enforceAt: Date | null
    path: string | null
    scopes: readonly string[]
    upcoming: ConsentUpcomingRelease | null
}

export type AssertConsentBody<TDoc extends string = string, TContext = undefined> = {
    session?: ConsentSession | undefined
    userId?: string | undefined
    user?: ConsentUser | undefined
    context?: TContext | undefined
    documents?: readonly TDoc[] | undefined
    scope?: string | undefined
    scopes?: readonly string[] | undefined
    includeGracePeriod?: boolean | undefined
}

export type GetUserConsentStatusBody<TContext = undefined> = {
    userId: string
    user?: ConsentUser | undefined
    context?: TContext | undefined
    now?: Date | undefined
}

export type ListUserConsentsBody<TDoc extends string = string> = {
    userId: string
    document?: TDoc | undefined
    action?: ConsentAction | undefined
    limit?: number | undefined
    cursor?: string | undefined
}

export interface ListUserConsentsResult<
    F extends Record<string, ConsentFieldBase> = {},
    TDoc extends string = string,
    TUserId extends string | null = string,
> {
    records: ConsentRecord<F, TDoc, TUserId>[]
    hasMore: boolean
    nextCursor: string | null
}

export type TransferUserConsentsBody<TDoc extends string = string> = {
    fromUserId: string
    toUserId: string
    documents?: readonly TDoc[] | undefined
}

export interface TransferUserConsentsResult<
    F extends Record<string, ConsentFieldBase> = {},
    TDoc extends string = string,
    TUserId extends string | null = string,
> {
    records: ConsentRecord<F, TDoc, TUserId>[] | null
    transferred: number
    output: 'ok' | 'failed'
    hooks: ConsentHookResult
}

export type PublishConsentReleaseBody<
    TDoc extends string = string,
    RF extends Record<string, ConsentFieldBase> = {},
> = {
    document: TDoc
    version: string
    revision?: string | null | undefined
    revisions?: Readonly<Record<string, string>> | null | undefined
    effectiveAt: Date | string
    enforceAt?: Date | string | null | undefined
} & ConsentItemFieldsProp<RF>

export interface PublishConsentReleaseResult<
    RF extends Record<string, ConsentFieldBase> = {},
    TDoc extends string = string,
> {
    release: ConsentReleaseRecord<RF, TDoc>
    created: boolean
    updated: boolean
}

export type ListConsentReleasesBody<TDoc extends string = string> = {
    document?: TDoc | undefined
    limit?: number | undefined
    cursor?: string | undefined
}

export interface ListConsentReleasesResult<
    RF extends Record<string, ConsentFieldBase> = {},
    TDoc extends string = string,
> {
    releases: ConsentReleaseRecord<RF, TDoc>[]
    hasMore: boolean
    nextCursor: string | null
}

export type ConsentRuntimeOptions = Omit<
    ConsentOptions<string, unknown, ConsentFields<unknown>, ConsentReleaseFields, ConsentSchemaOptions | undefined>,
    'hooks' | 'resolveCache'
> & {
    hooks?: ConsentHooks<string, unknown, ConsentFields<unknown>, string | null> | undefined
    resolveCache?: ConsentResolveCacheOptions<unknown> | undefined
}
