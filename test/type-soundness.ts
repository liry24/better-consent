import type { DBPrimitive } from '@better-auth/core/db'
import { betterAuth } from 'better-auth'
import { createAuthClient } from 'better-auth/client'
import * as v from 'valibot'
import * as z from 'zod'

import {
    consentClient,
    consentDateHeader as clientDateHeader,
    hasConsent,
    isConsentExemptPath,
} from '../packages/better-consent/src/client'
import type {
    ConsentAcceptBody,
    ConsentAcceptResult,
    ConsentDocumentStatus,
    ConsentFieldInput,
    ConsentFieldOutput,
    ConsentHookResult,
    ConsentRecord,
    ConsentRevokeResult,
    ConsentStatus,
} from '../packages/better-consent/src/client'
import {
    consent,
    consentDateHeader as serverDateHeader,
    isHardcodedSafelistPath,
    userReference,
    validatePluginOrder,
} from '../packages/better-consent/src/index'
import type { ConsentOptions, ConsentResolveContext, ConsentSession } from '../packages/better-consent/src/index'

type IsAny<T> = 0 extends 1 & T ? true : false
// oxlint-disable-next-line typescript/no-unnecessary-type-parameters -- Generic comparison verifies exact type equality without widening.
type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false
// oxlint-disable-next-line typescript/no-unnecessary-type-parameters -- Explicit compile-time assertion helper.
const assertType = <_T extends true>() => {}

void clientDateHeader
void serverDateHeader
void isHardcodedSafelistPath
void validatePluginOrder

const auth = betterAuth({
    plugins: [
        consent({
            schema: userReference('cascade'),
            context: ({ user, headers }) => ({
                country: typeof user?.country === 'string' ? user.country : (headers.get('x-country') ?? 'US'),
                isSeller: user?.role === 'seller',
            }),
            resolve: ({ context, documents }) => {
                assertType<Equal<IsAny<typeof context>, false>>()
                assertType<Equal<typeof context, { country: string; isSeller: boolean }>>()
                assertType<Equal<typeof documents, readonly ('terms' | 'euPrivacy' | 'sellerTerms')[]>>()
                return {
                    terms: { version: '2.0.0' },
                }
            },
            resolveCache: {
                ttlMs: 30_000,
                staleIfError: true,
                key: ({ context }) => {
                    assertType<Equal<typeof context.country, string>>()
                    return context.country
                },
            },
            legacyAcceptedAt: ({ context, userId, document }) => {
                assertType<Equal<typeof context.isSeller, boolean>>()
                assertType<Equal<typeof userId, string>>()
                assertType<Equal<typeof document, 'terms' | 'euPrivacy' | 'sellerTerms'>>()
                return document === 'terms' ? new Date('2026-01-01T00:00:00.000Z') : null
            },
            documents: {
                terms: {
                    version: '1.0.0',
                    path: '/terms',
                    scopes: ['core'],
                },
                euPrivacy: {
                    version: '1.0.0',
                    required: true,
                    revocable: true,
                    path: '/privacy',
                    when: (ctx) => {
                        assertType<Equal<typeof ctx.country, string>>()
                        return ctx.country === 'DE'
                    },
                },
                sellerTerms: {
                    version: '1.0.0',
                    required: false,
                    revocable: true,
                    allowLegacy: true,
                    scopes: ['seller'],
                    when: (ctx) => ctx.isSeller,
                },
            },
            fields: {
                locale: { type: 'string', validate: v.pipe(v.string(), v.trim()) },
                rating: { type: 'number', required: false, validator: { input: z.string().transform(Number) } },
                ipAddress: {
                    type: 'string',
                    input: false,
                    resolve: (ctx) => {
                        assertType<Equal<IsAny<typeof ctx>, false>>()
                        assertType<Equal<typeof ctx.context.country, string>>()
                        assertType<Equal<typeof ctx.session, ConsentSession>>()
                        return ctx.headers.get('x-ip') ?? '127.0.0.1'
                    },
                },
                internalTag: {
                    type: 'string',
                    input: false,
                    returned: false,
                    defaultValue: 'audit',
                },
                metadata: {
                    type: 'json',
                    required: false,
                },
            },
            hooks: {
                accept: {
                    before: (event) => {
                        assertType<Equal<IsAny<typeof event>, false>>()
                        assertType<Equal<typeof event.context.country, string>>()
                        assertType<Equal<(typeof event.items)[0]['document'], 'terms' | 'euPrivacy' | 'sellerTerms'>>()
                    },
                    after: (event) => {
                        assertType<Equal<IsAny<typeof event>, false>>()
                        assertType<Equal<typeof event.output, 'ok' | 'failed'>>()
                        assertType<Equal<null extends typeof event.records ? true : false, true>>()
                        assertType<Equal<typeof event.status, ConsentStatus<'terms' | 'euPrivacy' | 'sellerTerms'>>>()
                        const first = event.records?.[0]
                        if (first) {
                            assertType<Equal<typeof first.userId, string>>()
                            assertType<Equal<typeof first.locale, string>>()
                            assertType<Equal<typeof first.rating, number | null>>()
                            assertType<Equal<typeof first.ipAddress, string>>()
                        }
                    },
                },
                transfer: {
                    after: (event) => {
                        assertType<Equal<IsAny<typeof event>, false>>()
                        assertType<Equal<typeof event.output, 'ok' | 'failed'>>()
                        assertType<Equal<null extends typeof event.records ? true : false, true>>()
                        const first = event.records?.[0]
                        if (first) {
                            assertType<Equal<typeof first.userId, string>>()
                            assertType<Equal<typeof first.locale, string>>()
                        }
                    },
                },
            },
        }),
    ],
})

const client = createAuthClient({
    plugins: [consentClient<typeof auth>({ exemptPaths: ['/settings/*'], locales: ['ja', 'en'] })],
})

const readonlyAuth = {
    options: {
        plugins: [
            consent({
                documents: {
                    notice: { version: '1' },
                },
            }),
        ] as const,
    },
}
const readonlyClient = createAuthClient({ plugins: [consentClient<typeof readonlyAuth>()] })

async function soundnessChecks() {
    assertType<Equal<IsAny<typeof consent>, false>>()
    assertType<Equal<IsAny<typeof consentClient>, false>>()
    assertType<Equal<IsAny<typeof auth>, false>>()
    assertType<Equal<IsAny<typeof auth.api>, false>>()
    assertType<Equal<IsAny<typeof client.consent>, false>>()
    assertType<Equal<IsAny<typeof readonlyClient.consent>, false>>()

    const status = await client.consent.status()
    if (status.data) {
        assertType<Equal<typeof status.data.hasPendingConsent, boolean>>()
        assertType<Equal<typeof status.data.needsConsent, boolean>>()
        assertType<Equal<typeof status.data.pendingDocuments, ('terms' | 'euPrivacy' | 'sellerTerms')[]>>()
        assertType<
            Equal<typeof status.data.documents, ConsentDocumentStatus<'terms' | 'euPrivacy' | 'sellerTerms'>[]>
        >()
        assertType<
            Equal<
                typeof hasConsent<'terms' | 'euPrivacy' | 'sellerTerms'>,
                (
                    status: ConsentStatus<'terms' | 'euPrivacy' | 'sellerTerms'> | null | undefined,
                    documentId: 'terms' | 'euPrivacy' | 'sellerTerms',
                ) => boolean
            >
        >()
        hasConsent(status.data, 'euPrivacy')
        isConsentExemptPath('/ja/terms', status.data)
    }

    const statusAtom = client.$store.atoms.consentStatus
    assertType<Equal<IsAny<typeof statusAtom>, false>>()

    const accepted = await client.consent.accept({
        documents: [{ document: 'terms', version: '1.0.0', fields: { locale: 'ja', rating: '5' } }],
    })
    if (accepted.data) {
        assertType<Equal<typeof accepted.data.changed, boolean>>()
        assertType<Equal<typeof accepted.data.hooks, ConsentHookResult>>()
        const first = accepted.data.records?.[0]
        if (first) {
            assertType<Equal<typeof first.document, 'terms' | 'euPrivacy' | 'sellerTerms'>>()
            assertType<Equal<typeof first.locale, string>>()
            assertType<Equal<typeof first.rating, number | null>>()
            assertType<Equal<typeof first.ipAddress, string>>()
        }
    }

    const revoked = await client.consent.revoke({
        documents: [{ document: 'sellerTerms', fields: { locale: 'ja' } }],
    })
    if (revoked.data) {
        assertType<Equal<typeof revoked.data.output, 'ok' | 'failed'>>()
    }

    const listed = await auth.api.listUserConsents({ body: { userId: 'u1', document: 'terms' } })
    assertType<Equal<IsAny<typeof listed>, false>>()
    assertType<Equal<typeof listed.hasMore, boolean>>()

    const transferred = await auth.api.transferUserConsents({
        body: { fromUserId: 'anon', toUserId: 'u1', documents: ['terms'] },
    })
    assertType<Equal<IsAny<typeof transferred>, false>>()
    assertType<Equal<typeof transferred.transferred, number>>()
    assertType<Equal<typeof transferred.output, 'ok' | 'failed'>>()
    assertType<Equal<null extends typeof transferred.records ? true : false, true>>()

    const genericRecordCheck: ConsentRecord<{ tag: { type: 'string' } }, 'terms'> | null = null
    const genericAcceptCheck: ConsentAcceptResult<'terms'> | null = null
    const genericRevokeCheck: ConsentRevokeResult<'terms'> | null = null
    const genericBodyCheck: ConsentAcceptBody<'terms'> | null = null
    const resolveCtxCheck: ConsentResolveContext | null = null
    const optionsCheck: ConsentOptions | null = null
    void genericRecordCheck
    void genericAcceptCheck
    void genericRevokeCheck
    void genericBodyCheck
    void resolveCtxCheck
    void optionsCheck

    // resolveCache.key requirement when context is configured (#8)
    consent({
        documents: { terms: { version: '1' } },
        resolve: () => ({}),
        resolveCache: { ttlMs: 1000 },
    })
    consent({
        documents: { terms: { version: '1' } },
        context: () => ({ region: 'EU' }),
        resolve: () => ({}),
        // @ts-expect-error -- resolveCache.key is required whenever context is configured
        resolveCache: { ttlMs: 1000 },
    })
    consent({
        documents: { terms: { version: '1' } },
        context: () => ({ region: 'EU' }),
        resolve: () => ({}),
        resolveCache: { ttlMs: 1000, key: ({ context }) => context.region },
    })

    // releases.fields must reject resolve at compile time while preserving transform inference (#16)
    consent({
        documents: { terms: { version: '1' } },
        releases: {
            enabled: true,
            fields: {
                computed: {
                    type: 'string',
                    input: false,
                    // @ts-expect-error -- release fields do not support per-user resolve()
                    resolve: () => 'bad',
                },
            },
        },
    })
    const releaseFieldAuth = betterAuth({
        plugins: [
            consent({
                documents: { terms: { version: '1' } },
                releases: {
                    enabled: true,
                    fields: {
                        note: {
                            type: 'string',
                            transform: {
                                input: (val) => (typeof val === 'string' ? val : ''),
                                output: (val) => (typeof val === 'string' ? val.length : 0),
                            },
                        },
                    },
                },
            }),
        ],
    })
    const publishedRelease = await releaseFieldAuth.api.publishConsentRelease({
        body: {
            document: 'terms',
            version: '1.0',
            effectiveAt: new Date(),
            fields: { note: 'hello' },
        },
    })
    assertType<Equal<IsAny<typeof publishedRelease.release.note>, false>>()
    assertType<Equal<typeof publishedRelease.release.note, number>>()
    const listedReleases = await releaseFieldAuth.api.listConsentReleases({ body: {} })
    assertType<Equal<typeof listedReleases.hasMore, boolean>>()

    const disabledReleasesAuth = betterAuth({
        plugins: [
            consent({
                documents: { terms: { version: '1' } },
                releases: { enabled: false },
            }),
        ],
    })
    // @ts-expect-error -- publishConsentRelease endpoint must not be exposed when releases.enabled is false
    void disabledReleasesAuth.api.publishConsentRelease

    // Custom field input/output edge cases (#13)
    const inferredFieldAuth = betterAuth({
        plugins: [
            consent({
                documents: { notice: { version: '1' } },
                fields: {
                    recordedAt: { type: 'date', validate: z.iso.datetime() },
                    surface: { type: 'string', validate: z.string().default('banner') },
                    explicitUndefDefault: { type: 'string', defaultValue: undefined },
                    nullableTransform: {
                        type: 'string',
                        validate: z
                            .string()
                            .nullable()
                            .transform((val) => val ?? 'fallback'),
                    },
                    transformedCount: {
                        type: 'string',
                        transform: {
                            input: (value) => (typeof value === 'string' ? value : '0'),
                            output: (value) => (typeof value === 'string' ? value.length : 0),
                        },
                    },
                    outputOnlyCount: {
                        type: 'string',
                        transform: {
                            output: (value) => (typeof value === 'string' ? value.length : 0),
                        },
                    },
                },
            }),
        ],
    })
    type InferredFieldMap = {
        recordedAt: { type: 'date'; validate: z.ZodISODateTime }
        surface: { type: 'string'; validate: z.ZodDefault<z.ZodString> }
        explicitUndefDefault: { type: 'string'; defaultValue: undefined }
        nullableTransform: {
            type: 'string'
            validate: z.ZodPipe<z.ZodNullable<z.ZodString>, z.ZodTransform<string, string | null>>
        }
        transformedCount: {
            type: 'string'
            transform: { input: (value: DBPrimitive) => string; output: (value: DBPrimitive) => number }
        }
        outputOnlyCount: {
            type: 'string'
            transform: { output: (value: DBPrimitive) => number }
        }
    }
    type InferredInput = ConsentFieldInput<InferredFieldMap>
    type InferredOutput = ConsentFieldOutput<InferredFieldMap>
    const validFieldInput: InferredInput = {
        recordedAt: '2026-01-01T00:00:00.000Z',
        explicitUndefDefault: 'required',
        nullableTransform: null,
        transformedCount: 42,
        outputOnlyCount: 'hello',
    }
    assertType<Equal<InferredOutput['recordedAt'], Date>>()
    assertType<Equal<InferredOutput['surface'], string>>()
    assertType<Equal<InferredOutput['nullableTransform'], string>>()
    assertType<Equal<InferredOutput['transformedCount'], number>>()
    assertType<Equal<InferredOutput['outputOnlyCount'], number>>()
    assertType<Equal<InferredInput['transformedCount'], Exclude<DBPrimitive, null | undefined>>>()
    assertType<Equal<InferredInput['outputOnlyCount'], string>>()
    assertType<Equal<InferredInput['nullableTransform'], string | null>>()
    assertType<Equal<InferredInput['surface'], string | undefined>>()

    const inferredClient = createAuthClient({ plugins: [consentClient<typeof inferredFieldAuth>()] })
    const inferredRes = await inferredClient.consent.accept({
        documents: [
            {
                document: 'notice',
                version: '1',
                fields: {
                    recordedAt: '2026-01-01T00:00:00.000Z',
                    explicitUndefDefault: 'present',
                    nullableTransform: null,
                    transformedCount: 42,
                    outputOnlyCount: 'hello',
                },
            },
        ],
    })
    if (inferredRes.data?.records?.[0]) {
        const rec = inferredRes.data.records[0]
        assertType<Equal<typeof rec.recordedAt, Date>>()
        assertType<Equal<typeof rec.surface, string>>()
        assertType<Equal<typeof rec.nullableTransform, string>>()
        assertType<Equal<typeof rec.transformedCount, number>>()
        assertType<Equal<typeof rec.outputOnlyCount, number>>()
    }
    await inferredClient.consent.refetch({ query: { locale: 'ja' } })
    await inferredClient.consent.refetch({})
    await inferredClient.consent.refetch()
    void inferredClient.useConsentStatus.get().refetch({ query: { locale: 'ja' } })
    void validFieldInput

    // Standalone transform: { input, output } inference without contravariance or DecodedOutput override
    const standaloneTransformAuth = betterAuth({
        plugins: [
            consent({
                documents: { terms: { version: '1' } },
                releases: {
                    enabled: true,
                    fields: {
                        releaseCode: {
                            type: 'string',
                            transform: {
                                input: (value: number) => String(value),
                                output: (value: string) => Number(value),
                            },
                        },
                    },
                },
                fields: {
                    narrowInputOnly: {
                        type: 'string',
                        transform: {
                            input: (value: number) => String(value),
                        },
                    },
                    jsonStringOutput: {
                        type: 'json',
                        transform: {
                            output: (value: unknown) => JSON.stringify(value),
                        },
                    },
                    asyncDateOutput: {
                        type: 'date',
                        transform: {
                            output: async (value: unknown) => ({ raw: String(value) }),
                        },
                    },
                    optionalTransformed: {
                        type: 'string',
                        required: false,
                        transform: {
                            input: (value: { code: number }) => String(value.code),
                            output: (value: string) => Number(value),
                        },
                    },
                },
            }),
        ],
    })

    const standaloneClient = createAuthClient({ plugins: [consentClient<typeof standaloneTransformAuth>()] })
    const standaloneAcceptRes = await standaloneClient.consent.accept({
        documents: [
            {
                document: 'terms',
                version: '1',
                fields: {
                    narrowInputOnly: 123,
                    jsonStringOutput: { ok: true },
                    asyncDateOutput: new Date(),
                    optionalTransformed: { code: 7 },
                },
            },
        ],
    })
    if (standaloneAcceptRes.data?.records?.[0]) {
        const rec = standaloneAcceptRes.data.records[0]
        assertType<Equal<typeof rec.narrowInputOnly, string>>()
        assertType<Equal<typeof rec.jsonStringOutput, string>>()
        assertType<Equal<typeof rec.asyncDateOutput, { raw: string }>>()
        assertType<Equal<typeof rec.optionalTransformed, number | null>>()
    }

    void standaloneClient.consent.accept({
        documents: [
            {
                document: 'terms',
                version: '1',
                fields: {
                    // @ts-expect-error -- narrowed transform.input rejects mismatched string type
                    narrowInputOnly: 'wrong-type',
                    jsonStringOutput: { ok: true },
                    asyncDateOutput: new Date(),
                },
            },
        ],
    })

    const standaloneRelease = await standaloneTransformAuth.api.publishConsentRelease({
        body: {
            document: 'terms',
            version: '2',
            effectiveAt: new Date(),
            fields: {
                releaseCode: 404,
            },
        },
    })
    assertType<Equal<typeof standaloneRelease.release.releaseCode, number>>()

    void standaloneTransformAuth.api.publishConsentRelease({
        body: {
            document: 'terms',
            version: '2',
            effectiveAt: new Date(),
            // @ts-expect-error -- release field narrowed transform.input rejects mismatched string type
            fields: { releaseCode: 'bad' },
        },
    })
}
void soundnessChecks
