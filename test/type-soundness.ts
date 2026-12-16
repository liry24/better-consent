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
            legacyAcceptedAt: ({ context, userId }) => {
                assertType<Equal<typeof context.isSeller, boolean>>()
                assertType<Equal<typeof userId, string>>()
                return null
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
                        assertType<Equal<typeof event.status, ConsentStatus<'terms' | 'euPrivacy' | 'sellerTerms'>>>()
                        const first = event.records[0]
                        if (first) {
                            assertType<Equal<typeof first.userId, string>>()
                            assertType<Equal<typeof first.locale, string>>()
                            assertType<Equal<typeof first.rating, number | null>>()
                            assertType<Equal<typeof first.ipAddress, string>>()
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
}
void soundnessChecks
