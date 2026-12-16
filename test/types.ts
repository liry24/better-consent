import type { BetterAuthPluginRegistry } from '@better-auth/core'
import { betterAuth } from 'better-auth'
import { createAuthClient } from 'better-auth/client'
import * as v from 'valibot'
import * as z from 'zod'

import { consentClient, hasConsent, isConsentExemptPath } from '../packages/better-consent/src/client'
import type { ConsentAcceptBody, ConsentHookStatus, ConsentStatus } from '../packages/better-consent/src/client'
import { consent, userReference } from '../packages/better-consent/src/index'

const auth = betterAuth({
    plugins: [
        consent({
            schema: userReference('set null'),
            releases: {
                enabled: true,
                fields: {
                    summary: { type: 'string', required: false },
                },
            },
            context: ({ headers }) => ({ country: headers.get('x-country') ?? 'JP' }),
            documents: {
                terms: {
                    version: '1.0.0',
                    path: '/terms',
                },
                marketing: {
                    version: '1.0.0',
                    required: false,
                    revocable: true,
                    when: (ctx) => ctx.country === 'JP',
                },
            },
            fields: {
                score: { type: 'number', validator: { input: z.string().transform(Number) } },
                note: { type: 'string', required: false, validate: v.pipe(v.string(), v.trim()) },
                secretIp: {
                    type: 'string',
                    input: false,
                    returned: false,
                    resolve: ({ headers }) => headers.get('x-ip') ?? '0.0.0.0',
                },
            },
        }),
    ],
})

const staticAuth = betterAuth({
    plugins: [
        consent({
            documents: {
                tos: { version: '1' },
            },
        }),
    ],
})

const client = createAuthClient({ plugins: [consentClient<typeof auth>()] })
const staticClient = createAuthClient({ plugins: [consentClient<typeof staticAuth>()] })
const defaultClient = createAuthClient({ plugins: [consentClient()] })

type RegistryCreator = BetterAuthPluginRegistry<unknown, unknown>['consent']['creator']
const registered: RegistryCreator = consent
void registered
void defaultClient

async function assertions() {
    const statusRes = await client.consent.status()
    if (statusRes.data) {
        const docs: ConsentStatus<'terms' | 'marketing'> = statusRes.data
        const ok: boolean = hasConsent(docs, 'terms')
        const exempt: boolean = isConsentExemptPath('/ja/terms', docs)
        void ok
        void exempt
        // @ts-expect-error Unknown document identifier is rejected.
        hasConsent(docs, 'unknown')
    }

    const acceptRes = await client.consent.accept({
        documents: [
            {
                document: 'terms',
                version: '1.0.0',
                fields: { score: '10', note: ' ok ' },
            },
        ],
    })
    if (acceptRes.data?.records?.[0]) {
        const rec = acceptRes.data.records[0]
        const score: number = rec.score
        const note: string | null = rec.note
        const uid: string | null = rec.userId
        const hookStatus: ConsentHookStatus = acceptRes.data.hooks.status
        void score
        void note
        void uid
        void hookStatus
        // @ts-expect-error score output is number, not string.
        const badScore: string = rec.score
        // @ts-expect-error returned: false field is omitted from record output.
        void rec.secretIp
        void badScore
    }

    const bodyRef: ConsentAcceptBody<
        'terms',
        { score: { type: 'number'; validator: { input: z.ZodPipe<z.ZodString, z.ZodTransform<number, string>> } } }
    > = {
        documents: [{ document: 'terms', version: '1.0.0', fields: { score: '5' } }],
    }
    void bodyRef

    // @ts-expect-error Zod input expects string, not number.
    await client.consent.accept({ documents: [{ document: 'terms', version: '1.0.0', fields: { score: 10 } }] })

    await client.consent.accept({
        // @ts-expect-error Valibot input expects string, not number.
        documents: [{ document: 'terms', version: '1.0.0', fields: { score: '1', note: 1 } }],
    })

    await client.consent.accept({
        // @ts-expect-error input: false managed field cannot be passed by client.
        documents: [{ document: 'terms', version: '1.0.0', fields: { score: '1', secretIp: 'spoof' } }],
    })

    // @ts-expect-error Unknown document is rejected.
    await client.consent.accept({ documents: [{ document: 'other', version: '1.0.0', fields: { score: '1' } }] })

    // @ts-expect-error Server-only endpoints are not exposed on client.
    await client.assertConsent({})
    // @ts-expect-error Server-only endpoints are not exposed on client.
    await client.publishConsentRelease({})

    await auth.api.assertConsent({ body: { documents: ['terms'], scope: 'core' } })
    await auth.api.publishConsentRelease({
        body: {
            document: 'terms',
            version: '2.0.0',
            effectiveAt: new Date(),
            fields: { summary: 'v2' },
        },
    })
    await auth.api.listConsentReleases({ body: { document: 'terms' } })

    await staticClient.consent.accept({ documents: [{ document: 'tos', version: '1' }] })
    // @ts-expect-error publishConsentRelease is absent when releases.enabled is not true.
    await staticAuth.api.publishConsentRelease({ body: { document: 'tos', version: '2', effectiveAt: new Date() } })
}
void assertions
