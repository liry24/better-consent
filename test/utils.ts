import { DatabaseSync } from 'node:sqlite'

import type { BetterAuthOptions, BetterAuthPlugin } from 'better-auth'
import { betterAuth } from 'better-auth'
import { getMigrations } from 'better-auth/db/migration'
import { testUtils } from 'better-auth/plugins'

import { consent } from '../packages/better-consent/src/index'
import type {
    ConsentFields,
    ConsentFieldsConstraint,
    ConsentOptions,
    ConsentReleasesOptions,
    ConsentSchemaOptions,
} from '../packages/better-consent/src/index'

export async function setupConsent<
    const TDoc extends string,
    TContext = undefined,
    const F extends ConsentFieldsConstraint = {},
    const RF extends ConsentFields = {},
    const TSchema extends ConsentSchemaOptions | undefined = undefined,
    const TReleases extends ConsentReleasesOptions<RF> | undefined = undefined,
>(
    options: ConsentOptions<TDoc, TContext, F, RF, TSchema, TReleases>,
    extra?: {
        filename?: string | undefined
        advanced?: BetterAuthOptions['advanced'] | undefined
        extraPlugins?: readonly BetterAuthPlugin[] | undefined
        pluginsBefore?: readonly BetterAuthPlugin[] | undefined
        emailAndPassword?: BetterAuthOptions['emailAndPassword'] | undefined
        session?: BetterAuthOptions['session'] | undefined
    },
) {
    const fixtures = testUtils()
    const database = new DatabaseSync(extra?.filename ?? ':memory:')
    database.exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;')
    const consentPlugin = consent(options)
    const auth = betterAuth({
        database,
        baseURL: 'http://localhost:3000',
        secret: 'test-consent-secret-at-least-thirty-two-characters',
        emailAndPassword: { enabled: true, ...extra?.emailAndPassword },
        ...(extra?.session ? { session: extra.session } : {}),
        advanced: { disableOriginCheck: false, disableCSRFCheck: false, ...extra?.advanced },
        plugins: [
            ...(extra?.pluginsBefore ?? []),
            consentPlugin,
            ...(extra?.extraPlugins ?? []),
            {
                ...fixtures,
                init: (context: Parameters<typeof fixtures.init>[0]) => {
                    const initialized = fixtures.init(context)
                    return { ...initialized, options: initialized.options ?? {} }
                },
            },
        ],
        logger: { disabled: true },
    })
    try {
        await auth.$context
        await (await getMigrations(auth.options)).runMigrations()
    } catch (error) {
        if (database.isOpen) database.close()
        throw error
    }

    async function createUserSession(name: string = crypto.randomUUID(), fields?: Record<string, unknown>) {
        const { test } = await auth.$context
        const saved = await test.saveUser(test.createUser({ name, email: `${name}@example.com`, ...fields }))
        const { headers, session } = await test.login({ userId: saved.id })
        headers.set('origin', 'http://localhost:3000')
        return { id: saved.id, user: saved, session, headers }
    }

    async function request(
        path: string,
        init?: { method?: string | undefined; body?: unknown; headers?: Headers | undefined },
    ) {
        const method = init?.method ?? (init?.body === undefined ? 'GET' : 'POST')
        const headers = new Headers(init?.headers)
        if (!headers.has('origin')) headers.set('origin', 'http://localhost:3000')
        if (init?.body !== undefined && !headers.has('content-type')) {
            headers.set('content-type', 'application/json')
        }
        return auth.handler(
            new Request(`http://localhost:3000/api/auth${path.startsWith('/') ? path : `/${path}`}`, {
                method,
                headers,
                ...(init?.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
            }),
        )
    }

    return {
        auth,
        database,
        createUserSession,
        request,
        close: () => {
            if (database.isOpen) database.close()
        },
    }
}
