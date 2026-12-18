import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFile, mkdtemp, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { expect, it } from 'vitest'

const root = fileURLToPath(new URL('../../', import.meta.url))

function run(program: string, args: string[], cwd: string, env: NodeJS.ProcessEnv = process.env): string {
    if (process.platform === 'win32' && program === 'npm') {
        return run(
            process.execPath,
            [join(dirname(process.execPath), 'node_modules/npm/bin/npm-cli.js'), ...args],
            cwd,
            env,
        )
    }
    if (program === 'pnpm') {
        return run('npm', ['exec', '--yes', '--package=pnpm@10.25.0', '--', 'pnpm', ...args], cwd, env)
    }
    try {
        return execFileSync(program, args, { cwd, env, encoding: 'utf8', stdio: 'pipe', timeout: 240_000 })
    } catch (error) {
        if (error instanceof Error && 'stdout' in error) {
            const stderr = 'stderr' in error && typeof error.stderr === 'string' ? error.stderr : ''
            throw new Error(`${error.message}\n${String(error.stdout)}\n${stderr}`, {
                cause: error,
            })
        }
        throw error
    }
}

it('verifies one exact MIT-licensed tarball across auth, CLI, types and browser consumers under bun/npm/pnpm', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'consent-consumer-'))
    try {
        let tarball = process.env.CONSENT_TARBALL
        if (!tarball) {
            run('bun', ['run', 'build'], root)
            const pack = join(directory, 'pack')
            await mkdir(pack)
            run('bun', ['pm', 'pack', '--destination', pack, '--ignore-scripts'], join(root, 'packages/better-consent'))
            const archives = (await readdir(pack)).filter((name) => name.endsWith('.tgz'))
            assert.equal(archives.length, 1)
            tarball = join(pack, archives[0]!)
        }

        const hash = () => readFile(tarball).then((bytes) => createHash('sha256').update(bytes).digest('hex'))
        const before = await hash()
        const entries = run('tar', ['-tzf', tarball], directory).trim().split(/\r?\n/u)
        expect(
            entries.every((entry) => /^package\/(?:dist(?:\/.*)?|package.json|README.md|LICENSE)$/u.test(entry)),
        ).toBe(true)
        expect(entries).toContain('package/LICENSE')
        expect(entries).toContain('package/README.md')
        expect(entries.some((entry) => entry.endsWith('.map'))).toBe(false)
        for (const entry of entries.filter((name) => /\.(?:m?js|d\.m?ts)$/u.test(name))) {
            expect(run('tar', ['-xOf', tarball, entry], directory)).not.toMatch(/sourceMappingURL|declarationMap/u)
        }
        expect(run('tar', ['-xOf', tarball, 'package/LICENSE'], directory)).toBe(
            await readFile(join(root, 'LICENSE'), 'utf8'),
        )
        const packedManifest = JSON.parse(run('tar', ['-xOf', tarball, 'package/package.json'], directory)) as {
            name: string
            version: string
            license: string
        }
        expect(packedManifest.license).toBe('MIT')
        expect(packedManifest.name).toBe('better-consent')

        const archiveName = `better-consent-${before}.tgz`
        const managers = process.env.CONSENT_PACKAGE_MANAGER
            ? [process.env.CONSENT_PACKAGE_MANAGER]
            : ['bun', 'npm', 'pnpm']
        const versions = process.env.CONSENT_BETTER_AUTH_VERSION
            ? [process.env.CONSENT_BETTER_AUTH_VERSION]
            : ['1.7.29', '^1.7.29']

        for (const { manager, version } of managers.flatMap((packageManager) =>
            versions.map((authVersion) => ({ manager: packageManager, version: authVersion })),
        )) {
            assert(['bun', 'npm', 'pnpm'].includes(manager))
            const consumer = join(directory, `${manager}-${encodeURIComponent(version)}`)
            await mkdir(consumer)
            await copyFile(tarball, join(consumer, archiveName))
            await writeFile(
                join(consumer, 'package.json'),
                JSON.stringify({
                    name: 'consent-consumer',
                    private: true,
                    type: 'module',
                    dependencies: {
                        'better-consent': `file:./${archiveName}`,
                        'better-auth': version,
                        '@better-auth/core': version,
                        zod: '^4.6.7',
                        valibot: '^1.6.0',
                    },
                    devDependencies: {
                        typescript: '^7.0.2',
                        '@types/node': '^26.6.12',
                        auth: version,
                    },
                }),
            )

            run(
                manager,
                [
                    'install',
                    '--ignore-scripts',
                    ...(manager === 'pnpm' ? ['--store-dir', join(consumer, '.pnpm-store')] : []),
                ],
                consumer,
                {
                    ...process.env,
                    BUN_INSTALL_CACHE_DIR: join(consumer, '.bun-cache'),
                    npm_config_cache: join(consumer, '.npm-cache'),
                    npm_config_engine_strict: 'true',
                },
            )

            const installed = join(consumer, 'node_modules/better-consent')
            expect(JSON.parse(await readFile(join(installed, 'package.json'), 'utf8'))).toMatchObject({
                name: packedManifest.name,
                version: packedManifest.version,
            })
            const installedAuth = JSON.parse(
                await readFile(join(consumer, 'node_modules/better-auth/package.json'), 'utf8'),
            ) as { version: string }
            const installedCore = JSON.parse(
                await readFile(join(consumer, 'node_modules/@better-auth/core/package.json'), 'utf8'),
            ) as { version: string }
            expect(installedAuth.version).toBe(installedCore.version)
            expect(version === '1.7.29' ? installedAuth.version : installedCore.version).toBe(
                version === '1.7.29' ? '1.7.29' : installedAuth.version,
            )

            for (const entry of entries.filter((name) => name.startsWith('package/dist/') && !name.endsWith('/'))) {
                expect(await readFile(join(installed, entry.slice('package/'.length)), 'utf8')).toBe(
                    run('tar', ['-xOf', tarball, entry], directory),
                )
            }
            expect(
                createHash('sha256')
                    .update(await readFile(join(consumer, archiveName)))
                    .digest('hex'),
            ).toBe(before)

            await writeFile(
                join(consumer, 'tsconfig.json'),
                JSON.stringify({
                    compilerOptions: {
                        module: 'NodeNext',
                        moduleResolution: 'NodeNext',
                        target: 'ES2023',
                        types: ['node'],
                        strict: true,
                        exactOptionalPropertyTypes: true,
                        noUncheckedIndexedAccess: true,
                        skipLibCheck: true,
                        noEmit: true,
                        allowImportingTsExtensions: true,
                    },
                    include: ['consumer.ts', 'client.ts', 'client-only.ts', 'type-soundness.ts', 'transport.ts'],
                }),
            )

            await writeFile(
                join(consumer, 'consumer.ts'),
                `import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { betterAuth } from 'better-auth'
import { createAuthClient } from 'better-auth/client'
import { getMigrations } from 'better-auth/db/migration'
import { testUtils } from 'better-auth/plugins'
import {
  consent,
  consentDateHeader,
  isHardcodedSafelistPath,
  userReference,
  validatePluginOrder,
  type ConsentContextInput,
  type ConsentHookResult,
} from 'better-consent'
import { consentClient, consentDateHeader as clientDateHeader, hasConsent, isConsentExemptPath } from 'better-consent/client'
import * as v from 'valibot'
import * as z from 'zod'
import { verifyConsentTransport } from './transport.ts'

assert.equal(consentDateHeader, 'x-better-consent-dates')
assert.equal(clientDateHeader, consentDateHeader)
assert.equal(isHardcodedSafelistPath('/consent/status'), true)
assert.equal(typeof validatePluginOrder, 'function')

const database = new DatabaseSync(':memory:')
database.exec('PRAGMA foreign_keys = ON;')
const fixtures = testUtils()

export const plugin = consent({
  schema: userReference('set null'),
  releases: { enabled: true },
  signup: { mode: 'require' },
  enforce: { enabled: true },
  context: ({ headers }: ConsentContextInput) => ({
    region: headers.get('x-region') ?? 'US',
  }),
  documents: {
    terms: { version: '1.0.0', path: '/terms', scopes: ['core'] },
    marketing: { version: '1.0.0', required: false, revocable: true, scopes: ['comms'] },
  },
  fields: {
    source: { type: 'string', validate: z.enum(['signup', 'settings']) },
    note: { type: 'string', required: false, validate: v.pipe(v.string(), v.trim()) },
    resolvedRegion: {
      type: 'string',
      input: false,
      resolve: ({ context }) => context.region,
    },
  },
})

export const auth = betterAuth({
  database,
  baseURL: 'http://localhost:3000',
  secret: 'packed-consent-secret-more-than-thirty-two-characters',
  emailAndPassword: { enabled: true },
  advanced: { disableOriginCheck: false, disableCSRFCheck: false },
  logger: { disabled: true },
  plugins: [
    plugin,
    {
      ...fixtures,
      init: (ctx) => {
        const initialized = fixtures.init(ctx)
        return { ...initialized, options: initialized.options ?? {} }
      },
    },
  ],
})

await auth.$context
await (await getMigrations(auth.options)).runMigrations()

await auth.api.publishConsentRelease({
  body: {
    document: 'terms',
    version: '1.0.0',
    effectiveAt: new Date(Date.now() - 10_000),
  },
})

const { test } = await auth.$context
const alice = await test.saveUser(test.createUser({ name: 'Alice', email: 'alice@example.com' }))
const { headers } = await test.login({ userId: alice.id })
const cookie = headers.get('cookie') ?? ''

const client = createAuthClient({
  baseURL: 'http://localhost:3000',
  plugins: [consentClient<typeof auth>({ exemptPaths: ['/settings/*'] })],
  fetchOptions: {
    customFetchImpl: (input, init) => {
      const req = new Request(input, init)
      req.headers.set('origin', 'http://localhost:3000')
      req.headers.set('x-region', 'JP')
      if (cookie) req.headers.set('cookie', cookie)
      return auth.handler(req)
    },
  },
})

const accepted = await client.consent.accept({
  documents: [
    { document: 'terms', version: '1.0.0', fields: { source: 'signup', note: ' hi ' } },
    { document: 'marketing', version: '1.0.0', fields: { source: 'signup' } },
  ],
})
assert.equal(accepted.error, null)
assert.equal(accepted.data?.changed, true)
assert.equal(accepted.data?.records?.[0]?.resolvedRegion, 'JP')
assert.equal(accepted.data?.records?.[0]?.note, 'hi')
assert(accepted.data?.status && hasConsent(accepted.data.status, 'terms'))
assert.equal(isConsentExemptPath('/ja/terms', accepted.data?.status), true)
const hooksCheck: ConsentHookResult = accepted.data!.hooks
assert.equal(hooksCheck.status, 'skipped')

const revoked = await client.consent.revoke({
  documents: [{ document: 'marketing', fields: { source: 'settings' } }],
})
assert.equal(revoked.error, null)
assert.equal(hasConsent(revoked.data?.status, 'marketing'), false)

await auth.api.assertConsent({ body: { userId: alice.id } })
const audit = await auth.api.listUserConsents({ body: { userId: alice.id } })
assert.equal(audit.records.length, 3)

const bob = await test.saveUser(test.createUser({ name: 'Bob', email: 'bob@example.com' }))
const transferred = await auth.api.transferUserConsents({
  body: { fromUserId: alice.id, toUserId: bob.id },
})
assert.equal(transferred.transferred, 3)

database.close()

const transportDb = new DatabaseSync(':memory:')
try {
  await verifyConsentTransport(transportDb)
} finally {
  if (transportDb.isOpen) transportDb.close()
}
`,
            )

            await writeFile(
                join(consumer, 'client.ts'),
                `import { createAuthClient } from 'better-auth/client'
import { consentClient, hasConsent, isConsentExemptPath } from 'better-consent/client'
import type { auth } from './consumer.ts'

export const client = createAuthClient({ plugins: [consentClient<typeof auth>()] })
export const checkClient = () => {
  void client.consent.status().then(({ data }) => {
    if (data) {
      hasConsent(data, 'terms')
      isConsentExemptPath('/terms', data)
    }
  })
  // @ts-expect-error -- unknown document key
  void client.consent.accept({ documents: [{ document: 'unknownDoc', version: '1', fields: { source: 'signup' } }] })
  // @ts-expect-error -- serverOnly endpoint excluded from client proxy
  void client.assertConsent({})
}
`,
            )

            await writeFile(
                join(consumer, 'transport.ts'),
                (await readFile(join(root, 'test/fixtures/transport.ts'), 'utf8'))
                    .replaceAll('../../packages/better-consent/src/index', 'better-consent')
                    .replaceAll('../../packages/better-consent/src/client', 'better-consent/client'),
            )
            await writeFile(
                join(consumer, 'type-soundness.ts'),
                (await readFile(join(root, 'test/type-soundness.ts'), 'utf8'))
                    .replaceAll('../packages/better-consent/src/index', 'better-consent')
                    .replaceAll('../packages/better-consent/src/client', 'better-consent/client'),
            )
            await writeFile(
                join(consumer, 'client-only.ts'),
                `export { consentClient, hasConsent, isConsentExemptPath, consentDateHeader } from 'better-consent/client'
`,
            )

            run(process.execPath, [join(consumer, 'node_modules/typescript/bin/tsc'), '--noEmit'], consumer)
            run(process.execPath, ['consumer.ts'], consumer)

            await writeFile(
                join(consumer, 'auth.ts'),
                `import { betterAuth } from 'better-auth'
import { consent, userReference } from 'better-consent'
export const auth = betterAuth({
  plugins: [
    consent({
      schema: userReference('set null'),
      releases: { enabled: true },
      documents: { terms: { version: '1.0.0' } },
      fields: {
        source: { type: 'string' },
        note: { type: 'string', required: false },
      },
    }),
  ],
})
`,
            )
            run(
                process.execPath,
                [
                    join(consumer, 'node_modules/auth/dist/index.mjs'),
                    'generate',
                    '--config',
                    './auth.ts',
                    '--adapter',
                    'drizzle',
                    '--dialect',
                    'sqlite',
                    '--output',
                    './generated-schema.ts',
                    '--yes',
                ],
                consumer,
            )
            const schema = await readFile(join(consumer, 'generated-schema.ts'), 'utf8')
            expect(schema).toMatch(/consent\s*=\s*sqliteTable/u)
            expect(schema).toMatch(/consentRelease\s*=\s*sqliteTable/u)
            expect(schema).toMatch(/set null/u)
            expect(schema).not.toMatch(/userId:\s*text\(["']user_id["']\)\.notNull\(\)/u)
            expect(schema).toMatch(/source:\s*text\(["']source["']\)\.notNull\(\)/u)
            expect(schema).toMatch(/note:\s*text\(["']note["']\)/u)
            expect(schema).not.toMatch(/note:[^\n]*notNull/u)

            await writeFile(
                join(consumer, 'auth.ts'),
                (await readFile(join(consumer, 'auth.ts'), 'utf8')).replace('releases: { enabled: true },', ''),
            )
            run(
                process.execPath,
                [
                    join(consumer, 'node_modules/auth/dist/index.mjs'),
                    'generate',
                    '--config',
                    './auth.ts',
                    '--adapter',
                    'drizzle',
                    '--dialect',
                    'sqlite',
                    '--output',
                    './no-release-schema.ts',
                    '--yes',
                ],
                consumer,
            )
            const noReleaseSchema = await readFile(join(consumer, 'no-release-schema.ts'), 'utf8')
            expect(noReleaseSchema).toMatch(/consent\s*=\s*sqliteTable/u)
            expect(noReleaseSchema).not.toMatch(/consentRelease/u)

            run('bun', ['build', 'client-only.ts', '--target', 'browser', '--outdir', 'bundle-only'], consumer)
            const bundledClientOnly = await readFile(join(consumer, 'bundle-only/client-only.js'), 'utf8')
            expect(bundledClientOnly).not.toMatch(
                /createAuthEndpoint|node:sqlite|createConsentService|buildConsentConfig|getAuthoritativeSessionFromCtx|publishConsentRelease/u,
            )

            run('bun', ['build', 'client.ts', '--target', 'browser', '--outdir', 'bundle'], consumer)
            const bundledClient = await readFile(join(consumer, 'bundle/client.js'), 'utf8')
            expect(bundledClient).not.toMatch(
                /createAuthEndpoint|node:sqlite|createConsentService|buildConsentConfig|packed-consent-secret/u,
            )

            expect(await hash()).toBe(before)
            process.stdout.write(
                `PASS consumer Node ${process.version}, ${manager}, Better Auth ${installedAuth.version}, artifact ${before}\n`,
            )
        }
    } finally {
        assert.equal(dirname(resolve(directory)), resolve(tmpdir()))
        assert(directory.startsWith(join(tmpdir(), 'consent-consumer-')))
        await rm(directory, { recursive: true, force: true })
    }
}, 900_000)
