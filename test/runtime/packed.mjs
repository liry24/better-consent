import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFile, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

// Keep this harness runnable at the published Node floor (>=22.0.0) without Vite+ or node:sqlite.
const root = fileURLToPath(new URL('../../', import.meta.url))
const directory = await mkdtemp(join(tmpdir(), 'consent-runtime-'))
const version = process.env.CONSENT_BETTER_AUTH_VERSION ?? '^1.7.29'
const env = { ...process.env, npm_config_cache: join(directory, '.npm-cache'), npm_config_engine_strict: 'true' }

function run(program, args, cwd = directory) {
    return execFileSync(program, args, { cwd, env, encoding: 'utf8', timeout: 240_000 })
}
function npm(args) {
    return process.platform === 'win32'
        ? run(process.execPath, [join(dirname(process.execPath), 'node_modules/npm/bin/npm-cli.js'), ...args])
        : run('npm', args)
}

try {
    let tarball = process.env.CONSENT_TARBALL ? resolve(process.env.CONSENT_TARBALL) : undefined
    if (!tarball) {
        assert(!process.env.CI, 'CONSENT_TARBALL must identify the already-built artifact')
        const packDir = join(directory, 'pack')
        await mkdir(packDir)
        try {
            run('bun', ['run', 'build'], root)
            run(
                'bun',
                ['pm', 'pack', '--destination', packDir, '--ignore-scripts'],
                join(root, 'packages/better-consent'),
            )
        } catch (error) {
            const detail = error instanceof Error ? error.message : String(error)
            throw new Error(
                `Failed to build local tarball; run with CONSENT_TARBALL=<path> vp run test:runtime (${detail})`,
                {
                    cause: error,
                },
            )
        }
        const archives = (await readdir(packDir)).filter((name) => name.endsWith('.tgz'))
        assert.equal(archives.length, 1)
        tarball = join(packDir, archives[0])
    }

    const hash = async () =>
        createHash('sha256')
            .update(await readFile(tarball))
            .digest('hex')
    const before = await hash()
    const archiveName = `better-consent-${before}.tgz`
    const entries = run('tar', ['-tzf', tarball]).trim().split(/\r?\n/u)
    assert(entries.every((entry) => /^package\/(?:dist(?:\/.*)?|package.json|README.md|LICENSE)$/u.test(entry)))
    assert(!entries.some((entry) => entry.endsWith('.map')))
    for (const entry of entries.filter((name) => /\.(?:m?js|d\.m?ts)$/u.test(name))) {
        assert(!/sourceMappingURL|declarationMap/u.test(run('tar', ['-xOf', tarball, entry])))
    }
    assert.equal(run('tar', ['-xOf', tarball, 'package/LICENSE']), await readFile(join(root, 'LICENSE'), 'utf8'))
    const manifest = JSON.parse(run('tar', ['-xOf', tarball, 'package/package.json']))
    assert.equal(manifest.engines.node, '>=22.0.0')

    await copyFile(tarball, join(directory, archiveName))
    await writeFile(
        join(directory, 'package.json'),
        JSON.stringify({
            name: 'consent-runtime-consumer',
            private: true,
            type: 'module',
            dependencies: {
                'better-consent': `file:./${archiveName}`,
                'better-auth': version,
                '@better-auth/core': version,
                'better-sqlite3': '12.11.1',
                zod: '^4.6.7',
                valibot: '^1.6.0',
            },
        }),
    )

    npm(['install', '--ignore-scripts', '--no-audit', '--no-fund'])
    npm(['rebuild', 'better-sqlite3'])

    const installed = join(directory, 'node_modules/better-consent')
    assert.deepEqual(JSON.parse(await readFile(join(installed, 'package.json'), 'utf8')), manifest)
    await Promise.all(
        entries
            .filter((name) => name.startsWith('package/dist/') && !name.endsWith('/'))
            .map(async (entry) => {
                assert.equal(
                    await readFile(join(installed, entry.slice('package/'.length)), 'utf8'),
                    run('tar', ['-xOf', tarball, entry]),
                )
            }),
    )
    const authVersion = JSON.parse(
        await readFile(join(directory, 'node_modules/better-auth/package.json'), 'utf8'),
    ).version
    assert.equal(
        authVersion,
        JSON.parse(await readFile(join(directory, 'node_modules/@better-auth/core/package.json'), 'utf8')).version,
    )
    if (version === '1.7.29') assert.equal(authVersion, version)

    await writeFile(
        join(directory, 'consumer.mjs'),
        `import assert from 'node:assert/strict'
import Database from 'better-sqlite3'
import { betterAuth } from 'better-auth'
import { createAuthClient } from 'better-auth/client'
import { getMigrations } from 'better-auth/db/migration'
import { testUtils } from 'better-auth/plugins'
import { consent, consentDateHeader, userReference } from 'better-consent'
import { consentClient, consentDateHeader as clientDateHeader, hasConsent, isConsentExemptPath } from 'better-consent/client'
import * as v from 'valibot'
import * as z from 'zod'

assert.equal(consentDateHeader, 'x-better-consent-dates')
assert.equal(clientDateHeader, consentDateHeader)

const database = new Database(':memory:')
database.pragma('foreign_keys = ON')
const fixtures = testUtils()
const iso = '2026-10-05T01:02:03.123Z'
const evidenceSchema = z.object({ at: z.string(), items: z.array(z.string()) })

const auth = betterAuth({
  database,
  baseURL: 'http://localhost:3000',
  secret: 'runtime-consent-secret-more-than-thirty-two-characters',
  emailAndPassword: { enabled: true },
  advanced: { disableOriginCheck: false, disableCSRFCheck: false },
  logger: { disabled: true },
  plugins: [
    consent({
      schema: userReference('set null'),
      releases: { enabled: true },
      signup: { mode: 'require' },
      enforce: { enabled: true },
      documents: {
        terms: { version: '1.0.0', path: '/terms', effectiveAt: new Date(iso) },
        marketing: { version: '1.0.0', required: false, revocable: true },
      },
      fields: {
        source: { type: 'string', validate: z.enum(['signup', 'settings']) },
        note: { type: 'string', required: false, validate: v.pipe(v.string(), v.trim()) },
        evidence: { type: 'json', validator: { input: evidenceSchema, output: evidenceSchema } },
        recordedAt: { type: 'date' },
      },
    }),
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
    revisions: { en: 'r-en', ja: 'r-ja' },
    effectiveAt: new Date(iso),
  },
})

const { test } = await auth.$context
const u1 = await test.saveUser(test.createUser({ name: 'Runtime User', email: 'runtime@example.com' }))
const { headers } = await test.login({ userId: u1.id })
const cookie = headers.get('cookie') ?? ''

const resolveFetch = (input, init) => {
  const req = input instanceof Request ? input : new Request(String(input).startsWith('http') ? input : new URL(String(input), 'http://localhost:3000'), init)
  req.headers.set('origin', 'http://localhost:3000')
  if (cookie) req.headers.set('cookie', cookie)
  return auth.handler(req)
}

const client = createAuthClient({
  baseURL: 'http://localhost:3000',
  plugins: [consentClient({ exemptPaths: ['/settings/*'] })],
  fetchOptions: { customFetchImpl: resolveFetch },
})

const fields = {
  source: 'signup',
  note: ' ok ',
  evidence: { at: iso, items: [iso] },
  recordedAt: new Date(iso),
}

const acceptRes = await client.consent.accept({
  documents: [
    { document: 'terms', version: '1.0.0', variant: 'ja', revision: 'r-ja', fields },
    { document: 'marketing', version: '1.0.0', fields },
  ],
})
assert.equal(acceptRes.error, null)
assert.equal(acceptRes.data.changed, true)
assert.equal(acceptRes.data.records[0].note, 'ok')
assert.deepEqual(acceptRes.data.records[0].evidence, fields.evidence)
assert(acceptRes.data.records[0].createdAt instanceof Date)
assert(acceptRes.data.records[0].recordedAt instanceof Date)
assert.equal(hasConsent(acceptRes.data.status, 'terms'), true)
assert.equal(isConsentExemptPath('/ja/terms', acceptRes.data.status), true)

const statusRes = await client.consent.status()
assert.equal(statusRes.error, null)
assert.equal(statusRes.data.needsConsent, false)
assert(statusRes.data.documents[0].effectiveAt instanceof Date)

const revokeRes = await client.consent.revoke({
  documents: [{ document: 'marketing', fields }],
})
assert.equal(revokeRes.error, null)
assert.equal(hasConsent(revokeRes.data.status, 'marketing'), false)

await auth.api.assertConsent({ body: { userId: u1.id } })
const audit = await auth.api.listUserConsents({ body: { userId: u1.id } })
assert.equal(audit.records.length, 3)

const u2 = await test.saveUser(test.createUser({ name: 'Target', email: 'target@example.com' }))
const transferred = await auth.api.transferUserConsents({ body: { fromUserId: u1.id, toUserId: u2.id } })
assert.equal(transferred.transferred, 3)

database.close()
`,
    )

    run(process.execPath, ['consumer.mjs'])
    assert.equal(await hash(), before)
    process.stdout.write(`PASS Node ${process.version}, Better Auth ${authVersion}, SQLite, artifact ${before}\n`)
} finally {
    assert.equal(dirname(resolve(directory)), resolve(tmpdir()))
    assert(directory.startsWith(join(tmpdir(), 'consent-runtime-')))
    await rm(directory, { recursive: true, force: true })
}
