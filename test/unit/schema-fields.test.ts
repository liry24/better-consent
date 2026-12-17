import { APIError } from 'better-auth/api'
import * as v from 'valibot'
import { describe, expect, it } from 'vitest'
import * as z from 'zod'

import {
    DEFAULT_MAX_FIELD_BYTES,
    matchesFieldType,
    normalizeJsonContainer,
    normalizeJsonValue,
    normalizeRevisionsMap,
    prepareFields,
    presentFields,
    wrapJsonFieldOutput,
} from '../../packages/better-consent/src/fields'
import {
    baseConsentFields,
    baseReleaseFields,
    buildConsentConfig,
    userReference,
} from '../../packages/better-consent/src/schema'
import type { ConsentFields, ConsentRuntimeOptions } from '../../packages/better-consent/src/types'

function runtimeOpts(overrides: Partial<ConsentRuntimeOptions>): ConsentRuntimeOptions {
    return {
        documents: {
            terms: { version: '2026-01' },
        },
        ...overrides,
    }
}

describe('schema configuration & userReference', () => {
    it('configures userReference with cascade, set null, restrict, and no action', () => {
        const cascade = userReference('cascade')
        expect(cascade.consent?.fields?.userId?.references).toEqual({
            model: 'user',
            field: 'id',
            onDelete: 'cascade',
        })
        expect(cascade.consent?.fields?.userId?.required).toBeUndefined()

        const setNull = userReference('set null')
        expect(setNull.consent?.fields?.userId).toEqual({
            required: false,
            references: { model: 'user', field: 'id', onDelete: 'set null' },
        })

        expect(userReference('restrict').consent?.fields?.userId?.references?.onDelete).toBe('restrict')
        expect(userReference('no action').consent?.fields?.userId?.references?.onDelete).toBe('no action')
    })

    it('rejects unsupported delete action and required set null override', () => {
        // @ts-expect-error -- runtime validation for JS callers
        expect(() => userReference('invalid')).toThrow(/Unsupported userReference/u)

        expect(() =>
            buildConsentConfig(
                runtimeOpts({
                    schema: {
                        consent: {
                            fields: {
                                userId: {
                                    required: true,
                                    references: { model: 'user', field: 'id', onDelete: 'set null' },
                                },
                            },
                        },
                    },
                }),
            ),
        ).toThrow(/cannot be required when onDelete is set null/u)
    })

    it('builds conditional schema for consent and consentRelease', () => {
        const withoutReleases = buildConsentConfig(runtimeOpts({}))
        expect(Object.keys(withoutReleases.schema)).toEqual(['consent'])
        expect(withoutReleases.releasesEnabled).toBe(false)
        expect(Object.keys(baseConsentFields)).toContain('userId')

        const withReleases = buildConsentConfig(
            runtimeOpts({
                releases: { enabled: true },
                schema: userReference('set null'),
            }),
        )
        expect(Object.keys(withReleases.schema)).toEqual(['consent', 'consentRelease'])
        expect(withReleases.releasesEnabled).toBe(true)
        expect(withReleases.schema.consent?.fields.userId?.required).toBe(false)
        expect(withReleases.schema.consent?.fields.userId?.references?.onDelete).toBe('set null')
        expect(Object.keys(baseReleaseFields)).toContain('effectiveAt')
    })

    it('validates invalid documents, models, fields, and resolveCache options', () => {
        expect(() => buildConsentConfig(runtimeOpts({ documents: {} }))).toThrow(/at least one declared/u)
        expect(() => buildConsentConfig(runtimeOpts({ documents: { constructor: { version: '1' } } }))).toThrow(
            /Invalid consent document/u,
        )
        expect(() =>
            buildConsentConfig(
                runtimeOpts({
                    documents: {
                        terms: { version: '1', revision: 'abc', revisions: { en: 'abc' } },
                    },
                }),
            ),
        ).toThrow(/both revision and revisions/u)
        expect(() =>
            buildConsentConfig(
                runtimeOpts({
                    documents: {
                        terms: {
                            version: '1',
                            effectiveAt: new Date('2026-02-01T00:00:00.000Z'),
                            enforceAt: new Date('2026-01-01T00:00:00.000Z'),
                        },
                    },
                }),
            ),
        ).toThrow(/enforceAt cannot precede effectiveAt/u)
        expect(() => buildConsentConfig(runtimeOpts({ documents: { terms: {} } }))).toThrow(/must define version/u)
        expect(() =>
            buildConsentConfig(runtimeOpts({ documents: { terms: { version: '1', path: 'terms' } } })),
        ).toThrow(/must start with/u)
        expect(() => buildConsentConfig(runtimeOpts({ schema: { consent: { modelName: 'user' } } }))).toThrow(
            /Invalid or colliding/u,
        )
        expect(() =>
            buildConsentConfig(
                runtimeOpts({
                    releases: { enabled: true },
                    schema: { consent: { modelName: 'audit' }, consentRelease: { modelName: 'Audit' } },
                }),
            ),
        ).toThrow(/Colliding/u)
        expect(() =>
            buildConsentConfig(
                runtimeOpts({
                    fields: {
                        user_id: { type: 'string' },
                    },
                }),
            ),
        ).toThrow(/Unsafe or colliding/u)
        expect(() =>
            buildConsentConfig(
                runtimeOpts({
                    fields: {
                        managed: { type: 'string', resolve: () => 'x' },
                    },
                }),
            ),
        ).toThrow(/requires input: false/u)
        expect(() =>
            buildConsentConfig(
                runtimeOpts({
                    fields: {
                        missingDefault: { type: 'string', input: false },
                    },
                }),
            ),
        ).toThrow(/needs a defaultValue or resolve/u)
        expect(() =>
            buildConsentConfig(
                runtimeOpts({
                    resolveCache: { ttlMs: -1 },
                }),
            ),
        ).toThrow(/non-negative/u)
        expect(() =>
            buildConsentConfig(
                runtimeOpts({
                    resolveCache: { ttlMs: 1000, maxEntries: 0 },
                }),
            ),
        ).toThrow(/positive integer/u)
        expect(() =>
            buildConsentConfig(
                runtimeOpts({
                    resolveCache: { ttlMs: 1000, maxEntries: 1.5 },
                }),
            ),
        ).toThrow(/positive integer/u)
        expect(() =>
            buildConsentConfig(
                runtimeOpts({
                    resolveCache: { ttlMs: 1000, key: 'not-a-fn' as never },
                }),
            ),
        ).toThrow(/must be a function/u)
        expect(() =>
            buildConsentConfig(
                runtimeOpts({
                    context: () => ({ region: 'EU' }),
                    resolve: () => ({}),
                    resolveCache: { ttlMs: 1000 },
                }),
            ),
        ).toThrow(/requires resolveCache\.key/u)
        expect(() =>
            buildConsentConfig(
                runtimeOpts({
                    resolve: () => ({}),
                    resolveCache: { ttlMs: 1000 },
                }),
            ),
        ).not.toThrow()
        expect(() =>
            buildConsentConfig(
                runtimeOpts({
                    releases: {
                        enabled: true,
                        fields: {
                            computed: { type: 'string', input: false, resolve: () => 'x' } as never,
                        },
                    },
                }),
            ),
        ).toThrow(/do not support resolve/u)
        expect(() =>
            buildConsentConfig(
                runtimeOpts({
                    documents: { terms: { version: '1', allowLegacy: 'yes' as unknown as boolean } },
                }),
            ),
        ).toThrow(/allowLegacy/u)

        // Base column mapping collisions (exact duplicate, camel/snake alias, or id collision)
        expect(() =>
            buildConsentConfig(
                runtimeOpts({
                    schema: {
                        consent: {
                            fields: {
                                document: { fieldName: 'sharedCol' },
                                version: { fieldName: 'sharedCol' },
                            },
                        },
                    },
                }),
            ),
        ).toThrow(/Colliding consent column mapping/u)
        expect(() =>
            buildConsentConfig(
                runtimeOpts({
                    releases: { enabled: true },
                    schema: {
                        consentRelease: {
                            fields: {
                                effectiveAt: { fieldName: 'shared_ts' },
                                enforceAt: { fieldName: 'sharedTs' },
                            },
                        },
                    },
                }),
            ),
        ).toThrow(/Colliding consentRelease column mapping/u)
        expect(() =>
            buildConsentConfig(
                runtimeOpts({
                    schema: {
                        consent: {
                            fields: {
                                variant: { fieldName: 'id' },
                            },
                        },
                    },
                }),
            ),
        ).toThrow(/Colliding consent column mapping/u)

        // Startup options validation: limits, signup, enforce, allowImpersonation, legacyAcceptedAt, callbacks
        expect(() => buildConsentConfig(runtimeOpts({ limits: 'bad' as never }))).toThrow(/limits/u)
        expect(() => buildConsentConfig(runtimeOpts({ limits: { maxBytes: 0 } }))).toThrow(/maxBytes/u)
        expect(() => buildConsentConfig(runtimeOpts({ limits: { maxBatch: 1.5 } }))).toThrow(/maxBatch/u)
        expect(() => buildConsentConfig(runtimeOpts({ signup: 'bad' as never }))).toThrow(/signup must be an object/u)
        expect(() => buildConsentConfig(runtimeOpts({ signup: { mode: 'invalid' as never } }))).toThrow(/signup\.mode/u)
        expect(() => buildConsentConfig(runtimeOpts({ signup: { mode: 'accept', field: 'constructor' } }))).toThrow(
            /signup\.field/u,
        )
        expect(() => buildConsentConfig(runtimeOpts({ signup: { mode: 'accept', paths: ['//evil'] } }))).toThrow(
            /signup\.paths/u,
        )
        expect(() => buildConsentConfig(runtimeOpts({ enforce: 'bad' as never }))).toThrow(/enforce must be an object/u)
        expect(() => buildConsentConfig(runtimeOpts({ enforce: { enabled: 'yes' as never } }))).toThrow(
            /enforce\.enabled/u,
        )
        expect(() =>
            buildConsentConfig(runtimeOpts({ enforce: { enabled: true, authoritativeSession: 'yes' as never } })),
        ).toThrow(/enforce\.authoritativeSession/u)
        expect(() => buildConsentConfig(runtimeOpts({ enforce: { enabled: true, paths: ['no-slash'] } }))).toThrow(
            /enforce\.paths/u,
        )
        expect(() =>
            buildConsentConfig(runtimeOpts({ enforce: { enabled: true, excludePaths: ['//evil/*'] } })),
        ).toThrow(/enforce\.excludePaths/u)
        expect(() =>
            buildConsentConfig(
                runtimeOpts({
                    enforce: { enabled: true, paths: ['/*', '/api/*', '/api*', /^\/ok/u], excludePaths: ['/public'] },
                }),
            ),
        ).not.toThrow()
        expect(() => buildConsentConfig(runtimeOpts({ allowImpersonation: 'no' as never }))).toThrow(
            /allowImpersonation/u,
        )
        expect(() => buildConsentConfig(runtimeOpts({ legacyAcceptedAt: new Date(Number.NaN) }))).toThrow(
            /legacyAcceptedAt/u,
        )
        expect(() => buildConsentConfig(runtimeOpts({ legacyAcceptedAt: '2026-01-01' as never }))).toThrow(
            /legacyAcceptedAt/u,
        )
        expect(() => buildConsentConfig(runtimeOpts({ context: 'bad' as never }))).toThrow(/context must be/u)
        expect(() => buildConsentConfig(runtimeOpts({ resolve: 'bad' as never }))).toThrow(/resolve must be/u)
        expect(() => buildConsentConfig(runtimeOpts({ onHookError: 'bad' as never }))).toThrow(/onHookError/u)
    })
})

describe('fields normalization & Standard Schema validation', () => {
    it('normalizes JSON safely and rejects unsafe structures', () => {
        expect(normalizeJsonValue({ a: 1, b: [true, null, 'hi'], skip: undefined })).toEqual({
            ok: true,
            value: { a: 1, b: [true, null, 'hi'] },
        })
        expect(normalizeJsonContainer(['2026-01-01T00:00:00.000Z'])).toEqual(['2026-01-01T00:00:00.000Z'])
        expect(normalizeJsonContainer('scalar')).toBeUndefined()

        const cyclic: Record<string, unknown> = {}
        cyclic.self = cyclic
        expect(normalizeJsonValue(cyclic)).toEqual({ ok: false })

        const protoPolluted = JSON.parse('{"__proto__":{"polluted":true}}') as unknown
        expect(normalizeJsonValue(protoPolluted)).toEqual({ ok: false })
        expect(normalizeJsonValue(Number.NaN)).toEqual({ ok: false })
        expect(normalizeJsonValue(new Date())).toEqual({ ok: false })

        // Sparse array rejected
        const sparse: unknown[] = []
        sparse[1] = 'x'
        expect(normalizeJsonValue(sparse)).toEqual({ ok: false })

        // Getter rejected
        const withGetter: Record<string, unknown> = {}
        Object.defineProperty(withGetter, 'trap', { enumerable: true, get: () => 1 })
        expect(normalizeJsonValue(withGetter)).toEqual({ ok: false })

        // Depth limit exceeded
        let deep: Record<string, unknown> = {}
        for (let i = 0; i < 25; i++) deep = { child: deep }
        expect(normalizeJsonValue(deep)).toEqual({ ok: false })
    })

    it('validates revisions maps and matchesFieldType across primitive/enum/array types', () => {
        expect(normalizeRevisionsMap(undefined)).toBeNull()
        expect(normalizeRevisionsMap(null)).toBeNull()
        expect(normalizeRevisionsMap({ en: 'hash-en', ja: 'hash-ja' })).toEqual({ en: 'hash-en', ja: 'hash-ja' })
        expect(() => normalizeRevisionsMap({})).toThrow(/cannot be empty/u)
        expect(() => normalizeRevisionsMap({ en: '' })).toThrow(/Invalid revision value/u)

        expect(matchesFieldType('abc', { type: 'string' })).toBe(true)
        expect(matchesFieldType(42, { type: 'number' })).toBe(true)
        expect(matchesFieldType(Number.POSITIVE_INFINITY, { type: 'number' })).toBe(false)
        expect(matchesFieldType(true, { type: 'boolean' })).toBe(true)
        expect(matchesFieldType(new Date('2026-01-01T00:00:00.000Z'), { type: 'date' })).toBe(true)
        expect(matchesFieldType(new Date('invalid'), { type: 'date' })).toBe(false)
        expect(matchesFieldType('web', { type: ['web', 'mobile'] })).toBe(true)
        expect(matchesFieldType('tv', { type: ['web', 'mobile'] })).toBe(false)
        expect(matchesFieldType(['a', 'b'], { type: 'string[]' })).toBe(true)
        expect(matchesFieldType([1, 2], { type: 'number[]' })).toBe(true)
        expect(matchesFieldType([1, 'bad'], { type: 'number[]' })).toBe(false)
        expect(matchesFieldType({ k: 'v' }, { type: 'json' })).toBe(true)
        expect(matchesFieldType(null, { type: 'string', required: false })).toBe(true)
        expect(matchesFieldType(null, { type: 'string', required: true })).toBe(false)
    })

    it('wrapJsonFieldOutput preserves ISO date strings in JSON and handles optional null strings', async () => {
        const optionalJson = wrapJsonFieldOutput({ type: 'json', required: false })
        const isoPayload = JSON.stringify({ recordedAt: '2026-01-01T00:00:00.000Z', count: 1 })
        const out = await optionalJson.transform!.output!(isoPayload)
        expect(out).toEqual({ recordedAt: '2026-01-01T00:00:00.000Z', count: 1 })
        expect(typeof (out as { recordedAt: unknown }).recordedAt).toBe('string')
        expect(await optionalJson.transform!.output!('null')).toBeNull()
        expect(await optionalJson.transform!.output!(null)).toBeNull()
    })

    it('prepareFields & presentFields run Standard Schema (Zod & Valibot), resolvers, defaults, and size limits', async () => {
        const fields: ConsentFields<{ region: string }> = {
            source: {
                type: 'string',
                validate: z.enum(['signup', 'settings']),
            },
            note: {
                type: 'string',
                required: false,
                validator: {
                    input: v.pipe(v.string(), v.trim(), v.minLength(2)),
                    output: z.string().nullable(),
                },
            },
            serverRegion: {
                type: 'string',
                input: false,
                resolve: ({ context, changes }) => `${context.region}:${String(changes.source)}`,
            },
            internalSecret: {
                type: 'string',
                input: false,
                defaultValue: () => 'secret-v1',
                returned: false,
            },
        }
        const config = buildConsentConfig({
            documents: { terms: { version: '1' } },
            fields: fields as ConsentFields<unknown>,
        })
        expect(DEFAULT_MAX_FIELD_BYTES).toBe(65_536)

        const prepared = await prepareFields(
            config.consentFields as ConsentFields<{ region: string }>,
            { source: 'signup', note: '  ok  ' },
            {
                document: 'terms',
                version: '1',
                action: 'accept',
                variant: null,
                revision: null,
                userId: 'u1',
                session: null,
                headers: new Headers(),
                context: { region: 'JP' },
            },
        )
        expect(prepared).toEqual({
            source: 'signup',
            note: 'ok',
            serverRegion: 'JP:signup',
            internalSecret: 'secret-v1',
        })

        const presented = await presentFields(config.consentFields, prepared)
        expect(presented).toEqual({
            source: 'signup',
            note: 'ok',
            serverRegion: 'JP:signup',
        })
        expect(Object.hasOwn(presented, 'internalSecret')).toBe(false)

        await expect(
            prepareFields(config.consentFields as ConsentFields<{ region: string }>, {
                source: 'signup',
                unknown: 'nope',
            }),
        ).rejects.toThrow(APIError)

        await expect(
            prepareFields(config.consentFields as ConsentFields<{ region: string }>, {
                source: 'signup',
                serverRegion: 'spoof',
            }),
        ).rejects.toThrow(/Managed consent field/u)

        await expect(
            prepareFields(
                config.consentFields as ConsentFields<{ region: string }>,
                { source: 'signup', note: 'a'.repeat(300) },
                undefined,
                { maxBytes: 128 },
            ),
        ).rejects.toThrow(/size limit/u)
    })

    it('runs custom field transform.input and transform.output in prepare/present without leaking user transform onto schemaFields', async () => {
        let inCalls = 0
        let outCalls = 0
        const config = buildConsentConfig(
            runtimeOpts({
                fields: {
                    encodedNote: {
                        type: 'string',
                        required: false,
                        transform: {
                            input: (value) => {
                                inCalls++
                                return `enc:${typeof value === 'string' ? value : ''}`
                            },
                            output: (value) => {
                                outCalls++
                                return typeof value === 'string' && value.startsWith('enc:') ? value.slice(4) : value
                            },
                        },
                    },
                    meta: {
                        type: 'json',
                        transform: {
                            input: (value) => {
                                inCalls++
                                return value
                            },
                            output: (value) => {
                                outCalls++
                                return value
                            },
                        },
                    },
                },
            }),
        )

        expect(config.schema.consent?.fields.encodedNote?.transform).toBeUndefined()
        expect(config.schema.consent?.fields.meta?.transform?.output).toBeTypeOf('function')

        const prepared = await prepareFields(config.consentFields, {
            encodedNote: 'hello',
            meta: { at: '2026-01-01T00:00:00.000Z' },
        })
        expect(prepared).toEqual({
            encodedNote: 'enc:hello',
            meta: { at: '2026-01-01T00:00:00.000Z' },
        })
        expect(inCalls).toBe(2)

        const presented = await presentFields(config.consentFields, prepared)
        expect(presented).toEqual({
            encodedNote: 'hello',
            meta: { at: '2026-01-01T00:00:00.000Z' },
        })
        expect(outCalls).toBe(2)
    })
})
