/*
This oracle owns DB schema generation, column overrides, document normalization, and runtime config validation in
`packages/better-consent/src/schema.ts`: `userReference`, `baseConsentFields`, `baseReleaseFields`, and
`buildConsentConfig`.

```ts
const schema = userReference('set null')
const config = buildConsentConfig(options)
```

The laws.
1. `schema/user-reference-and-document-normalization`: `userReference` defaults to `'cascade'`, sets `required: false`
   iff `'set null'`, and rejects unsupported actions. `buildConsentConfig` enforces document identifier syntax/lengths
   and reserved names, plain object definitions, version presence/bounds (unless `releases.enabled` or `resolve` is
   provided), mutual exclusion and bounds on `revision`/`revisions`, finite date ordering `enforceAt >= effectiveAt`,
   relative `path`, function `when`, non-empty string `scopes`, `required`/`revocable`/`explicitRevocable` defaults,
   and boolean `allowLegacy`.
2. `schema/tables-overrides-and-runtime-options`: `buildConsentConfig` enforces non-empty plain `documents`, valid
   non-colliding model names (`consent` vs core tables & `consentRelease`), field overrides and camelCase->snake_case
   column collision detection, `userId.references` & `set null` optionality, base indexes and `consentRelease`
   wrapped JSON `revisions` output, rejection of `resolve` on `releases.fields`, and all runtime option invariants
   (`resolveCache` + `key` requirement, callbacks, `allowImpersonation`, `legacyAcceptedAt`, `limits`, `signup`,
   `enforce`).

How the oracle knows.
Independent rule models compute the expected normalized document / schema metadata or exact thrown error class and
message from generated parametric inputs and compare serialized traces against `schema.ts`.

Limits.
Runtime query execution against real SQLite/D1 schemas is covered in `test/integration/*.test.ts`.
*/
import { oracleProperty } from '@tanstack/oracles'

import type { ConsentRuntimeOptions, UserDeleteAction } from '../../packages/better-consent/src/types'
import {
    errorClass,
    fc,
    replaceAt,
    SEEDS,
    traceCheck,
    weighted,
    type Arbitrary,
    type Entry,
    type Observe,
} from './support'

type SchemaModule = typeof import('../../packages/better-consent/src/schema')
async function loadSchema(observe: Observe): Promise<SchemaModule | undefined> {
    try {
        return await import('../../packages/better-consent/src/schema')
    } catch (error) {
        observe('module load', { threw: errorClass(error) })
        return undefined
    }
}

function normalizeForTrace(value: unknown): unknown {
    if (value instanceof Date) {
        return Number.isFinite(value.getTime()) ? { dateIso: value.toISOString() } : { dateInvalid: true }
    }
    if (value instanceof RegExp) return { regex: value.source, flags: value.flags }
    if (typeof value === 'function') return '[Function]'
    if (Array.isArray(value)) return value.map(normalizeForTrace)
    if (typeof value === 'object' && value !== null) {
        const entries = Object.keys(value)
            .toSorted()
            .map((key) => [key, normalizeForTrace((value as Record<string, unknown>)[key])] as const)
        return Object.fromEntries(entries)
    }
    return value
}

function errCp(cp: string, message: string): readonly Entry[] {
    return [[cp, { threw: 'Error', message }]]
}

function outcomeDetailed(run: () => unknown) {
    try {
        return { returned: normalizeForTrace(run()) }
    } catch (error) {
        return {
            threw: errorClass(error),
            message: error instanceof Error ? error.message : String(error),
        }
    }
}

async function settledSchemaDetailed(run: () => Promise<unknown>) {
    try {
        return { returned: normalizeForTrace(await run()) }
    } catch (error) {
        return {
            threw: errorClass(error),
            message: error instanceof Error ? error.message : String(error),
        }
    }
}

const VALID_DELETE_ACTIONS = new Set<UserDeleteAction>(['cascade', 'set null', 'restrict', 'no action'])
const FORBIDDEN_NAMES = new Set(['__proto__', 'prototype', 'constructor'])
const CORE_TABLES = new Set(['user', 'session', 'account', 'verification'])
const BASE_CONSENT_KEYS = new Set(['userId', 'document', 'version', 'action', 'variant', 'revision', 'createdAt'])
const BASE_RELEASE_KEYS = new Set([
    'document',
    'version',
    'revision',
    'revisions',
    'effectiveAt',
    'enforceAt',
    'createdAt',
])

function modelNormalizeAuthPath(input: string): string | null {
    const stripped = input.replace(/[?#].*$/su, '')
    if (
        !stripped.startsWith('/') ||
        stripped.includes('//') ||
        stripped.includes('\\') ||
        stripped.includes('\u0000')
    ) {
        return null
    }
    const out: string[] = []
    for (const seg of stripped.split('/')) {
        if (!seg || seg === '.') continue
        if (seg === '..') {
            out.pop()
            continue
        }
        out.push(seg)
    }
    return `/${out.join('/')}`
}

function isPlain(v: unknown): v is Record<string, unknown> {
    if (typeof v !== 'object' || v === null || Array.isArray(v)) return false
    const proto: unknown = Object.getPrototypeOf(v)
    return proto === Object.prototype || proto === null
}

function makeOwnNamedObject(key: string, val: unknown): Record<string, unknown> {
    const obj: Record<string, unknown> = {}
    Object.defineProperty(obj, key, { value: val, enumerable: true, configurable: true, writable: true })
    return obj
}

type UserRefArgKind = 'omitted' | 'cascade' | 'set null' | 'restrict' | 'no action' | 'invalid-upper' | 'invalid-other'
type DocIdKind =
    | 'terms'
    | 'len-1'
    | 'len-64'
    | 'empty'
    | 'leading-digit'
    | 'leading-underscore'
    | 'len-65'
    | 'bad-char'
    | '__proto__'
    | 'prototype'
    | 'constructor'
type DefKind = 'plain' | 'null' | 'array' | 'primitive' | 'date'
type VersionKind = 'omitted' | 'empty' | 'len-1' | 'len-128' | 'len-129' | 'number'
type DynamicSource = 'none' | 'releases-true' | 'releases-false' | 'resolve'
type RevMode =
    | 'none'
    | 'single'
    | 'single-empty'
    | 'single-512'
    | 'single-513'
    | 'single-num'
    | 'map-ok'
    | 'map-empty'
    | 'both'
type EffectiveKind = 'omitted' | 't1000' | 'str' | 'nan'
type EnforceKind = 'omitted' | 'equal' | 'later' | 'earlier' | 'str' | 'nan'
type PathKind = 'omitted' | 'valid' | 'double-slash' | 'no-slash' | 'num'
type WhenKind = 'omitted' | 'fn' | 'str'
type ScopesKind = 'omitted' | 'valid' | 'has-empty' | 'has-num'
type AllowLegacyKind = 'omitted' | 'true' | 'false' | 'str'

type DocAndRefHistory =
    | { readonly op: 'user-ref'; readonly action: UserRefArgKind }
    | {
          readonly op: 'doc-norm'
          readonly docId: DocIdKind
          readonly defKind: DefKind
          readonly versionKind: VersionKind
          readonly dynamicSource: DynamicSource
          readonly revMode: RevMode
          readonly effectiveKind: EffectiveKind
          readonly enforceKind: EnforceKind
          readonly pathKind: PathKind
          readonly whenKind: WhenKind
          readonly scopesKind: ScopesKind
          readonly requiredOpt: boolean | undefined
          readonly revocableOpt: boolean | undefined
          readonly allowLegacy: AllowLegacyKind
      }

const DOC_STATES = [
    'user-ref-set-null',
    'user-ref-invalid',
    'doc-dynamic-omitted-ver',
    'doc-valid',
    'doc-invalid',
] as const
type DocState = (typeof DOC_STATES)[number]

const docIdString = (k: DocIdKind): string => {
    switch (k) {
        case 'terms':
            return 'terms'
        case 'len-1':
            return 'a'
        case 'len-64':
            return `A9_.-${'x'.repeat(59)}`
        case 'empty':
            return ''
        case 'leading-digit':
            return '1doc'
        case 'leading-underscore':
            return '_doc'
        case 'len-65':
            return `a${'b'.repeat(64)}`
        case 'bad-char':
            return 'bad$doc'
        default:
            return k
    }
}

const docAndRefArb: Arbitrary<DocAndRefHistory> = weighted(
    [
        1,
        fc.record({
            op: fc.constant('user-ref' as const),
            action: fc.constantFrom<UserRefArgKind>(
                'omitted',
                'cascade',
                'set null',
                'restrict',
                'no action',
                'invalid-upper',
                'invalid-other',
            ),
        }),
    ],
    [
        6,
        fc.record({
            op: fc.constant('doc-norm' as const),
            docId: weighted(
                [4, fc.constantFrom<DocIdKind>('terms', 'len-1', 'len-64')],
                [
                    1,
                    fc.constantFrom<DocIdKind>(
                        'empty',
                        'leading-digit',
                        'leading-underscore',
                        'len-65',
                        'bad-char',
                        '__proto__',
                        'prototype',
                        'constructor',
                    ),
                ],
            ),
            defKind: weighted(
                [9, fc.constant<DefKind>('plain')],
                [1, fc.constantFrom<DefKind>('null', 'array', 'primitive', 'date')],
            ),
            versionKind: weighted(
                [5, fc.constantFrom<VersionKind>('len-1', 'len-128', 'omitted')],
                [1, fc.constantFrom<VersionKind>('empty', 'len-129', 'number')],
            ),
            dynamicSource: fc.constantFrom<DynamicSource>('none', 'releases-true', 'releases-false', 'resolve'),
            revMode: weighted(
                [5, fc.constantFrom<RevMode>('none', 'single', 'single-512', 'map-ok')],
                [2, fc.constantFrom<RevMode>('single-empty', 'single-513', 'single-num', 'map-empty', 'both')],
            ),
            effectiveKind: weighted(
                [5, fc.constantFrom<EffectiveKind>('omitted', 't1000')],
                [1, fc.constantFrom<EffectiveKind>('str', 'nan')],
            ),
            enforceKind: weighted(
                [5, fc.constantFrom<EnforceKind>('omitted', 'equal', 'later')],
                [2, fc.constantFrom<EnforceKind>('earlier', 'str', 'nan')],
            ),
            pathKind: weighted(
                [5, fc.constantFrom<PathKind>('omitted', 'valid')],
                [1, fc.constantFrom<PathKind>('double-slash', 'no-slash', 'num')],
            ),
            whenKind: weighted([5, fc.constantFrom<WhenKind>('omitted', 'fn')], [1, fc.constant<WhenKind>('str')]),
            scopesKind: weighted(
                [5, fc.constantFrom<ScopesKind>('omitted', 'valid')],
                [1, fc.constantFrom<ScopesKind>('has-empty', 'has-num')],
            ),
            requiredOpt: fc.constantFrom<boolean | undefined>(undefined, true, false),
            revocableOpt: fc.constantFrom<boolean | undefined>(undefined, true, false),
            allowLegacy: weighted(
                [5, fc.constantFrom<AllowLegacyKind>('omitted', 'true', 'false')],
                [1, fc.constant<AllowLegacyKind>('str')],
            ),
        }),
    ],
)

function buildRawDocDef(h: Extract<DocAndRefHistory, { op: 'doc-norm' }>): unknown {
    if (h.defKind === 'null') return null
    if (h.defKind === 'array') return []
    if (h.defKind === 'primitive') return 'bad'
    if (h.defKind === 'date') return new Date(1000)

    const def: Record<string, unknown> = {}
    if (h.versionKind === 'empty') def.version = ''
    else if (h.versionKind === 'len-1') def.version = 'v'
    else if (h.versionKind === 'len-128') def.version = 'v'.repeat(128)
    else if (h.versionKind === 'len-129') def.version = 'v'.repeat(129)
    else if (h.versionKind === 'number') def.version = 123

    if (h.revMode === 'single') def.revision = 'r'
    else if (h.revMode === 'single-empty') def.revision = ''
    else if (h.revMode === 'single-512') def.revision = 'r'.repeat(512)
    else if (h.revMode === 'single-513') def.revision = 'r'.repeat(513)
    else if (h.revMode === 'single-num') def.revision = 42
    else if (h.revMode === 'map-ok') def.revisions = { en: 'r-en' }
    else if (h.revMode === 'map-empty') def.revisions = { en: '' }
    else if (h.revMode === 'both') {
        def.revision = 'r1'
        def.revisions = { en: 'r1' }
    }

    if (h.effectiveKind === 't1000') def.effectiveAt = new Date(1000)
    else if (h.effectiveKind === 'str') def.effectiveAt = '2026-01-01'
    else if (h.effectiveKind === 'nan') def.effectiveAt = new Date(Number.NaN)

    if (h.enforceKind === 'equal') def.enforceAt = new Date(1000)
    else if (h.enforceKind === 'later') def.enforceAt = new Date(2000)
    else if (h.enforceKind === 'earlier') def.enforceAt = new Date(500)
    else if (h.enforceKind === 'str') def.enforceAt = '2026-01-01'
    else if (h.enforceKind === 'nan') def.enforceAt = new Date(Number.NaN)

    if (h.pathKind === 'valid') def.path = '/legal/terms'
    else if (h.pathKind === 'double-slash') def.path = '//evil.com'
    else if (h.pathKind === 'no-slash') def.path = 'legal/terms'
    else if (h.pathKind === 'num') def.path = 123

    if (h.whenKind === 'fn') def.when = () => true
    else if (h.whenKind === 'str') def.when = 'yes'

    if (h.scopesKind === 'valid') def.scopes = ['app', 'api']
    else if (h.scopesKind === 'has-empty') def.scopes = ['']
    else if (h.scopesKind === 'has-num') def.scopes = [123]

    if (h.requiredOpt !== undefined) def.required = h.requiredOpt
    if (h.revocableOpt !== undefined) def.revocable = h.revocableOpt
    if (h.allowLegacy === 'true') def.allowLegacy = true
    else if (h.allowLegacy === 'false') def.allowLegacy = false
    else if (h.allowLegacy === 'str') def.allowLegacy = 'yes'

    return def
}

function modelDocAndRef(h: DocAndRefHistory): readonly Entry[] {
    if (h.op === 'user-ref') {
        const rawAction =
            h.action === 'omitted'
                ? 'cascade'
                : h.action === 'invalid-upper'
                  ? 'CASCADE'
                  : h.action === 'invalid-other'
                    ? 'bad'
                    : h.action
        if (!VALID_DELETE_ACTIONS.has(rawAction as UserDeleteAction)) {
            return [['userRef', { threw: 'Error', message: `Unsupported userReference onDelete action: ${rawAction}` }]]
        }
        return [
            [
                'userRef',
                {
                    returned: {
                        consent: {
                            fields: {
                                userId: {
                                    ...(rawAction === 'set null' ? { required: false } : {}),
                                    references: { model: 'user', field: 'id', onDelete: rawAction },
                                },
                            },
                        },
                    },
                },
            ],
        ]
    }

    const id = docIdString(h.docId)
    if (!/^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$/u.test(id) || FORBIDDEN_NAMES.has(id)) {
        return errCp('docNorm', `Invalid consent document identifier: ${id}`)
    }
    const raw = buildRawDocDef(h)
    if (!isPlain(raw)) {
        return errCp('docNorm', `Invalid consent document definition: ${id}`)
    }
    const ver = raw.version
    if (ver !== undefined && (typeof ver !== 'string' || !ver.length || ver.length > 128)) {
        return errCp('docNorm', `Invalid version for consent document: ${id}`)
    }
    const hasDyn = h.dynamicSource === 'releases-true' || h.dynamicSource === 'resolve'
    if (!hasDyn && ver === undefined) {
        return errCp(
            'docNorm',
            `Consent document "${id}" must define version unless releases.enabled or resolve is configured`,
        )
    }
    if (raw.revision !== undefined && raw.revisions !== undefined) {
        return errCp('docNorm', `Consent document "${id}" cannot specify both revision and revisions`)
    }
    if (
        raw.revision !== undefined &&
        (typeof raw.revision !== 'string' || !raw.revision.length || raw.revision.length > 512)
    ) {
        return errCp('docNorm', `Invalid revision for consent document: ${id}`)
    }
    if (h.revMode === 'map-empty') {
        return errCp('docNorm', 'Invalid revision value for variant: en')
    }
    const eff = raw.effectiveAt ?? null
    if (eff !== null && (!(eff instanceof Date) || !Number.isFinite(eff.getTime()))) {
        return errCp('docNorm', `Invalid effectiveAt date for consent document: ${id}`)
    }
    const enf = raw.enforceAt ?? eff
    if (enf !== null && (!(enf instanceof Date) || !Number.isFinite(enf.getTime()))) {
        return errCp('docNorm', `Invalid enforceAt date for consent document: ${id}`)
    }
    if (eff !== null && enf !== null && enf.getTime() < eff.getTime()) {
        return errCp('docNorm', `Consent document "${id}" enforceAt cannot precede effectiveAt`)
    }
    if (raw.path !== undefined && (typeof raw.path !== 'string' || modelNormalizeAuthPath(raw.path) === null)) {
        return errCp('docNorm', `Consent document "${id}" path must start with "/" and be a valid relative path`)
    }
    if (raw.when !== undefined && typeof raw.when !== 'function') {
        return errCp('docNorm', `Consent document "${id}" when must be a function`)
    }
    if (Array.isArray(raw.scopes) && raw.scopes.some((s) => typeof s !== 'string' || !s.length)) {
        return errCp('docNorm', `Invalid scope on consent document: ${id}`)
    }
    const required = raw.required !== false
    const explicitRevocable = raw.revocable !== undefined
    const revocable = raw.revocable ?? !required
    if (raw.allowLegacy !== undefined && typeof raw.allowLegacy !== 'boolean') {
        return errCp('docNorm', `Consent document "${id}" allowLegacy must be a boolean`)
    }
    return [
        [
            'docNorm',
            {
                returned: normalizeForTrace({
                    inDocMap: true,
                    id,
                    version: ver ?? null,
                    required,
                    revocable,
                    explicitRevocable,
                    allowLegacy: raw.allowLegacy === true,
                    revision: raw.revision ?? null,
                    revisions: raw.revisions ?? null,
                    effectiveAt: eff,
                    enforceAt: enf,
                    path: raw.path ?? null,
                    scopes: raw.scopes ?? [],
                    when: raw.when,
                }),
            },
        ],
    ]
}

function reachDocAndRef(h: DocAndRefHistory): readonly DocState[] {
    if (h.op === 'user-ref') {
        if (h.action === 'set null') return ['user-ref-set-null']
        if (h.action === 'invalid-upper' || h.action === 'invalid-other') return ['user-ref-invalid']
        return []
    }
    const res = modelDocAndRef(h)[0]![1] as { threw?: string }
    if (res.threw) return ['doc-invalid']
    if (h.versionKind === 'omitted') return ['doc-dynamic-omitted-ver', 'doc-valid']
    return ['doc-valid']
}

oracleProperty<DocAndRefHistory, readonly Entry[]>({
    id: 'schema/user-reference-and-document-normalization',
    owns: ['packages/better-consent/src/schema.ts'],
    law: {
        statement:
            'userReference defaults to cascade, sets required: false iff set null, and rejects unsupported actions; buildConsentConfig validates document identifiers, definition shapes, versions, revisions, date ordering, paths, scopes, required/revocable defaults, and allowLegacy.',
        authority: 'Spec §2.1 & §3.2 Schema and Document Configuration.',
        limits: 'Tests normalization directly via buildConsentConfig rather than DB adapter migrations.',
    },
    histories: {
        arbitrary: docAndRefArb,
        runs: 150,
        fixedSeeds: SEEDS,
        states: DOC_STATES,
        constructed: [
            {
                name: 'user-ref-default-omitted',
                enters: [],
                build: () => ({ op: 'user-ref', action: 'omitted' }),
            },
            {
                name: 'user-ref-set-null',
                enters: ['user-ref-set-null'],
                build: () => ({ op: 'user-ref', action: 'set null' }),
            },
            {
                name: 'user-ref-invalid-upper',
                enters: ['user-ref-invalid'],
                build: () => ({ op: 'user-ref', action: 'invalid-upper' }),
            },
            {
                name: 'doc-proto-id-rejected',
                enters: ['doc-invalid'],
                build: () => ({
                    op: 'doc-norm',
                    docId: '__proto__',
                    defKind: 'plain',
                    versionKind: 'len-1',
                    dynamicSource: 'none',
                    revMode: 'none',
                    effectiveKind: 'omitted',
                    enforceKind: 'omitted',
                    pathKind: 'omitted',
                    whenKind: 'omitted',
                    scopesKind: 'omitted',
                    requiredOpt: undefined,
                    revocableOpt: undefined,
                    allowLegacy: 'omitted',
                }),
            },
            {
                name: 'doc-dynamic-releases-true-omitted-ver',
                enters: ['doc-dynamic-omitted-ver', 'doc-valid'],
                build: () => ({
                    op: 'doc-norm',
                    docId: 'len-64',
                    defKind: 'plain',
                    versionKind: 'omitted',
                    dynamicSource: 'releases-true',
                    revMode: 'single-512',
                    effectiveKind: 't1000',
                    enforceKind: 'equal',
                    pathKind: 'valid',
                    whenKind: 'fn',
                    scopesKind: 'valid',
                    requiredOpt: false,
                    revocableOpt: false,
                    allowLegacy: 'true',
                }),
            },
            {
                name: 'doc-rev-both-rejected',
                enters: ['doc-invalid'],
                build: () => ({
                    op: 'doc-norm',
                    docId: 'terms',
                    defKind: 'plain',
                    versionKind: 'len-1',
                    dynamicSource: 'none',
                    revMode: 'both',
                    effectiveKind: 'omitted',
                    enforceKind: 'omitted',
                    pathKind: 'omitted',
                    whenKind: 'omitted',
                    scopesKind: 'omitted',
                    requiredOpt: undefined,
                    revocableOpt: undefined,
                    allowLegacy: 'omitted',
                }),
            },
            {
                name: 'doc-effective-str-rejected',
                enters: ['doc-invalid'],
                build: () => ({
                    op: 'doc-norm',
                    docId: 'terms',
                    defKind: 'plain',
                    versionKind: 'len-1',
                    dynamicSource: 'none',
                    revMode: 'none',
                    effectiveKind: 'str',
                    enforceKind: 'omitted',
                    pathKind: 'omitted',
                    whenKind: 'omitted',
                    scopesKind: 'omitted',
                    requiredOpt: undefined,
                    revocableOpt: undefined,
                    allowLegacy: 'omitted',
                }),
            },
            {
                name: 'doc-effective-nan-rejected',
                enters: ['doc-invalid'],
                build: () => ({
                    op: 'doc-norm',
                    docId: 'terms',
                    defKind: 'plain',
                    versionKind: 'len-1',
                    dynamicSource: 'none',
                    revMode: 'none',
                    effectiveKind: 'nan',
                    enforceKind: 'omitted',
                    pathKind: 'omitted',
                    whenKind: 'omitted',
                    scopesKind: 'omitted',
                    requiredOpt: undefined,
                    revocableOpt: undefined,
                    allowLegacy: 'omitted',
                }),
            },
            {
                name: 'doc-enforce-earlier-rejected',
                enters: ['doc-invalid'],
                build: () => ({
                    op: 'doc-norm',
                    docId: 'terms',
                    defKind: 'plain',
                    versionKind: 'len-1',
                    dynamicSource: 'none',
                    revMode: 'none',
                    effectiveKind: 't1000',
                    enforceKind: 'earlier',
                    pathKind: 'omitted',
                    whenKind: 'omitted',
                    scopesKind: 'omitted',
                    requiredOpt: undefined,
                    revocableOpt: undefined,
                    allowLegacy: 'omitted',
                }),
            },
            {
                name: 'doc-when-str-rejected',
                enters: ['doc-invalid'],
                build: () => ({
                    op: 'doc-norm',
                    docId: 'terms',
                    defKind: 'plain',
                    versionKind: 'len-1',
                    dynamicSource: 'none',
                    revMode: 'none',
                    effectiveKind: 'omitted',
                    enforceKind: 'omitted',
                    pathKind: 'omitted',
                    whenKind: 'str',
                    scopesKind: 'omitted',
                    requiredOpt: undefined,
                    revocableOpt: undefined,
                    allowLegacy: 'omitted',
                }),
            },
        ],
    },
    reached: reachDocAndRef,
    model: modelDocAndRef,
    driver: async (h, observe) => {
        const schemaMod = await loadSchema(observe)
        if (!schemaMod) return
        if (h.op === 'user-ref') {
            observe(
                'userRef',
                outcomeDetailed(() =>
                    h.action === 'omitted'
                        ? schemaMod.userReference()
                        : schemaMod.userReference(
                              (h.action === 'invalid-upper'
                                  ? 'CASCADE'
                                  : h.action === 'invalid-other'
                                    ? 'bad'
                                    : h.action) as UserDeleteAction,
                          ),
                ),
            )
            return
        }
        const id = docIdString(h.docId)
        const rawDef = buildRawDocDef(h)
        const documents = makeOwnNamedObject(id, rawDef)
        const runtimeOpts = {
            documents,
            ...(h.dynamicSource === 'releases-true'
                ? { releases: { enabled: true } }
                : h.dynamicSource === 'releases-false'
                  ? { releases: { enabled: false } }
                  : h.dynamicSource === 'resolve'
                    ? { resolve: () => ({}) }
                    : {}),
        } as unknown as ConsentRuntimeOptions
        observe(
            'docNorm',
            outcomeDetailed(() => {
                const cfg = schemaMod.buildConsentConfig(runtimeOpts)
                const doc = cfg.documents[0]!
                return { inDocMap: cfg.documentMap.get(id) === doc, ...doc }
            }),
        )
    },
    check: traceCheck('schema/user-reference-and-document-normalization'),
    calibrations: [
        {
            name: 'set-null requires required false',
            law: 'schema/user-reference-and-document-normalization',
            history: { constructed: 'user-ref-set-null' },
            corrupt: (trace) => replaceAt(trace, 'userRef', () => ({ returned: {} })),
        },
        {
            name: 'invalid doc id must reject',
            law: 'schema/user-reference-and-document-normalization',
            history: { constructed: 'doc-proto-id-rejected' },
            corrupt: (trace) => replaceAt(trace, 'docNorm', () => ({ returned: null })),
        },
    ],
})

type DocsShape = 'valid' | 'null' | 'array' | 'empty'
type ModelNameKind =
    | 'omitted'
    | 'len-1'
    | 'len-48'
    | 'len-49'
    | 'digit'
    | 'hyphen'
    | 'core-user'
    | 'core-session'
    | 'core-account'
    | 'core-verification'
    | 'core-upper'
    | '__proto__'
    | 'prototype'
    | 'constructor'
type ReleaseModelKind = ModelNameKind | 'same-case-diff'

type OverrideScenario =
    | 'omitted'
    | 'non-plain-arr'
    | 'unknown-key'
    | 'undef-entry'
    | 'entry-str'
    | 'disallowed-req-on-doc'
    | 'disallowed-refs-on-doc'
    | 'non-enum-refs-on-doc'
    | 'disallowed-attr-on-uid'
    | 'col-undef'
    | 'col-len-1'
    | 'col-len-48'
    | 'col-len-49'
    | 'col-1digit'
    | 'col-hyphen'
    | 'col-num'
    | 'collide-id'
    | 'collide-user-snake'
    | 'collide-user-camel'
    | 'collide-created'
    | 'ref-undef-attrs'
    | 'ref-nonplain'
    | 'ref-bad-model'
    | 'ref-bad-field'
    | 'ref-bad-ondelete'
    | 'ref-cascade'
    | 'ref-default-ondelete'
    | 'ref-restrict'
    | 'ref-no-action'
    | 'ref-set-null'
    | 'ref-set-null-req-undef'
    | 'ref-set-null-req-false'
    | 'ref-set-null-req-true'
    | 'ref-cascade-req-false'
    | 'ref-req-nonbool'

type OptionValidityMode =
    | 'all-ok'
    | 'rc-nonplain'
    | 'rc-empty-obj'
    | 'rc-neg-ttl'
    | 'rc-nan-ttl'
    | 'rc-inf-ttl'
    | 'rc-str-ttl'
    | 'rc-zero-max'
    | 'rc-float-max'
    | 'rc-str-max'
    | 'rc-bad-key'
    | 'rc-missing-key-with-ctx-resolve'
    | 'rc-missing-key-ctx-only'
    | 'rc-missing-key-resolve-only'
    | 'bad-ctx'
    | 'bad-resolve'
    | 'bad-on-hook-error'
    | 'bad-impersonation'
    | 'legacy-date-ok'
    | 'legacy-fn-ok'
    | 'legacy-nan'
    | 'legacy-str'
    | 'limits-nonplain'
    | 'limits-maxbytes-0'
    | 'limits-maxbytes-float'
    | 'limits-maxbytes-str'
    | 'limits-maxbatch-0'
    | 'limits-maxbatch-float'
    | 'limits-maxbatch-str'
    | 'signup-nonplain'
    | 'signup-bad-mode'
    | 'signup-mode-off'
    | 'signup-mode-accept'
    | 'signup-mode-require'
    | 'signup-empty-field'
    | 'signup-num-field'
    | 'signup-proto-field'
    | 'signup-prototype-field'
    | 'signup-ctor-field'
    | 'signup-paths-nonarray'
    | 'signup-paths-bad'
    | 'signup-paths-num'
    | 'enforce-nonplain'
    | 'enforce-bad-enabled'
    | 'enforce-bad-auth-session'
    | 'enforce-paths-nonarray'
    | 'enforce-paths-star'
    | 'enforce-double-slash-star'
    | 'enforce-paths-bad'
    | 'enforce-paths-num'
    | 'enforce-exclude-bad'
    | 'enforce-patterns-ok'

type TableAndOptionsHistory =
    | {
          readonly op: 'models'
          readonly docsShape: DocsShape
          readonly consentModel: ModelNameKind
          readonly releaseModel: ReleaseModelKind
          readonly releasesEnabled: boolean
          readonly withCustomFields: boolean
      }
    | {
          readonly op: 'overrides'
          readonly table: 'consent' | 'consentRelease'
          readonly scenario: OverrideScenario
          readonly releasesWithResolve: boolean
          readonly digitCamelCollision: boolean
      }
    | {
          readonly op: 'options'
          readonly mode: OptionValidityMode
      }

const TABLE_STATES = [
    'model-rejected',
    'release-enabled-ok',
    'override-rejected',
    'override-ok',
    'options-ok',
    'options-rejected',
] as const
type TableState = (typeof TABLE_STATES)[number]

const modelStr = (k: ModelNameKind): string | undefined => {
    switch (k) {
        case 'omitted':
            return undefined
        case 'len-1':
            return 'm'
        case 'len-48':
            return `m${'a'.repeat(47)}`
        case 'len-49':
            return `m${'a'.repeat(48)}`
        case 'digit':
            return '1model'
        case 'hyphen':
            return 'bad-name'
        case 'core-user':
            return 'user'
        case 'core-session':
            return 'session'
        case 'core-account':
            return 'account'
        case 'core-verification':
            return 'verification'
        case 'core-upper':
            return 'USER'
        default:
            return k
    }
}

const checkModelName = (name: string | undefined, def: string): string | Error => {
    const out = name ?? def
    if (!/^[a-zA-Z][a-zA-Z0-9_]{0,47}$/u.test(out) || CORE_TABLES.has(out.toLowerCase()) || FORBIDDEN_NAMES.has(out)) {
        return new Error(`Invalid or colliding consent table name: ${out}`)
    }
    return out
}

const tableAndOptionsArb: Arbitrary<TableAndOptionsHistory> = weighted(
    [
        2,
        fc.record({
            op: fc.constant('models' as const),
            docsShape: weighted(
                [4, fc.constant<DocsShape>('valid')],
                [2, fc.constantFrom<DocsShape>('null', 'array', 'empty')],
            ),
            consentModel: fc.constantFrom<ModelNameKind>(
                'omitted',
                'len-1',
                'len-48',
                'len-49',
                'digit',
                'hyphen',
                'core-user',
                'core-session',
                'core-account',
                'core-verification',
                'core-upper',
                '__proto__',
                'prototype',
                'constructor',
            ),
            releaseModel: fc.constantFrom<ReleaseModelKind>(
                'omitted',
                'len-1',
                'len-48',
                'len-49',
                'digit',
                'hyphen',
                'core-user',
                'core-upper',
                '__proto__',
                'same-case-diff',
            ),
            releasesEnabled: fc.boolean(),
            withCustomFields: fc.boolean(),
        }),
    ],
    [
        3,
        fc.record({
            op: fc.constant('overrides' as const),
            table: fc.constantFrom<'consent' | 'consentRelease'>('consent', 'consentRelease'),
            scenario: fc.constantFrom<OverrideScenario>(
                'omitted',
                'non-plain-arr',
                'unknown-key',
                'undef-entry',
                'entry-str',
                'disallowed-req-on-doc',
                'disallowed-refs-on-doc',
                'non-enum-refs-on-doc',
                'disallowed-attr-on-uid',
                'col-undef',
                'col-len-1',
                'col-len-48',
                'col-len-49',
                'col-1digit',
                'col-hyphen',
                'col-num',
                'collide-id',
                'collide-user-snake',
                'collide-user-camel',
                'collide-created',
                'ref-undef-attrs',
                'ref-nonplain',
                'ref-bad-model',
                'ref-bad-field',
                'ref-bad-ondelete',
                'ref-cascade',
                'ref-default-ondelete',
                'ref-restrict',
                'ref-no-action',
                'ref-set-null',
                'ref-set-null-req-undef',
                'ref-set-null-req-false',
                'ref-set-null-req-true',
                'ref-cascade-req-false',
                'ref-req-nonbool',
            ),
            releasesWithResolve: fc.boolean(),
            digitCamelCollision: fc.boolean(),
        }),
    ],
    [
        4,
        fc.record({
            op: fc.constant('options' as const),
            mode: fc.constantFrom<OptionValidityMode>(
                'all-ok',
                'rc-nonplain',
                'rc-empty-obj',
                'rc-neg-ttl',
                'rc-nan-ttl',
                'rc-inf-ttl',
                'rc-str-ttl',
                'rc-zero-max',
                'rc-float-max',
                'rc-str-max',
                'rc-bad-key',
                'rc-missing-key-with-ctx-resolve',
                'rc-missing-key-ctx-only',
                'rc-missing-key-resolve-only',
                'bad-ctx',
                'bad-resolve',
                'bad-on-hook-error',
                'bad-impersonation',
                'legacy-date-ok',
                'legacy-fn-ok',
                'legacy-nan',
                'legacy-str',
                'limits-nonplain',
                'limits-maxbytes-0',
                'limits-maxbytes-float',
                'limits-maxbytes-str',
                'limits-maxbatch-0',
                'limits-maxbatch-float',
                'limits-maxbatch-str',
                'signup-nonplain',
                'signup-bad-mode',
                'signup-mode-off',
                'signup-mode-accept',
                'signup-mode-require',
                'signup-empty-field',
                'signup-num-field',
                'signup-proto-field',
                'signup-prototype-field',
                'signup-ctor-field',
                'signup-paths-nonarray',
                'signup-paths-bad',
                'signup-paths-num',
                'enforce-nonplain',
                'enforce-bad-enabled',
                'enforce-bad-auth-session',
                'enforce-paths-nonarray',
                'enforce-paths-star',
                'enforce-double-slash-star',
                'enforce-paths-bad',
                'enforce-paths-num',
                'enforce-exclude-bad',
                'enforce-patterns-ok',
            ),
        }),
    ],
)

function buildOverrideFields(table: 'consent' | 'consentRelease', s: OverrideScenario): unknown {
    switch (s) {
        case 'omitted':
            return undefined
        case 'non-plain-arr':
            return []
        case 'unknown-key':
            return { unknownField: {} }
        case 'undef-entry':
            return { document: undefined }
        case 'entry-str':
            return { document: 'bad' }
        case 'disallowed-req-on-doc':
            return { document: { required: false } }
        case 'disallowed-refs-on-doc':
            return { document: { references: 'bad' } }
        case 'non-enum-refs-on-doc': {
            const entry: Record<string, unknown> = { fieldName: 'd' }
            Object.defineProperty(entry, 'references', { value: 'bad', enumerable: false })
            return { document: entry }
        }
        case 'disallowed-attr-on-uid':
            return table === 'consent' ? { userId: { type: 'string' } } : { version: { type: 'string' } }
        case 'col-undef':
            return { document: { fieldName: undefined } }
        case 'col-len-1':
            return { document: { fieldName: 'd' } }
        case 'col-len-48':
            return { document: { fieldName: `d${'a'.repeat(47)}` } }
        case 'col-len-49':
            return { document: { fieldName: `d${'a'.repeat(48)}` } }
        case 'col-1digit':
            return { document: { fieldName: '1doc' } }
        case 'col-hyphen':
            return { document: { fieldName: 'doc-col' } }
        case 'col-num':
            return { document: { fieldName: 123 } }
        case 'collide-id':
            return { document: { fieldName: 'ID' } }
        case 'collide-user-snake':
            return table === 'consent'
                ? { document: { fieldName: 'user_id' } }
                : { document: { fieldName: 'effective_at' } }
        case 'collide-user-camel':
            return table === 'consent'
                ? { document: { fieldName: 'UserId' } }
                : { document: { fieldName: 'EnforceAt' } }
        case 'collide-created':
            return { document: { fieldName: 'created_at' } }
        case 'ref-undef-attrs':
            return table === 'consent' ? { userId: { references: undefined, required: undefined } } : undefined
        case 'ref-nonplain':
            return table === 'consent' ? { userId: { references: 'user' } } : undefined
        case 'ref-bad-model':
            return table === 'consent' ? { userId: { references: { model: 'account', field: 'id' } } } : undefined
        case 'ref-bad-field':
            return table === 'consent' ? { userId: { references: { model: 'user', field: 'email' } } } : undefined
        case 'ref-bad-ondelete':
            return table === 'consent'
                ? { userId: { references: { model: 'user', field: 'id', onDelete: 'drop' } } }
                : undefined
        case 'ref-cascade':
            return table === 'consent'
                ? { userId: { references: { model: 'user', field: 'id', onDelete: 'cascade' } } }
                : undefined
        case 'ref-default-ondelete':
            return table === 'consent' ? { userId: { references: { model: 'user', field: 'id' } } } : undefined
        case 'ref-restrict':
            return table === 'consent'
                ? { userId: { references: { model: 'user', field: 'id', onDelete: 'restrict' } } }
                : undefined
        case 'ref-no-action':
            return table === 'consent'
                ? { userId: { references: { model: 'user', field: 'id', onDelete: 'no action' } } }
                : undefined
        case 'ref-set-null':
            return table === 'consent'
                ? { userId: { references: { model: 'user', field: 'id', onDelete: 'set null' } } }
                : undefined
        case 'ref-set-null-req-undef':
            return table === 'consent'
                ? { userId: { references: { model: 'user', field: 'id', onDelete: 'set null' }, required: undefined } }
                : undefined
        case 'ref-set-null-req-false':
            return table === 'consent'
                ? { userId: { references: { model: 'user', field: 'id', onDelete: 'set null' }, required: false } }
                : undefined
        case 'ref-set-null-req-true':
            return table === 'consent'
                ? { userId: { references: { model: 'user', field: 'id', onDelete: 'set null' }, required: true } }
                : undefined
        case 'ref-cascade-req-false':
            return table === 'consent'
                ? { userId: { references: { model: 'user', field: 'id', onDelete: 'cascade' }, required: false } }
                : undefined
        case 'ref-req-nonbool':
            return table === 'consent' ? { userId: { required: 'yes' } } : undefined
        default: {
            const impossible: never = s
            throw new Error(`Unhandled override scenario: ${String(impossible)}`)
        }
    }
}

function buildOptionsForMode(mode: OptionValidityMode): Record<string, unknown> {
    const base: Record<string, unknown> = { documents: { terms: { version: '1' } } }
    switch (mode) {
        case 'all-ok':
            return {
                ...base,
                context: () => ({ region: 'US' }),
                resolve: () => ({}),
                resolveCache: { ttlMs: 0, maxEntries: 1, key: () => 'US' },
                onHookError: () => {},
                allowImpersonation: false,
                legacyAcceptedAt: new Date(1000),
                limits: { maxBytes: 1, maxBatch: 1 },
                signup: { mode: 'require', field: 'consent', paths: ['/sign-up/email'] },
                enforce: {
                    enabled: true,
                    authoritativeSession: true,
                    paths: ['/*', '/api/*', '/custom*', '/exact', /^\/re$/u],
                    excludePaths: ['/public/*'],
                },
            }
        case 'rc-nonplain':
            return { ...base, resolveCache: 'bad' }
        case 'rc-empty-obj':
            return { ...base, resolveCache: {} }
        case 'rc-neg-ttl':
            return { ...base, resolveCache: { ttlMs: -1 } }
        case 'rc-nan-ttl':
            return { ...base, resolveCache: { ttlMs: Number.NaN } }
        case 'rc-inf-ttl':
            return { ...base, resolveCache: { ttlMs: Number.POSITIVE_INFINITY } }
        case 'rc-str-ttl':
            return { ...base, resolveCache: { ttlMs: '10' } }
        case 'rc-zero-max':
            return { ...base, resolveCache: { ttlMs: 10, maxEntries: 0 } }
        case 'rc-float-max':
            return { ...base, resolveCache: { ttlMs: 10, maxEntries: 1.5 } }
        case 'rc-str-max':
            return { ...base, resolveCache: { ttlMs: 10, maxEntries: '2' } }
        case 'rc-bad-key':
            return { ...base, resolveCache: { ttlMs: 10, key: 'k' } }
        case 'rc-missing-key-with-ctx-resolve':
            return { ...base, context: () => ({}), resolve: () => ({}), resolveCache: { ttlMs: 10 } }
        case 'rc-missing-key-ctx-only':
            return { ...base, context: () => ({}), resolveCache: { ttlMs: 10 } }
        case 'rc-missing-key-resolve-only':
            return { ...base, resolve: () => ({}), resolveCache: { ttlMs: 10 } }
        case 'bad-ctx':
            return { ...base, context: 'bad' }
        case 'bad-resolve':
            return { ...base, resolve: 'bad' }
        case 'bad-on-hook-error':
            return { ...base, onHookError: 'bad' }
        case 'bad-impersonation':
            return { ...base, allowImpersonation: 'yes' }
        case 'legacy-date-ok':
            return { ...base, legacyAcceptedAt: new Date(500) }
        case 'legacy-fn-ok':
            return { ...base, legacyAcceptedAt: () => null }
        case 'legacy-nan':
            return { ...base, legacyAcceptedAt: new Date(Number.NaN) }
        case 'legacy-str':
            return { ...base, legacyAcceptedAt: '2026-01-01' }
        case 'limits-nonplain':
            return { ...base, limits: 'bad' }
        case 'limits-maxbytes-0':
            return { ...base, limits: { maxBytes: 0 } }
        case 'limits-maxbytes-float':
            return { ...base, limits: { maxBytes: 1.5 } }
        case 'limits-maxbytes-str':
            return { ...base, limits: { maxBytes: '10' } }
        case 'limits-maxbatch-0':
            return { ...base, limits: { maxBatch: 0 } }
        case 'limits-maxbatch-float':
            return { ...base, limits: { maxBatch: 1.5 } }
        case 'limits-maxbatch-str':
            return { ...base, limits: { maxBatch: '10' } }
        case 'signup-nonplain':
            return { ...base, signup: [] }
        case 'signup-bad-mode':
            return { ...base, signup: { mode: 'invalid' } }
        case 'signup-mode-off':
            return { ...base, signup: { mode: 'off' } }
        case 'signup-mode-accept':
            return { ...base, signup: { mode: 'accept' } }
        case 'signup-mode-require':
            return { ...base, signup: { mode: 'require' } }
        case 'signup-empty-field':
            return { ...base, signup: { field: '' } }
        case 'signup-num-field':
            return { ...base, signup: { field: 123 } }
        case 'signup-proto-field':
            return { ...base, signup: { field: '__proto__' } }
        case 'signup-prototype-field':
            return { ...base, signup: { field: 'prototype' } }
        case 'signup-ctor-field':
            return { ...base, signup: { field: 'constructor' } }
        case 'signup-paths-nonarray':
            return { ...base, signup: { paths: '/sign-up/email' } }
        case 'signup-paths-bad':
            return { ...base, signup: { paths: ['//evil.com'] } }
        case 'signup-paths-num':
            return { ...base, signup: { paths: [123] } }
        case 'enforce-nonplain':
            return { ...base, enforce: 'yes' }
        case 'enforce-bad-enabled':
            return { ...base, enforce: { enabled: 'yes' } }
        case 'enforce-bad-auth-session':
            return { ...base, enforce: { authoritativeSession: 1 } }
        case 'enforce-paths-nonarray':
            return { ...base, enforce: { paths: '/api' } }
        case 'enforce-paths-star':
            return { ...base, enforce: { paths: ['*'] } }
        case 'enforce-double-slash-star':
            return { ...base, enforce: { paths: ['//*'] } }
        case 'enforce-paths-bad':
            return { ...base, enforce: { paths: ['//evil'] } }
        case 'enforce-paths-num':
            return { ...base, enforce: { paths: [123] } }
        case 'enforce-exclude-bad':
            return { ...base, enforce: { excludePaths: ['no-slash'] } }
        case 'enforce-patterns-ok':
            return { ...base, enforce: { paths: ['/*', '/a/*', '/a*', '/a', /^\/x/u], excludePaths: ['/*', '/b'] } }
        default: {
            const impossible: never = mode
            throw new Error(`Unhandled option validity mode: ${String(impossible)}`)
        }
    }
}

const EXPECTED_CONSENT_FIELDS_SUMMARY = {
    userId: {
        type: 'string',
        required: true,
        references: { model: 'user', field: 'id', onDelete: 'cascade' },
        hasOutputTransform: false,
    },
    document: { type: 'string', required: true, hasOutputTransform: false },
    version: { type: 'string', required: true, hasOutputTransform: false },
    action: { type: 'string', required: true, hasOutputTransform: false },
    variant: { type: 'string', required: false, hasOutputTransform: false },
    revision: { type: 'string', required: false, hasOutputTransform: false },
    createdAt: { type: 'date', required: true, hasOutputTransform: false },
}

const EXPECTED_RELEASE_FIELDS_SUMMARY = {
    document: { type: 'string', required: true, hasOutputTransform: false },
    version: { type: 'string', required: true, hasOutputTransform: false },
    revision: { type: 'string', required: false, hasOutputTransform: false },
    revisions: { type: 'json', required: false, hasOutputTransform: true },
    effectiveAt: { type: 'date', required: true, hasOutputTransform: false },
    enforceAt: { type: 'date', required: false, hasOutputTransform: false },
    createdAt: { type: 'date', required: true, hasOutputTransform: false },
}

function summarizeSchemaFields(
    fields: Record<
        string,
        {
            type: unknown
            required?: boolean
            fieldName?: string
            references?: unknown
            transform?: { output?: unknown }
        }
    >,
) {
    const out: Record<string, unknown> = {}
    for (const [k, f] of Object.entries(fields)) {
        out[k] = {
            type: f.type,
            required: f.required,
            ...(f.fieldName !== undefined ? { fieldName: f.fieldName } : {}),
            ...(f.references !== undefined ? { references: f.references } : {}),
            hasOutputTransform: typeof f.transform?.output === 'function',
        }
    }
    return out
}

function modelTableAndOptions(h: TableAndOptionsHistory): readonly Entry[] {
    if (h.op === 'models') {
        if (h.docsShape === 'null' || h.docsShape === 'array') {
            return errCp('config', 'consent() requires a documents object')
        }
        if (h.docsShape === 'empty') {
            return errCp('config', 'consent() requires at least one declared document')
        }
        const cModel = checkModelName(modelStr(h.consentModel), 'consent')
        if (cModel instanceof Error) return errCp('config', cModel.message)
        const expectedConsentFields = {
            ...EXPECTED_CONSENT_FIELDS_SUMMARY,
            ...(h.withCustomFields ? { note: { type: 'string', required: false, hasOutputTransform: false } } : {}),
        }
        const consentFieldKeys = h.withCustomFields ? ['note'] : []
        if (!h.releasesEnabled) {
            return [
                [
                    'config',
                    {
                        returned: {
                            consentModelName: cModel,
                            consentSchemaModelName: cModel,
                            releasesEnabled: false,
                            releaseModelName: undefined,
                            hasReleaseSchema: false,
                            revisionsDecoded: null,
                            documentMapKeys: ['terms'],
                            consentFieldKeys,
                            releaseFieldKeys: [],
                            consentSchemaFields: expectedConsentFields,
                            consentIndexes: [
                                { fields: ['userId', 'document', 'createdAt'] },
                                { fields: ['userId', 'createdAt'] },
                            ],
                        },
                    },
                ],
            ]
        }
        const rawRel = h.releaseModel === 'same-case-diff' ? cModel.toUpperCase() : modelStr(h.releaseModel)
        const rModel = checkModelName(rawRel, 'consentRelease')
        if (rModel instanceof Error) return errCp('config', rModel.message)
        if (rModel.toLowerCase() === cModel.toLowerCase()) {
            return errCp('config', `Colliding consent and consentRelease model names: ${rModel}`)
        }
        const expectedReleaseFields = {
            ...EXPECTED_RELEASE_FIELDS_SUMMARY,
            ...(h.withCustomFields ? { tag: { type: 'string', required: false, hasOutputTransform: false } } : {}),
        }
        const releaseFieldKeys = h.withCustomFields ? ['tag'] : []
        return [
            [
                'config',
                {
                    returned: {
                        consentModelName: cModel,
                        consentSchemaModelName: cModel,
                        releasesEnabled: true,
                        releaseModelName: rModel,
                        releaseSchemaModelName: rModel,
                        hasReleaseSchema: true,
                        revisionsDecoded: { en: 'h1' },
                        documentMapKeys: ['terms'],
                        consentFieldKeys,
                        releaseFieldKeys,
                        consentSchemaFields: expectedConsentFields,
                        releaseSchemaFields: expectedReleaseFields,
                        consentIndexes: [
                            { fields: ['userId', 'document', 'createdAt'] },
                            { fields: ['userId', 'createdAt'] },
                        ],
                        releaseIndexes: [
                            { fields: ['document', 'version'], unique: true },
                            { fields: ['document', 'effectiveAt'] },
                        ],
                    },
                },
            ],
        ]
    }

    if (h.op === 'overrides') {
        const label = h.table
        if (h.digitCamelCollision) {
            return errCp('override', `Colliding ${label} column mapping for version: a1B`)
        }
        const s = h.scenario
        if (s === 'non-plain-arr') return errCp('override', `Invalid ${label} schema fields`)
        if (s === 'unknown-key') return errCp('override', `Invalid ${label} schema field: unknownField`)
        if (s === 'entry-str') return errCp('override', `Invalid ${label} schema field override: document`)
        if (s === 'disallowed-req-on-doc')
            return errCp('override', `Unsupported ${label} base field override attribute required on document`)
        if (s === 'disallowed-refs-on-doc')
            return errCp('override', `Unsupported ${label} base field override attribute references on document`)
        if (s === 'disallowed-attr-on-uid') {
            return errCp(
                'override',
                `Unsupported ${label} base field override attribute type on ${label === 'consent' ? 'userId' : 'version'}`,
            )
        }
        if (s === 'col-len-49' || s === 'col-1digit' || s === 'col-hyphen' || s === 'col-num') {
            return errCp('override', `Invalid ${label} column mapping for document`)
        }
        if (
            label === 'consent' &&
            (s === 'ref-nonplain' || s === 'ref-bad-model' || s === 'ref-bad-field' || s === 'ref-bad-ondelete')
        ) {
            return errCp('override', 'Consent userId must reference user.id with a supported onDelete action')
        }
        if (label === 'consent' && s === 'ref-req-nonbool') {
            return errCp('override', 'Consent userId.required must be a boolean')
        }
        if (label === 'consent' && s === 'ref-set-null-req-true') {
            return errCp('override', 'Consent userId cannot be required when onDelete is set null')
        }
        if (s === 'collide-id') return errCp('override', `Colliding ${label} column mapping for document: ID`)
        if (s === 'collide-user-snake') {
            return errCp(
                'override',
                `Colliding ${label} column mapping for ${label === 'consent' ? 'document: user_id' : 'effectiveAt: effectiveAt'}`,
            )
        }
        if (s === 'collide-user-camel') {
            return errCp(
                'override',
                `Colliding ${label} column mapping for ${label === 'consent' ? 'document: UserId' : 'enforceAt: enforceAt'}`,
            )
        }
        if (s === 'collide-created')
            return errCp('override', `Colliding ${label} column mapping for createdAt: createdAt`)
        if (label === 'consentRelease' && h.releasesWithResolve) {
            return errCp('override', 'consentRelease fields do not support resolve: extra')
        }
        const expectedCol =
            s === 'col-len-1' || s === 'non-enum-refs-on-doc'
                ? 'd'
                : s === 'col-len-48'
                  ? `d${'a'.repeat(47)}`
                  : undefined
        const expectedUserReq =
            label === 'consent'
                ? !(
                      s === 'ref-set-null' ||
                      s === 'ref-set-null-req-undef' ||
                      s === 'ref-set-null-req-false' ||
                      s === 'ref-cascade-req-false'
                  )
                : null
        const expectedOnDelete =
            label === 'consent'
                ? s === 'ref-set-null' || s === 'ref-set-null-req-undef' || s === 'ref-set-null-req-false'
                    ? 'set null'
                    : s === 'ref-restrict'
                      ? 'restrict'
                      : s === 'ref-no-action'
                        ? 'no action'
                        : 'cascade'
                : null
        const expectedUserRefs = label === 'consent' ? { model: 'user', field: 'id', onDelete: expectedOnDelete } : null
        return [
            [
                'override',
                {
                    returned: {
                        docFieldName: expectedCol,
                        userIdRequired: expectedUserReq,
                        userIdOnDelete: expectedOnDelete,
                        userIdReferences: expectedUserRefs,
                        fieldNamesMatch: BASE_CONSENT_KEYS.size === 7 && BASE_RELEASE_KEYS.size === 7,
                    },
                },
            ],
        ]
    }

    switch (h.mode) {
        case 'all-ok':
        case 'rc-missing-key-ctx-only':
        case 'rc-missing-key-resolve-only':
        case 'legacy-date-ok':
        case 'legacy-fn-ok':
        case 'signup-mode-off':
        case 'signup-mode-accept':
        case 'signup-mode-require':
        case 'enforce-patterns-ok':
            return [['options', { returned: { ok: true } }]]
        case 'rc-nonplain':
        case 'rc-empty-obj':
        case 'rc-neg-ttl':
        case 'rc-nan-ttl':
        case 'rc-inf-ttl':
        case 'rc-str-ttl':
            return errCp('options', 'consent() resolveCache.ttlMs must be a finite non-negative number')
        case 'rc-zero-max':
        case 'rc-float-max':
        case 'rc-str-max':
            return errCp('options', 'consent() resolveCache.maxEntries must be a positive integer')
        case 'rc-bad-key':
            return errCp('options', 'consent() resolveCache.key must be a function')
        case 'rc-missing-key-with-ctx-resolve':
            return errCp(
                'options',
                'consent() requires resolveCache.key when both context and resolve are configured with resolveCache',
            )
        case 'bad-ctx':
            return errCp('options', 'consent() context must be a function')
        case 'bad-resolve':
            return errCp('options', 'consent() resolve must be a function')
        case 'bad-on-hook-error':
            return errCp('options', 'consent() onHookError must be a function')
        case 'bad-impersonation':
            return errCp('options', 'consent() allowImpersonation must be a boolean')
        case 'legacy-nan':
        case 'legacy-str':
            return errCp('options', 'consent() legacyAcceptedAt must be a finite Date or function')
        case 'limits-nonplain':
            return errCp('options', 'consent() limits must be an object')
        case 'limits-maxbytes-0':
        case 'limits-maxbytes-float':
        case 'limits-maxbytes-str':
            return errCp('options', 'consent() limits.maxBytes must be a positive integer')
        case 'limits-maxbatch-0':
        case 'limits-maxbatch-float':
        case 'limits-maxbatch-str':
            return errCp('options', 'consent() limits.maxBatch must be a positive integer')
        case 'signup-nonplain':
            return errCp('options', 'consent() signup must be an object')
        case 'signup-bad-mode':
            return errCp('options', 'consent() signup.mode must be off, accept, or require')
        case 'signup-empty-field':
        case 'signup-num-field':
        case 'signup-proto-field':
        case 'signup-prototype-field':
        case 'signup-ctor-field':
            return errCp('options', 'consent() signup.field must be a safe non-empty string')
        case 'signup-paths-nonarray':
        case 'signup-paths-bad':
        case 'signup-paths-num':
            return errCp('options', 'consent() signup.paths must contain valid relative paths')
        case 'enforce-nonplain':
            return errCp('options', 'consent() enforce must be an object')
        case 'enforce-bad-enabled':
            return errCp('options', 'consent() enforce.enabled must be a boolean')
        case 'enforce-bad-auth-session':
            return errCp('options', 'consent() enforce.authoritativeSession must be a boolean')
        case 'enforce-paths-nonarray':
        case 'enforce-paths-star':
        case 'enforce-double-slash-star':
        case 'enforce-paths-bad':
        case 'enforce-paths-num':
            return errCp('options', 'consent() enforce.paths must contain valid relative path patterns or RegExps')
        case 'enforce-exclude-bad':
            return errCp(
                'options',
                'consent() enforce.excludePaths must contain valid relative path patterns or RegExps',
            )
        default: {
            const impossible: never = h.mode
            throw new Error(`Unhandled option validity mode: ${String(impossible)}`)
        }
    }
}

function reachTableAndOptions(h: TableAndOptionsHistory): readonly TableState[] {
    const out = modelTableAndOptions(h)[0]![1] as { threw?: string; returned?: { releasesEnabled?: boolean } }
    if (h.op === 'models') {
        if (out.threw) return ['model-rejected']
        return out.returned?.releasesEnabled ? ['release-enabled-ok'] : []
    }
    if (h.op === 'overrides') return [out.threw ? 'override-rejected' : 'override-ok']
    return [out.threw ? 'options-rejected' : 'options-ok']
}

oracleProperty<TableAndOptionsHistory, readonly Entry[]>({
    id: 'schema/tables-overrides-and-runtime-options',
    owns: ['packages/better-consent/src/schema.ts'],
    law: {
        statement:
            'buildConsentConfig rejects empty/non-plain documents, invalid/core/colliding model names, invalid overrides/column collisions/set-null-required, release field resolve, and invalid runtime options while wrapping release revisions JSON output.',
        authority: 'Spec §2 Schema Overrides & Runtime Option Validation.',
        limits: 'Drives buildConsentConfig directly.',
    },
    histories: {
        arbitrary: tableAndOptionsArb,
        runs: 260,
        fixedSeeds: SEEDS,
        states: TABLE_STATES,
        constructed: [
            {
                name: 'releases-enabled-and-decoded',
                enters: ['release-enabled-ok'],
                build: () => ({
                    op: 'models',
                    docsShape: 'valid',
                    consentModel: 'len-48',
                    releaseModel: 'len-1',
                    releasesEnabled: true,
                    withCustomFields: false,
                }),
            },
            {
                name: 'releases-omitted-schema-and-custom-fields',
                enters: ['release-enabled-ok'],
                build: () => ({
                    op: 'models',
                    docsShape: 'valid',
                    consentModel: 'omitted',
                    releaseModel: 'omitted',
                    releasesEnabled: true,
                    withCustomFields: true,
                }),
            },
            {
                name: 'releases-consent-model-only-schema',
                enters: ['release-enabled-ok'],
                build: () => ({
                    op: 'models',
                    docsShape: 'valid',
                    consentModel: 'len-1',
                    releaseModel: 'omitted',
                    releasesEnabled: true,
                    withCustomFields: false,
                }),
            },
            {
                name: 'release-model-same-case-collides',
                enters: ['model-rejected'],
                build: () => ({
                    op: 'models',
                    docsShape: 'valid',
                    consentModel: 'len-48',
                    releaseModel: 'same-case-diff',
                    releasesEnabled: true,
                    withCustomFields: false,
                }),
            },
            {
                name: 'digit-camel-col-collision',
                enters: ['override-rejected'],
                build: () => ({
                    op: 'overrides',
                    table: 'consent',
                    scenario: 'omitted',
                    releasesWithResolve: false,
                    digitCamelCollision: true,
                }),
            },
            {
                name: 'override-set-null-ok',
                enters: ['override-ok'],
                build: () => ({
                    op: 'overrides',
                    table: 'consent',
                    scenario: 'ref-set-null',
                    releasesWithResolve: false,
                    digitCamelCollision: false,
                }),
            },
            {
                name: 'override-set-null-req-false-ok',
                enters: ['override-ok'],
                build: () => ({
                    op: 'overrides',
                    table: 'consent',
                    scenario: 'ref-set-null-req-false',
                    releasesWithResolve: false,
                    digitCamelCollision: false,
                }),
            },
            {
                name: 'override-set-null-req-undef-ok',
                enters: ['override-ok'],
                build: () => ({
                    op: 'overrides',
                    table: 'consent',
                    scenario: 'ref-set-null-req-undef',
                    releasesWithResolve: false,
                    digitCamelCollision: false,
                }),
            },
            {
                name: 'override-non-enum-refs-ok',
                enters: ['override-ok'],
                build: () => ({
                    op: 'overrides',
                    table: 'consent',
                    scenario: 'non-enum-refs-on-doc',
                    releasesWithResolve: false,
                    digitCamelCollision: false,
                }),
            },
            {
                name: 'override-cascade-ok',
                enters: ['override-ok'],
                build: () => ({
                    op: 'overrides',
                    table: 'consent',
                    scenario: 'ref-cascade',
                    releasesWithResolve: false,
                    digitCamelCollision: false,
                }),
            },
            {
                name: 'override-unknown-key-rejected',
                enters: ['override-rejected'],
                build: () => ({
                    op: 'overrides',
                    table: 'consent',
                    scenario: 'unknown-key',
                    releasesWithResolve: false,
                    digitCamelCollision: false,
                }),
            },
            {
                name: 'override-undef-entry-ok',
                enters: ['override-ok'],
                build: () => ({
                    op: 'overrides',
                    table: 'consent',
                    scenario: 'undef-entry',
                    releasesWithResolve: false,
                    digitCamelCollision: false,
                }),
            },
            {
                name: 'override-entry-str-rejected',
                enters: ['override-rejected'],
                build: () => ({
                    op: 'overrides',
                    table: 'consent',
                    scenario: 'entry-str',
                    releasesWithResolve: false,
                    digitCamelCollision: false,
                }),
            },
            {
                name: 'override-disallowed-req-doc-rejected',
                enters: ['override-rejected'],
                build: () => ({
                    op: 'overrides',
                    table: 'consent',
                    scenario: 'disallowed-req-on-doc',
                    releasesWithResolve: false,
                    digitCamelCollision: false,
                }),
            },
            {
                name: 'override-disallowed-refs-doc-rejected',
                enters: ['override-rejected'],
                build: () => ({
                    op: 'overrides',
                    table: 'consent',
                    scenario: 'disallowed-refs-on-doc',
                    releasesWithResolve: false,
                    digitCamelCollision: false,
                }),
            },
            {
                name: 'override-req-nonbool-rejected',
                enters: ['override-rejected'],
                build: () => ({
                    op: 'overrides',
                    table: 'consent',
                    scenario: 'ref-req-nonbool',
                    releasesWithResolve: false,
                    digitCamelCollision: false,
                }),
            },
            {
                name: 'override-set-null-req-true-rejected',
                enters: ['override-rejected'],
                build: () => ({
                    op: 'overrides',
                    table: 'consent',
                    scenario: 'ref-set-null-req-true',
                    releasesWithResolve: false,
                    digitCamelCollision: false,
                }),
            },
            {
                name: 'options-all-valid',
                enters: ['options-ok'],
                build: () => ({ op: 'options', mode: 'all-ok' }),
            },
            {
                name: 'options-rc-missing-key-rejected',
                enters: ['options-rejected'],
                build: () => ({ op: 'options', mode: 'rc-missing-key-with-ctx-resolve' }),
            },
            {
                name: 'options-rc-empty-rejected',
                enters: ['options-rejected'],
                build: () => ({ op: 'options', mode: 'rc-empty-obj' }),
            },
            {
                name: 'options-limits-nonplain-rejected',
                enters: ['options-rejected'],
                build: () => ({ op: 'options', mode: 'limits-nonplain' }),
            },
            {
                name: 'options-signup-paths-bad-rejected',
                enters: ['options-rejected'],
                build: () => ({ op: 'options', mode: 'signup-paths-bad' }),
            },
            {
                name: 'options-enforce-bad-enabled-rejected',
                enters: ['options-rejected'],
                build: () => ({ op: 'options', mode: 'enforce-bad-enabled' }),
            },
            {
                name: 'options-enforce-bad-auth-session-rejected',
                enters: ['options-rejected'],
                build: () => ({ op: 'options', mode: 'enforce-bad-auth-session' }),
            },
            {
                name: 'options-enforce-double-slash-star-rejected',
                enters: ['options-rejected'],
                build: () => ({ op: 'options', mode: 'enforce-double-slash-star' }),
            },
            {
                name: 'options-bad-impersonation-rejected',
                enters: ['options-rejected'],
                build: () => ({ op: 'options', mode: 'bad-impersonation' }),
            },
        ],
    },
    reached: reachTableAndOptions,
    model: modelTableAndOptions,
    driver: async (h, observe) => {
        const schemaMod = await loadSchema(observe)
        if (!schemaMod) return

        if (h.op === 'models') {
            const cName = modelStr(h.consentModel)
            const rName =
                h.releaseModel === 'same-case-diff' ? (cName ?? 'consent').toUpperCase() : modelStr(h.releaseModel)
            const opts = {
                documents:
                    h.docsShape === 'null'
                        ? null
                        : h.docsShape === 'array'
                          ? []
                          : h.docsShape === 'empty'
                            ? {}
                            : { terms: { version: '1' } },
                ...(h.withCustomFields ? { fields: { note: { type: 'string', required: false } } } : {}),
                ...(h.releasesEnabled
                    ? {
                          releases: {
                              enabled: true,
                              ...(h.withCustomFields ? { fields: { tag: { type: 'string', required: false } } } : {}),
                          },
                      }
                    : {}),
                ...(cName !== undefined || rName !== undefined
                    ? {
                          schema: {
                              ...(cName !== undefined ? { consent: { modelName: cName } } : {}),
                              ...(rName !== undefined ? { consentRelease: { modelName: rName } } : {}),
                          },
                      }
                    : {}),
            } as unknown as ConsentRuntimeOptions
            observe(
                'config',
                await settledSchemaDetailed(async () => {
                    const cfg = schemaMod.buildConsentConfig(opts)
                    const consentFieldsMap = cfg.schema.consent!.fields as unknown as Record<
                        string,
                        {
                            type: unknown
                            required?: boolean
                            fieldName?: string
                            references?: unknown
                            transform?: { output?: unknown }
                        }
                    >
                    const relFields = cfg.schema.consentRelease?.fields as
                        | Record<
                              string,
                              {
                                  type: unknown
                                  required?: boolean
                                  fieldName?: string
                                  references?: unknown
                                  transform?: { output?: (v: unknown) => Promise<unknown> }
                              }
                          >
                        | undefined
                    const revOut = relFields?.revisions?.transform?.output
                        ? await relFields.revisions.transform.output('{"en":"h1"}')
                        : null
                    return {
                        consentModelName: cfg.consentModelName,
                        consentSchemaModelName: cfg.schema.consent?.modelName,
                        releasesEnabled: cfg.releasesEnabled,
                        releaseModelName: cfg.releaseModelName,
                        ...(cfg.schema.consentRelease
                            ? { releaseSchemaModelName: cfg.schema.consentRelease.modelName }
                            : {}),
                        hasReleaseSchema: Boolean(cfg.schema.consentRelease),
                        revisionsDecoded: revOut,
                        documentMapKeys: [...cfg.documentMap.keys()],
                        consentFieldKeys: Object.keys(cfg.consentFields),
                        releaseFieldKeys: Object.keys(cfg.releaseFields),
                        consentSchemaFields: summarizeSchemaFields(consentFieldsMap),
                        ...(relFields ? { releaseSchemaFields: summarizeSchemaFields(relFields) } : {}),
                        consentIndexes: cfg.schema.consent!.indexes,
                        ...(cfg.schema.consentRelease ? { releaseIndexes: cfg.schema.consentRelease.indexes } : {}),
                    }
                }),
            )
            return
        }

        if (h.op === 'overrides') {
            const fieldsOverride = h.digitCamelCollision
                ? { document: { fieldName: 'a1_b' }, version: { fieldName: 'a1B' } }
                : buildOverrideFields(h.table, h.scenario)
            const opts = {
                documents: { terms: { version: '1' } },
                ...(h.table === 'consentRelease'
                    ? {
                          releases: {
                              enabled: true,
                              ...(h.releasesWithResolve
                                  ? { fields: { extra: { type: 'string', resolve: () => 'x' } } }
                                  : {}),
                          },
                      }
                    : {}),
                schema:
                    h.table === 'consent'
                        ? { consent: { fields: fieldsOverride } }
                        : { consentRelease: { fields: fieldsOverride } },
            } as unknown as ConsentRuntimeOptions
            observe(
                'override',
                outcomeDetailed(() => {
                    const cfg = schemaMod.buildConsentConfig(opts)
                    const tbl = h.table === 'consent' ? cfg.schema.consent! : cfg.schema.consentRelease!
                    const uid = tbl.fields.userId as
                        | { required?: boolean; references?: { onDelete?: string } }
                        | undefined
                    const docAttr = tbl.fields.document as { fieldName?: string }
                    return {
                        docFieldName: docAttr.fieldName,
                        userIdRequired: uid?.required ?? null,
                        userIdOnDelete: uid?.references?.onDelete ?? null,
                        userIdReferences: uid?.references ?? null,
                        fieldNamesMatch: Object.keys(tbl.fields).length === 7,
                    }
                }),
            )
            return
        }

        const opts = buildOptionsForMode(h.mode) as unknown as ConsentRuntimeOptions
        observe(
            'options',
            outcomeDetailed(() => {
                schemaMod.buildConsentConfig(opts)
                return { ok: true }
            }),
        )
    },
    check: traceCheck('schema/tables-overrides-and-runtime-options'),
    calibrations: [
        {
            name: 'colliding release model must fail',
            law: 'schema/tables-overrides-and-runtime-options',
            history: { constructed: 'release-model-same-case-collides' },
            corrupt: (trace) => replaceAt(trace, 'config', () => ({ returned: {} })),
        },
        {
            name: 'resolveCache missing key with context and resolve must fail',
            law: 'schema/tables-overrides-and-runtime-options',
            history: { constructed: 'options-rc-missing-key-rejected' },
            corrupt: (trace) => replaceAt(trace, 'options', () => ({ returned: { ok: true } })),
        },
    ],
})
