import { BetterFetchError, type BetterFetchOption } from '@better-fetch/fetch'
/*
This oracle owns HTTP Date-path wire transport (`packages/better-consent/src/wire.ts`), client
request matching and fetch interception (`packages/better-consent/src/client-transport.ts`), and
Nanostores `$sessionSignal` state isolation + route exemption helpers (`packages/better-consent/src/client.ts`).

```ts
const header = encodeConsentDates(payload)
const revived = parseConsentTransport(JSON.stringify(payload), decodeConsentDates(header))
isConsentRequest('/api/auth/consent/status', '/api/auth') // true
isConsentExemptPath('/ja/legal/terms', status) // true
```

The laws.
1. `wire/transport-and-limits`: `encodeConsentDates` -> `decodeConsentDates` -> `parseConsentTransport` restores
   nested/wildcard `Date` values to exact `Date` instances while preserving ISO date strings inside JSON payloads,
   escapes non-ASCII metadata keys, rejects prototype-polluting/oversized/corrupt metadata with `TypeError`/`RangeError`,
   rejects queries exceeding 8 KiB with `{ ok: false }`, and degrades committed mutations cleanly to `{ records: null, output: 'failed' }`
   and `{ status: null }` without discarding `changed: true`.
2. `client/transport-helpers-and-isolation`: `isConsentRequest` enforces strict origin equality (rejecting external URLs
   even when `baseURL` is relative in SSR), `consentFetchPlugin` attaches `jsonParser` only on ok consent responses,
   `hasConsent` and `isConsentExemptPath` respect locale prefixes, path traversal normalization, and wildcard boundaries
   (rejecting invalid prefixes such as `//admin/*`), and `consentClient` isolates cached state by composite
   `(userId, sessionId)` auth keys, tracks `staleUnmountedSession` across unmounted `$sessionSignal` and `onSet(session)`
   transitions, completes unmounted `refetch()` in a single request without duplicate mount timers on both
   `consent.refetch()` and `useConsentStatus.get().refetch()`, and refreshes on `/consent/accept` and `/consent/revoke`.

How the oracle knows.
Independent pure models compute exact revived payload structures, degraded fallback shapes, origin matches, and
expected atom state transitions after simulated asynchronous network races.

Limits.
Uses stubbed `window`/`document` event targets and simulated fetches inside Node vitest for fast concurrency control.
*/
import { oracleProperty } from '@tanstack/oracles'
import { createAuthClient } from 'better-auth/client'
import type { AuthQueryAtom, AuthQueryState } from 'better-auth/client'
import { atom, cleanStores, onSet } from 'nanostores'
import { vi } from 'vitest'

import type { ConsentStatus } from '../../packages/better-consent/src/types'
import {
    errorClass,
    fc,
    outcome,
    replaceAt,
    SEEDS,
    traceCheck,
    weighted,
    type Arbitrary,
    type Entry,
    type Observe,
} from './support'

async function loadWireAndClient(observe: Observe) {
    try {
        const [wire, transport, client] = await Promise.all([
            import('../../packages/better-consent/src/wire'),
            import('../../packages/better-consent/src/client-transport'),
            import('../../packages/better-consent/src/client'),
        ])
        return { wire, transport, client }
    } catch (error) {
        observe('module load', { threw: error instanceof Error ? error.constructor.name : typeof error })
        return undefined
    }
}

function errMsg(fn: () => unknown): { returned: unknown } | { threw: string; msg: string } {
    try {
        return { returned: fn() }
    } catch (error) {
        return { threw: errorClass(error), msg: error instanceof Error ? error.message : String(error) }
    }
}

type WildcardCompatShape =
    | 'wide-260'
    | 'hetero-prim'
    | 'hetero-arr'
    | 'numeric-tuple'
    | 'inherited-proto-key'
    | 'bad-leaf'
    | 'invalid-date'
    | 'nested-arr'
    | 'nested-non-arr'
    | 'undef-prop'
    | 'missing-prop'

type LimitDimension = 'depth' | 'paths' | 'header' | 'nodes'

type DecodeFaultKind =
    | 'null'
    | 'empty'
    | 'non-ascii'
    | 'bad-json'
    | 'null-json'
    | 'array-json'
    | 'wrong-version'
    | 'non-array-paths'
    | 'extra-key'
    | 'empty-path'
    | 'unsafe-constructor'

type CollectFaultKind =
    | 'top-date'
    | 'nan-date'
    | 'custom-to-json'
    | 'fake-tag'
    | 'created-date-proto'
    | 'infinity-num'
    | 'fn-value'
    | 'cyclic-obj'
    | 'map-obj'
    | 'symbol-prop'
    | 'undef-in-array'
    | 'sparse-expando'
    | 'proto-own-prop'
    | 'star-date'
    | 'star-string'

type ParseFaultKind =
    | 'unsafe-constructor'
    | 'null-root'
    | 'star-non-arr'
    | 'arr-non-index'
    | 'arr-index-ok'
    | 'non-obj-step'
    | 'missing-key'
    | 'root-null-leaf'
    | 'dup-resolved'
    | 'non-string-date'
    | 'non-canonical-iso'
    | 'no-dates-matched'

type WireHistory =
    | {
          readonly op: 'roundtrip'
          readonly nonAsciiKey: boolean
          readonly acceptedFirst: boolean
          readonly acceptedSecondNull: boolean
      }
    | {
          readonly op: 'wildcard-compat'
          readonly shape: WildcardCompatShape
      }
    | {
          readonly op: 'encode-response'
          readonly isMutation: boolean
          readonly recordsWide: boolean
          readonly statusWide: boolean
          readonly extraWide: boolean
          readonly hasRecords: boolean
          readonly hasOutput: boolean
          readonly hasStatus: boolean
          readonly getterThrows: boolean
      }
    | {
          readonly op: 'limit-boundary'
          readonly dimension: LimitDimension
          readonly exceed: boolean
      }
    | {
          readonly op: 'decode-fault'
          readonly fault: DecodeFaultKind
      }
    | {
          readonly op: 'collect-fault'
          readonly fault: CollectFaultKind
      }
    | {
          readonly op: 'parse-fault'
          readonly fault: ParseFaultKind
      }
    | {
          readonly op: 'route-check'
          readonly route: string | undefined
      }

const WILDCARD_SHAPES: readonly WildcardCompatShape[] = [
    'wide-260',
    'hetero-prim',
    'hetero-arr',
    'numeric-tuple',
    'inherited-proto-key',
    'bad-leaf',
    'invalid-date',
    'nested-arr',
    'nested-non-arr',
    'undef-prop',
    'missing-prop',
]

const DECODE_FAULTS: readonly DecodeFaultKind[] = [
    'null',
    'empty',
    'non-ascii',
    'bad-json',
    'null-json',
    'array-json',
    'wrong-version',
    'non-array-paths',
    'extra-key',
    'empty-path',
    'unsafe-constructor',
]

const COLLECT_FAULTS: readonly CollectFaultKind[] = [
    'top-date',
    'nan-date',
    'custom-to-json',
    'fake-tag',
    'created-date-proto',
    'infinity-num',
    'fn-value',
    'cyclic-obj',
    'map-obj',
    'symbol-prop',
    'undef-in-array',
    'sparse-expando',
    'proto-own-prop',
    'star-date',
    'star-string',
]

const PARSE_FAULTS: readonly ParseFaultKind[] = [
    'unsafe-constructor',
    'null-root',
    'star-non-arr',
    'arr-non-index',
    'arr-index-ok',
    'non-obj-step',
    'missing-key',
    'root-null-leaf',
    'dup-resolved',
    'non-string-date',
    'non-canonical-iso',
    'no-dates-matched',
]

const wireHistoryArb: Arbitrary<WireHistory> = weighted(
    [
        4,
        fc.record({
            op: fc.constant('roundtrip' as const),
            nonAsciiKey: fc.boolean(),
            acceptedFirst: fc.boolean(),
            acceptedSecondNull: fc.boolean(),
        }),
    ],
    [
        3,
        fc.record({
            op: fc.constant('wildcard-compat' as const),
            shape: fc.constantFrom(...WILDCARD_SHAPES),
        }),
    ],
    [
        4,
        fc.record({
            op: fc.constant('encode-response' as const),
            isMutation: fc.boolean(),
            recordsWide: fc.boolean(),
            statusWide: fc.boolean(),
            extraWide: fc.boolean(),
            hasRecords: fc.boolean(),
            hasOutput: fc.boolean(),
            hasStatus: fc.boolean(),
            getterThrows: weighted([1, fc.constant(true)], [7, fc.constant(false)]),
        }),
    ],
    [
        3,
        fc.record({
            op: fc.constant('limit-boundary' as const),
            dimension: weighted(
                [3, fc.constant('depth' as const)],
                [3, fc.constant('paths' as const)],
                [3, fc.constant('header' as const)],
                [1, fc.constant('nodes' as const)],
            ),
            exceed: fc.boolean(),
        }),
    ],
    [
        2,
        fc.record({
            op: fc.constant('decode-fault' as const),
            fault: fc.constantFrom(...DECODE_FAULTS),
        }),
    ],
    [
        2,
        fc.record({
            op: fc.constant('collect-fault' as const),
            fault: fc.constantFrom(...COLLECT_FAULTS),
        }),
    ],
    [
        2,
        fc.record({
            op: fc.constant('parse-fault' as const),
            fault: fc.constantFrom(...PARSE_FAULTS),
        }),
    ],
    [
        1,
        fc.record({
            op: fc.constant('route-check' as const),
            route: fc.constantFrom<string | undefined>(
                '/consent/status',
                '/consent/accept',
                '/consent/revoke',
                '/sign-in/email',
                undefined,
            ),
        }),
    ],
)

function buildWideDateObj(count: number, prefix = 'custom_date_field_'): Record<string, Date> {
    return Object.fromEntries(
        Array.from({ length: count }, (_, i) => [`${prefix}${i}`, new Date(1_700_000_000_000 + i * 1000)]),
    )
}

function buildNested(wrappers: number, leaf: unknown): Record<string, unknown> {
    let cur: Record<string, unknown> = { leaf }
    for (let i = 0; i < wrappers; i++) cur = { child: cur }
    return cur
}

function modelWildcardShape(shape: WildcardCompatShape): Record<string, unknown> {
    if (shape === 'wide-260') return { ok: true, pathsLen: 1 }
    if (shape === 'inherited-proto-key') return { paths: { returned: [['*', 'toString']] }, parsed: { returned: true } }
    if (shape === 'numeric-tuple') return { paths: { returned: [['*', '0']] } }
    if (shape === 'invalid-date') return { paths: { threw: 'RangeError' } }
    if (shape === 'nested-arr') return { paths: { returned: [['*', 'child', '*']] } }
    if (shape === 'nested-non-arr') return { paths: { returned: [['0', 'child', '*']] } }
    if (shape === 'undef-prop' || shape === 'missing-prop') return { paths: { returned: [['*', 'd']] } }
    return { paths: { returned: [['0', 'd']] } }
}

function modelEncodeResponse(h: Extract<WireHistory, { op: 'encode-response' }>): Record<string, unknown> {
    if (h.getterThrows) return { threw: 'URIError' }
    const statusExceeds = h.hasStatus && h.statusWide
    const exceeds8k = h.recordsWide || statusExceeds || h.extraWide
    if (!exceeds8k) {
        return { ok: true, degraded: false, metadataValid: true }
    }
    if (!h.isMutation) {
        return { ok: false, hasReduceMsg: true }
    }
    if (!h.hasRecords || !h.hasOutput) {
        return { ok: false, msg: 'Consent date metadata exceeds 8 KiB' }
    }
    if (!statusExceeds && !h.extraWide) {
        return { ok: true, degraded: true, recordsNull: true, output: 'failed', statusNull: false, metadataValid: true }
    }
    if (h.hasStatus && !h.extraWide) {
        return { ok: true, degraded: true, recordsNull: true, output: 'failed', statusNull: true, metadataValid: true }
    }
    return { ok: false, msg: 'Consent date metadata exceeds 8 KiB' }
}

function modelDecodeFault(fault: DecodeFaultKind): Record<string, unknown> {
    if (fault === 'null' || fault === 'empty') {
        return { threw: 'TypeError', mentionsHeader: true }
    }
    if (fault === 'null-json' || fault === 'array-json') {
        return { threw: 'TypeError', msg: 'Invalid consent date metadata' }
    }
    return { threw: 'TypeError' }
}

function modelCollectFault(fault: CollectFaultKind): unknown {
    if (fault === 'star-string') return { returned: [] }
    if (fault === 'fake-tag' || fault === 'created-date-proto') {
        return { threw: 'TypeError' }
    }
    if (fault === 'fn-value' || fault === 'cyclic-obj') {
        return { threw: 'RangeError', msg: 'Unsupported consent output value' }
    }
    if (fault === 'undef-in-array' || fault === 'sparse-expando') {
        return { threw: 'RangeError', msg: 'Unsupported consent array output' }
    }
    return { threw: 'RangeError' }
}

function modelParseFault(fault: ParseFaultKind): unknown {
    if (fault === 'arr-index-ok') return { returned: true }
    if (fault === 'star-non-arr' || fault === 'arr-non-index' || fault === 'non-obj-step' || fault === 'missing-key') {
        return { threw: 'TypeError', msg: 'Invalid consent date path' }
    }
    if (fault === 'root-null-leaf') {
        return { threw: 'TypeError', msg: 'Invalid consent date value' }
    }
    return { threw: 'TypeError' }
}

function modelWire(h: WireHistory): readonly Entry[] {
    switch (h.op) {
        case 'roundtrip': {
            const labelKey = h.nonAsciiKey ? '証拠時刻' : 'evidenceTime'
            const d0 = h.acceptedFirst ? '2026-03-01T00:00:00.000Z' : null
            const d1 = h.acceptedSecondNull ? null : '2026-04-01T00:00:00.000Z'
            const expectedPaths: string[][] = h.acceptedFirst
                ? [
                      ['documents', '*', 'acceptedAt'],
                      ['documents', '*', 'meta', labelKey],
                  ]
                : h.acceptedSecondNull
                  ? [['documents', '*', 'meta', labelKey]]
                  : [
                        ['documents', '*', 'meta', labelKey],
                        ['documents', '*', 'acceptedAt'],
                    ]
            return [
                ['encodeRes', { returned: { isAscii: true, lengthOk: true } }],
                ['decodeRes', { returned: expectedPaths }],
                [
                    'parseRes',
                    {
                        returned: {
                            d0IsDate: h.acceptedFirst,
                            d0Iso: d0,
                            d1IsDate: !h.acceptedSecondNull,
                            d1Iso: d1,
                            labelDateOk: true,
                            jsonIsoIsString: true,
                            d0Enum: true,
                            d0Config: true,
                            d0Writable: true,
                            missingOptOk: true,
                            directArrOk: true,
                            nullProtoOk: true,
                            dagOk: true,
                            numOk: true,
                        },
                    },
                ],
            ]
        }
        case 'wildcard-compat':
            return [['compat', modelWildcardShape(h.shape)]]
        case 'encode-response':
            return [['result', modelEncodeResponse(h)]]
        case 'limit-boundary':
            if (h.dimension === 'nodes') {
                return [['limit', { collect: h.exceed ? { threw: 'RangeError' } : { returned: [] } }]]
            }
            return [
                [
                    'limit',
                    {
                        collectOrEncodeOk: !h.exceed,
                        collectOrEncodeErr: h.exceed ? { threw: 'RangeError' } : null,
                        decodeOk: !h.exceed,
                        decodeErr: h.exceed ? { threw: 'TypeError' } : null,
                        ...(h.dimension === 'header'
                            ? { exactLenOk: !h.exceed }
                            : {
                                  parseOk: !h.exceed,
                                  parseErr: h.exceed ? { threw: 'TypeError' } : null,
                              }),
                    },
                ],
            ]
        case 'decode-fault':
            return [['fault', modelDecodeFault(h.fault)]]
        case 'collect-fault':
            return [['fault', modelCollectFault(h.fault)]]
        case 'parse-fault':
            return [['fault', modelParseFault(h.fault)]]
        case 'route-check': {
            const matched =
                h.route === '/consent/status' || h.route === '/consent/accept' || h.route === '/consent/revoke'
            return [['route', { matched }]]
        }
        default: {
            const impossible: never = h
            throw new Error(`Unhandled wire op: ${String(impossible)}`)
        }
    }
}

const WIRE_STATES = [
    'roundtrip-ascii',
    'roundtrip-non-ascii',
    'wildcard-compatible',
    'wildcard-fallback',
    'query-oversized',
    'mutation-degraded-level1',
    'mutation-degraded-level2',
    'mutation-non-degradable',
    'limit-at-boundary',
    'limit-exceeded',
    'nodes-boundary',
    'fault-rejected',
    'route-matched',
] as const

type WireState = (typeof WIRE_STATES)[number]

function reachWire(h: WireHistory): readonly WireState[] {
    if (h.op === 'roundtrip') return [h.nonAsciiKey ? 'roundtrip-non-ascii' : 'roundtrip-ascii']
    if (h.op === 'wildcard-compat') {
        const compatible =
            h.shape === 'wide-260' ||
            h.shape === 'numeric-tuple' ||
            h.shape === 'inherited-proto-key' ||
            h.shape === 'nested-arr' ||
            h.shape === 'undef-prop' ||
            h.shape === 'missing-prop'
        return [compatible ? 'wildcard-compatible' : 'wildcard-fallback']
    }
    if (h.op === 'encode-response') {
        const model = modelEncodeResponse(h)
        if ('threw' in model) return ['fault-rejected']
        if (model.ok === true && model.degraded === true) {
            return [model.statusNull === true ? 'mutation-degraded-level2' : 'mutation-degraded-level1']
        }
        if (model.ok === false) {
            return [h.isMutation ? 'mutation-non-degradable' : 'query-oversized']
        }
        return ['roundtrip-ascii']
    }
    if (h.op === 'limit-boundary') {
        if (h.dimension === 'nodes') return ['nodes-boundary']
        return [h.exceed ? 'limit-exceeded' : 'limit-at-boundary']
    }
    if (h.op === 'route-check') return [h.route?.startsWith('/consent/') ? 'route-matched' : 'fault-rejected']
    return ['fault-rejected']
}

oracleProperty<WireHistory, readonly Entry[]>({
    id: 'wire/transport-and-limits',
    owns: ['packages/better-consent/src/wire.ts'],
    work: { ratio: 1 },
    law: {
        statement:
            'Date wire metadata roundtrips nested and nullable array Dates to exact Date objects with writable/enumerable/configurable descriptors without converting ISO strings in JSON columns, escapes non-ASCII metadata keys, enforces exact 8 KiB / 512-path / 32-depth / 100k-node limits, rejects prototype/cyclic/non-canonical/corrupt inputs, fails oversized queries cleanly, and degrades oversized mutations across records -> status fallbacks.',
        authority: 'Spec §1.2 x-better-consent-dates 8 KiB limit and safe fallback.',
        limits: 'HTTP header transport integration is also verified by test/integration/transport.test.ts.',
    },
    histories: {
        arbitrary: wireHistoryArb,
        runs: 220,
        fixedSeeds: SEEDS,
        states: WIRE_STATES,
        constructed: [
            {
                name: 'roundtrip-ascii',
                enters: ['roundtrip-ascii'],
                build: (): WireHistory => ({
                    op: 'roundtrip',
                    nonAsciiKey: false,
                    acceptedFirst: true,
                    acceptedSecondNull: false,
                }),
            },
            {
                name: 'roundtrip-non-ascii',
                enters: ['roundtrip-non-ascii'],
                build: (): WireHistory => ({
                    op: 'roundtrip',
                    nonAsciiKey: true,
                    acceptedFirst: false,
                    acceptedSecondNull: true,
                }),
            },
            {
                name: 'wildcard-wide',
                enters: ['wildcard-compatible'],
                build: (): WireHistory => ({ op: 'wildcard-compat', shape: 'wide-260' }),
            },
            {
                name: 'wildcard-hetero',
                enters: ['wildcard-fallback'],
                build: (): WireHistory => ({ op: 'wildcard-compat', shape: 'bad-leaf' }),
            },
            {
                name: 'oversized-query-fails',
                enters: ['query-oversized'],
                build: (): WireHistory => ({
                    op: 'encode-response',
                    isMutation: false,
                    recordsWide: true,
                    statusWide: false,
                    extraWide: false,
                    hasRecords: false,
                    hasOutput: false,
                    hasStatus: false,
                    getterThrows: false,
                }),
            },
            {
                name: 'oversized-mutation-level1',
                enters: ['mutation-degraded-level1'],
                build: (): WireHistory => ({
                    op: 'encode-response',
                    isMutation: true,
                    recordsWide: true,
                    statusWide: false,
                    extraWide: false,
                    hasRecords: true,
                    hasOutput: true,
                    hasStatus: true,
                    getterThrows: false,
                }),
            },
            {
                name: 'oversized-mutation-level2',
                enters: ['mutation-degraded-level2'],
                build: (): WireHistory => ({
                    op: 'encode-response',
                    isMutation: true,
                    recordsWide: true,
                    statusWide: true,
                    extraWide: false,
                    hasRecords: true,
                    hasOutput: true,
                    hasStatus: true,
                    getterThrows: false,
                }),
            },
            {
                name: 'oversized-mutation-non-degradable',
                enters: ['mutation-non-degradable'],
                build: (): WireHistory => ({
                    op: 'encode-response',
                    isMutation: true,
                    recordsWide: true,
                    statusWide: true,
                    extraWide: true,
                    hasRecords: true,
                    hasOutput: true,
                    hasStatus: true,
                    getterThrows: false,
                }),
            },
            {
                name: 'depth-at-boundary',
                enters: ['limit-at-boundary'],
                build: (): WireHistory => ({ op: 'limit-boundary', dimension: 'depth', exceed: false }),
            },
            {
                name: 'depth-exceeded',
                enters: ['limit-exceeded'],
                build: (): WireHistory => ({ op: 'limit-boundary', dimension: 'depth', exceed: true }),
            },
            {
                name: 'nodes-at-boundary',
                enters: ['nodes-boundary'],
                build: (): WireHistory => ({ op: 'limit-boundary', dimension: 'nodes', exceed: false }),
            },
            {
                name: 'decode-fault-empty',
                enters: ['fault-rejected'],
                build: (): WireHistory => ({ op: 'decode-fault', fault: 'empty' }),
            },
            {
                name: 'route-status',
                enters: ['route-matched'],
                build: (): WireHistory => ({ op: 'route-check', route: '/consent/status' }),
            },
        ],
    },
    reached: reachWire,
    model: modelWire,
    driver: async (h, observe) => {
        const mods = await loadWireAndClient(observe)
        if (!mods) return
        const { wire } = mods

        if (h.op === 'roundtrip') {
            const labelKey = h.nonAsciiKey ? '証拠時刻' : 'evidenceTime'
            const iso = '2026-03-01T00:00:00.000Z'
            const payload = {
                documents: [
                    {
                        acceptedAt: h.acceptedFirst ? new Date(iso) : null,
                        meta: {
                            isoText: '2026-01-01T00:00:00.000Z',
                            [labelKey]: new Date('2026-02-01T00:00:00.000Z'),
                            count: 42,
                        },
                    },
                    {
                        acceptedAt: h.acceptedSecondNull ? null : new Date('2026-04-01T00:00:00.000Z'),
                        meta: {
                            isoText: '2026-01-02T00:00:00.000Z',
                            [labelKey]: new Date('2026-02-02T00:00:00.000Z'),
                            count: 7,
                        },
                    },
                ],
            }
            const encRes = outcome(() => wire.encodeConsentDates(payload))
            if ('threw' in encRes) {
                observe('encodeRes', encRes)
                return
            }
            const encoded = encRes.returned as string
            observe('encodeRes', {
                returned: {
                    isAscii: !/[^\x20-\x7e]/u.test(encoded),
                    lengthOk: encoded.length <= wire.consentDateHeaderLimit,
                },
            })

            const decRes = outcome(() => wire.decodeConsentDates(encoded))
            observe('decodeRes', decRes)
            if ('threw' in decRes) return
            const paths = decRes.returned as string[][]

            const parseRes = outcome(() => {
                const parsed = wire.parseConsentTransport(JSON.stringify(payload), paths) as {
                    documents: { acceptedAt: unknown; meta: Record<string, unknown> }[]
                }
                const d0 = parsed.documents[0]!.acceptedAt
                const d1 = parsed.documents[1]!.acceptedAt
                const d0Desc = Object.getOwnPropertyDescriptor(parsed.documents[0]!, 'acceptedAt')

                const missingOpt = wire.parseConsentTransport(
                    JSON.stringify([{ d: iso }, {}]),
                    wire.decodeConsentDates(wire.encodeConsentDates([{ d: new Date(iso) }, {}])),
                ) as { d?: unknown }[]
                const directArr = wire.parseConsentTransport(
                    JSON.stringify({ dates: [iso, null] }),
                    wire.decodeConsentDates(wire.encodeConsentDates({ dates: [new Date(iso), null] })),
                ) as { dates: unknown[] }
                const nullProto = Object.assign(Object.create(null) as Record<string, unknown>, { d: new Date(iso) })
                const shared = { at: new Date(iso) }
                const dagObj = { left: shared, right: shared, n: 123 }

                return {
                    d0IsDate: d0 instanceof Date,
                    d0Iso: d0 instanceof Date ? d0.toISOString() : null,
                    d1IsDate: d1 instanceof Date,
                    d1Iso: d1 instanceof Date ? d1.toISOString() : null,
                    labelDateOk: parsed.documents[0]!.meta[labelKey] instanceof Date,
                    jsonIsoIsString: typeof parsed.documents[0]!.meta.isoText === 'string',
                    d0Enum: Boolean(d0Desc?.enumerable),
                    d0Config: Boolean(d0Desc?.configurable),
                    d0Writable: Boolean(d0Desc?.writable),
                    missingOptOk: missingOpt[0]!.d instanceof Date && !Object.hasOwn(missingOpt[1]!, 'd'),
                    directArrOk: directArr.dates[0] instanceof Date && directArr.dates[1] === null,
                    nullProtoOk: wire.collectConsentDatePaths(nullProto).length === 1,
                    dagOk: wire.collectConsentDatePaths(dagObj).length === 2,
                    numOk: wire.collectConsentDatePaths({ n: 1 }).length === 0,
                }
            })
            observe('parseRes', parseRes)
            return
        }

        const d = new Date('2026-03-01T00:00:00.000Z')
        const iso = '2026-03-01T00:00:00.000Z'

        if (h.op === 'wildcard-compat') {
            if (h.shape === 'wide-260') {
                const wideRes = outcome(() =>
                    wire.encodeConsentResponse({ documents: Array.from({ length: 260 }, () => ({ d })) }),
                )
                const wideObj =
                    !('threw' in wideRes) && typeof wideRes.returned === 'object' && wideRes.returned !== null
                        ? (wideRes.returned as { ok?: unknown; metadata?: unknown })
                        : null
                const wideDecoded =
                    wideObj?.ok === true && typeof wideObj.metadata === 'string'
                        ? wire.decodeConsentDates(wideObj.metadata)
                        : []
                observe('compat', { ok: wideObj?.ok === true, pathsLen: wideDecoded.length })
                return
            }
            if (h.shape === 'inherited-proto-key') {
                observe('compat', {
                    paths: outcome(() => wire.collectConsentDatePaths([{ toString: d }, {}])),
                    parsed: outcome(() =>
                        Boolean(
                            wire.parseConsentTransport(JSON.stringify([{ toString: iso }, {}]), [['*', 'toString']]),
                        ),
                    ),
                })
                return
            }
            const inputMap: Record<Exclude<WildcardCompatShape, 'wide-260' | 'inherited-proto-key'>, unknown> = {
                'hetero-prim': [{ d }, 'prim'],
                'hetero-arr': [{ d }, ['arr']],
                'numeric-tuple': [{ '0': d }, [d, 'plain']],
                'bad-leaf': [{ d }, { d: 'not-date' }],
                'invalid-date': [{ d }, { d: new Date(Number.NaN) }],
                'nested-arr': [{ child: [d] }, { child: [null] }],
                'nested-non-arr': [{ child: [d] }, { child: 'not-arr' }],
                'undef-prop': [{ d }, { d: undefined }],
                'missing-prop': [{ d }, { other: 1 }],
            }
            const payload = inputMap[h.shape]
            observe('compat', { paths: outcome(() => wire.collectConsentDatePaths(payload)) })
            return
        }

        if (h.op === 'encode-response') {
            if (h.getterThrows) {
                observe(
                    'result',
                    outcome(() =>
                        wire.encodeConsentResponse({
                            get bad() {
                                throw new URIError('getter failure')
                            },
                        }),
                    ),
                )
                return
            }
            const payload: Record<string, unknown> = { changed: true }
            if (h.hasRecords) payload.records = [buildWideDateObj(h.recordsWide ? 260 : 1)]
            else payload.altRecords = [buildWideDateObj(h.recordsWide ? 260 : 1)]
            if (h.hasOutput) payload.output = 'ok'
            if (h.hasStatus) {
                payload.status = h.statusWide
                    ? buildWideDateObj(260, 'status_wide_field_')
                    : { updatedAt: new Date(iso) }
            }
            if (h.extraWide) payload.extraWide = buildWideDateObj(360, 'extra_field_name_')

            const res = outcome(() =>
                h.isMutation
                    ? wire.encodeConsentResponse(payload, { isMutation: true })
                    : wire.encodeConsentResponse(payload),
            )
            if ('threw' in res) {
                observe('result', res)
                return
            }
            const encoded =
                typeof res.returned === 'object' && res.returned !== null
                    ? (res.returned as {
                          ok?: unknown
                          message?: unknown
                          output?: { records?: unknown; output?: unknown; status?: unknown }
                          metadata?: unknown
                      })
                    : null
            if (!encoded || encoded.ok !== true) {
                if (typeof encoded?.message === 'string' && encoded.message.includes('reduce custom date fields')) {
                    observe('result', { ok: encoded.ok ?? null, hasReduceMsg: true })
                } else {
                    observe('result', { ok: encoded?.ok ?? null, msg: encoded?.message ?? null })
                }
                return
            }
            const dec = outcome(() =>
                wire.decodeConsentDates(typeof encoded.metadata === 'string' ? encoded.metadata : null),
            )
            const degraded = encoded.output?.output === 'failed'
            if (!degraded) {
                observe('result', { ok: encoded.ok, degraded: false, metadataValid: !('threw' in dec) })
                return
            }
            observe('result', {
                ok: encoded.ok,
                degraded: true,
                recordsNull: encoded.output?.records === null,
                output: encoded.output?.output ?? null,
                statusNull: encoded.output?.status === null,
                metadataValid: !('threw' in dec),
            })
            return
        }

        if (h.op === 'limit-boundary') {
            if (h.dimension === 'nodes') {
                const count = h.exceed ? wire.consentDateNodeLimit - 1 : wire.consentDateNodeLimit - 2
                const obj = { a: Array.from({ length: count }, () => 'x') }
                observe('limit', { collect: outcome(() => wire.collectConsentDatePaths(obj)) })
                return
            }
            if (h.dimension === 'depth') {
                const wrappers = h.exceed ? 32 : 31
                const path = [...Array.from({ length: wrappers }, () => 'child'), 'leaf']
                const col = outcome(() => wire.collectConsentDatePaths(buildNested(wrappers, d)))
                const dec = outcome(() => wire.decodeConsentDates(JSON.stringify({ v: 1, paths: [path] })))
                const par = outcome(() =>
                    wire.parseConsentTransport(JSON.stringify(buildNested(wrappers, iso)), [path]),
                )
                observe('limit', {
                    collectOrEncodeOk: !('threw' in col),
                    collectOrEncodeErr: 'threw' in col ? col : null,
                    decodeOk: !('threw' in dec),
                    decodeErr: 'threw' in dec ? dec : null,
                    parseOk: !('threw' in par),
                    parseErr: 'threw' in par ? par : null,
                })
                return
            }
            if (h.dimension === 'paths') {
                const count = h.exceed ? 513 : 512
                const obj = Object.fromEntries(Array.from({ length: count }, (_, i) => [String(i), d]))
                const arr = Array.from({ length: count }, (_, i) => [String(i)])
                const text = JSON.stringify(
                    Object.fromEntries(Array.from({ length: count }, (_, i) => [String(i), iso])),
                )
                const col = outcome(() => wire.collectConsentDatePaths(obj))
                const dec = outcome(() => wire.decodeConsentDates(JSON.stringify({ v: 1, paths: arr })))
                const par = outcome(() => wire.parseConsentTransport(text, arr))
                observe('limit', {
                    collectOrEncodeOk: !('threw' in col),
                    collectOrEncodeErr: 'threw' in col ? col : null,
                    decodeOk: !('threw' in dec),
                    decodeErr: 'threw' in dec ? dec : null,
                    parseOk: !('threw' in par),
                    parseErr: 'threw' in par ? par : null,
                })
                return
            }
            const baseKeyLen = wire.consentDateHeaderLimit - '{"v":1,"paths":[["'.length - '"]]}'.length
            const key = h.exceed ? `${'a'.repeat(baseKeyLen)}b` : 'a'.repeat(baseKeyLen)
            const header = JSON.stringify({ v: 1, paths: [[key]] })
            const enc = outcome(() => wire.encodeConsentDates({ [key]: d }))
            const dec = outcome(() => wire.decodeConsentDates(header))
            observe('limit', {
                collectOrEncodeOk: !('threw' in enc),
                collectOrEncodeErr: 'threw' in enc ? enc : null,
                decodeOk: !('threw' in dec),
                decodeErr: 'threw' in dec ? dec : null,
                exactLenOk: !h.exceed && header.length === 8192,
            })
            return
        }

        if (h.op === 'decode-fault') {
            const rawMap: Record<DecodeFaultKind, string | null> = {
                null: null,
                empty: '',
                'non-ascii': '{"v":1,"paths":[["é"]]}',
                'bad-json': '{',
                'null-json': 'null',
                'array-json': '[]',
                'wrong-version': '{"v":2,"paths":[]}',
                'non-array-paths': '{"v":1,"paths":{}}',
                'extra-key': '{"v":1,"paths":[],"extra":1}',
                'empty-path': '{"v":1,"paths":[[]]}',
                'unsafe-constructor': '{"v":1,"paths":[["constructor"]]}',
            }
            const raw = rawMap[h.fault]
            try {
                wire.decodeConsentDates(raw)
                observe('fault', { unexpectedPass: true })
            } catch (e) {
                const msg = e instanceof Error ? e.message : String(e)
                if (h.fault === 'null' || h.fault === 'empty') {
                    observe('fault', { threw: errorClass(e), mentionsHeader: msg.includes(wire.consentDateHeader) })
                } else if (h.fault === 'null-json' || h.fault === 'array-json') {
                    observe('fault', { threw: errorClass(e), msg })
                } else {
                    observe('fault', { threw: errorClass(e) })
                }
            }
            return
        }

        if (h.op === 'collect-fault') {
            const customToJson = new Date(iso)
            customToJson.toJSON = () => 'custom'
            const fakeTag = Object.defineProperty({}, Symbol.toStringTag, { value: 'Date' })
            const createdDateProto = Object.create(Date.prototype) as object
            const cyclic: Record<string, unknown> = {}
            cyclic.self = cyclic
            const symObj: Record<string | symbol, unknown> = { a: 1, [Symbol('extra')]: 2 }
            const sparseExpando: unknown[] = []
            sparseExpando[1] = 'ok'
            ;(sparseExpando as unknown as Record<string, unknown>).foo = 1
            const protoOwn: Record<string, unknown> = {}
            Object.defineProperty(protoOwn, '__proto__', { value: d, enumerable: true })

            const valueMap: Record<CollectFaultKind, unknown> = {
                'top-date': d,
                'nan-date': { d: new Date(Number.NaN) },
                'custom-to-json': { d: customToJson },
                'fake-tag': { d: fakeTag },
                'created-date-proto': { d: createdDateProto },
                'infinity-num': { n: Number.POSITIVE_INFINITY },
                'fn-value': { fn: () => 1 },
                'cyclic-obj': cyclic,
                'map-obj': { m: new Map() },
                'symbol-prop': symObj,
                'undef-in-array': [undefined],
                'sparse-expando': sparseExpando,
                'proto-own-prop': protoOwn,
                'star-date': { '*': d },
                'star-string': { '*': 'safe-string' },
            }
            const faultyVal = valueMap[h.fault]
            if (
                h.fault === 'fn-value' ||
                h.fault === 'cyclic-obj' ||
                h.fault === 'undef-in-array' ||
                h.fault === 'sparse-expando'
            ) {
                observe(
                    'fault',
                    errMsg(() => wire.collectConsentDatePaths(faultyVal)),
                )
            } else {
                observe(
                    'fault',
                    outcome(() => wire.collectConsentDatePaths(faultyVal)),
                )
            }
            return
        }

        if (h.op === 'parse-fault') {
            const runParse = (text: string, paths: readonly (readonly string[])[], withMsg = false) =>
                withMsg
                    ? errMsg(() => wire.parseConsentTransport(text, paths))
                    : outcome(() => wire.parseConsentTransport(text, paths))
            const actions: Record<ParseFaultKind, () => unknown> = {
                'unsafe-constructor': () => runParse('{"a":"2026-01-01T00:00:00.000Z"}', [['constructor']]),
                'null-root': () => runParse('null', [['a']]),
                'star-non-arr': () => runParse(JSON.stringify({ a: { x: iso } }), [['a', '*', 'x']], true),
                'arr-non-index': () => runParse(JSON.stringify({ a: [iso] }), [['a', 'length']], true),
                'arr-index-ok': () =>
                    outcome(
                        () =>
                            (wire.parseConsentTransport(JSON.stringify({ a: [iso] }), [['a', '0']]) as { a: unknown[] })
                                .a[0] instanceof Date,
                    ),
                'non-obj-step': () => runParse(JSON.stringify({ a: 'prim' }), [['a', '0']], true),
                'missing-key': () => runParse('{}', [['missing']], true),
                'root-null-leaf': () => runParse(JSON.stringify({ d: null }), [['d']], true),
                'dup-resolved': () =>
                    runParse(JSON.stringify([{ d: iso }]), [
                        ['0', 'd'],
                        ['*', 'd'],
                    ]),
                'non-string-date': () => runParse(JSON.stringify({ d: 123 }), [['d']]),
                'non-canonical-iso': () => runParse(JSON.stringify({ d: '2026-01-01T00:00:00Z' }), [['d']]),
                'no-dates-matched': () => runParse(JSON.stringify([{ d: null }]), [['*', 'd']]),
            }
            observe('fault', actions[h.fault]())
            return
        }

        observe('route', { matched: wire.isConsentPath(h.route) })
    },
    check: traceCheck('wire/transport-and-limits'),
    calibrations: [
        {
            name: 'JSON ISO string falsely parsed into Date',
            law: 'wire/transport-and-limits',
            history: { constructed: 'roundtrip-ascii' },
            corrupt: (trace) =>
                replaceAt(trace, 'parseRes', (v) => {
                    const obj = v as { returned: Record<string, unknown> }
                    return { returned: { ...obj.returned, jsonIsoIsString: false } }
                }),
        },
        {
            name: 'oversized query allowed to succeed',
            law: 'wire/transport-and-limits',
            history: { constructed: 'oversized-query-fails' },
            corrupt: (trace) => replaceAt(trace, 'result', () => ({ ok: true, degraded: false, metadataValid: true })),
        },
    ],
})

type LocationKind = 'none' | 'app' | 'opaque-null'

interface TransportHistory {
    readonly reqUrl: string
    readonly baseUrl: string | undefined
    readonly locationKind: LocationKind
    readonly responseOk: boolean
}

const transportHistoryArb: Arbitrary<TransportHistory> = fc.record({
    reqUrl: fc.constantFrom(
        '/consent/status',
        '/api/auth/consent/status',
        '/api/auth/consent/status/',
        '/api/auth/consent/unknown',
        '/api/auth-evil/consent/status',
        'https://evil.example/api/auth/consent/status',
        'https://app.example/auth/consent/accept',
        'https://app.example/custom/auth/consent/accept',
        'https://app.example/custom/auth/consent/status///',
        '/api/auth/sign-in/email',
        'http://[bad',
    ),
    baseUrl: fc.constantFrom<string | undefined>(
        undefined,
        '/api/auth',
        '   ',
        'http://app.local',
        'https://app.example/auth/',
        'https://app.example/custom/auth//',
        'http://[bad-base',
    ),
    locationKind: fc.constantFrom<LocationKind>('none', 'app', 'opaque-null'),
    responseOk: fc.boolean(),
})

function modelExpectedRequestMatch(url: string, baseURL: string | undefined, locationKind: LocationKind): boolean {
    const origin = locationKind === 'app' ? 'http://app.local' : 'http://consent.invalid'
    let target: URL
    try {
        target = new URL(url, origin)
    } catch {
        return false
    }
    const path = target.pathname.replace(/\/+$/u, '')
    const consentSet = new Set(['/consent/status', '/consent/accept', '/consent/revoke'])
    if (baseURL !== undefined && baseURL.trim() !== '') {
        let base: URL
        try {
            base = new URL(baseURL.trim(), origin)
        } catch {
            return false
        }
        const prefix = base.pathname.replace(/\/+$/u, '')
        return (
            target.origin === base.origin && path.startsWith(`${prefix}/`) && consentSet.has(path.slice(prefix.length))
        )
    }
    if (target.origin !== origin) return false
    const idx = path.lastIndexOf('/consent/')
    return idx >= 0 && consentSet.has(path.slice(idx))
}

function modelClientTransport(h: TransportHistory): readonly Entry[] {
    const matched = modelExpectedRequestMatch(h.reqUrl, h.baseUrl, h.locationKind)
    return [
        ['pluginMeta', { id: 'consent-transport', name: 'Consent transport' }],
        ['reqMatch', { returned: matched }],
        ['onResponse', { returned: null }],
        ['parserAttached', matched && h.responseOk],
        ['revivedDate', matched && h.responseOk],
    ]
}

const TRANSPORT_STATES = [
    'ssr-external-url-rejected',
    'ssr-relative-matched',
    'browser-location-matched',
    'opaque-null-origin-fallback',
    'root-prefix-matched',
    'multi-trailing-slashes-matched',
    'sibling-prefix-rejected',
    'root-consent-path-matched',
    'unknown-consent-route-rejected',
    'non-ok-skipped',
    'invalid-url-rejected',
] as const

oracleProperty<TransportHistory, readonly Entry[]>({
    id: 'client-transport/request-and-plugin',
    owns: ['packages/better-consent/src/client-transport.ts'],
    law: {
        statement:
            'isConsentRequest rejects external URLs under relative baseURL, ignores opaque null location origins, enforces strict baseURL segment boundaries and allowed consent routes, and consentFetchPlugin attaches its Date parser iff response.ok and isConsentRequest are both true.',
        authority: 'Spec §1.2 and §5.4 SSR origin check and fetch plugin.',
        limits: 'Location is simulated via global stubbing inside the driver.',
    },
    histories: {
        arbitrary: transportHistoryArb,
        runs: 140,
        fixedSeeds: SEEDS,
        states: TRANSPORT_STATES,
        constructed: [
            {
                name: 'ssr-external',
                enters: ['ssr-external-url-rejected'],
                build: () => ({
                    reqUrl: 'https://evil.example/api/auth/consent/status',
                    baseUrl: '/api/auth',
                    locationKind: 'none',
                    responseOk: true,
                }),
            },
            {
                name: 'ssr-relative',
                enters: ['ssr-relative-matched'],
                build: () => ({
                    reqUrl: '/api/auth/consent/status',
                    baseUrl: '/api/auth',
                    locationKind: 'none',
                    responseOk: true,
                }),
            },
            {
                name: 'browser-and-root-consent',
                enters: ['browser-location-matched', 'root-consent-path-matched'],
                build: () => ({
                    reqUrl: '/consent/status',
                    baseUrl: undefined,
                    locationKind: 'app',
                    responseOk: true,
                }),
            },
            {
                name: 'opaque-origin-and-unknown',
                enters: ['opaque-null-origin-fallback', 'unknown-consent-route-rejected'],
                build: () => ({
                    reqUrl: '/api/auth/consent/unknown',
                    baseUrl: '   ',
                    locationKind: 'opaque-null',
                    responseOk: true,
                }),
            },
            {
                name: 'root-prefix',
                enters: ['root-prefix-matched'],
                build: () => ({
                    reqUrl: '/consent/status',
                    baseUrl: 'http://app.local',
                    locationKind: 'app',
                    responseOk: true,
                }),
            },
            {
                name: 'multi-trailing-slashes',
                enters: ['multi-trailing-slashes-matched'],
                build: () => ({
                    reqUrl: 'https://app.example/custom/auth/consent/status///',
                    baseUrl: 'https://app.example/custom/auth//',
                    locationKind: 'none',
                    responseOk: true,
                }),
            },
            {
                name: 'sibling-prefix',
                enters: ['sibling-prefix-rejected'],
                build: () => ({
                    reqUrl: '/api/auth-evil/consent/status',
                    baseUrl: '/api/auth',
                    locationKind: 'none',
                    responseOk: true,
                }),
            },
            {
                name: 'non-ok-skipped',
                enters: ['non-ok-skipped'],
                build: () => ({
                    reqUrl: '/api/auth/consent/status',
                    baseUrl: '/api/auth',
                    locationKind: 'none',
                    responseOk: false,
                }),
            },
            {
                name: 'invalid-url',
                enters: ['invalid-url-rejected'],
                build: () => ({
                    reqUrl: 'http://[bad',
                    baseUrl: 'http://[bad-base',
                    locationKind: 'none',
                    responseOk: true,
                }),
            },
        ],
    },
    reached: (h) => {
        const states: string[] = []
        if (
            h.locationKind === 'none' &&
            h.reqUrl === 'https://evil.example/api/auth/consent/status' &&
            h.baseUrl === '/api/auth'
        ) {
            states.push('ssr-external-url-rejected')
        }
        if (
            h.locationKind === 'none' &&
            h.reqUrl === '/api/auth/consent/status' &&
            h.baseUrl === '/api/auth' &&
            h.responseOk
        ) {
            states.push('ssr-relative-matched')
        }
        if (h.locationKind === 'app' && h.baseUrl === undefined && h.responseOk) {
            states.push('browser-location-matched')
        }
        if (h.locationKind === 'opaque-null') {
            states.push('opaque-null-origin-fallback')
        }
        if (h.baseUrl === 'http://app.local' && h.reqUrl === '/consent/status') {
            states.push('root-prefix-matched')
        }
        if (
            h.baseUrl === 'https://app.example/custom/auth//' &&
            (h.reqUrl === 'https://app.example/custom/auth/consent/accept' ||
                h.reqUrl === 'https://app.example/custom/auth/consent/status///')
        ) {
            states.push('multi-trailing-slashes-matched')
        }
        if (h.baseUrl === '/api/auth' && h.reqUrl === '/api/auth-evil/consent/status') {
            states.push('sibling-prefix-rejected')
        }
        if (h.reqUrl === '/consent/status' && h.baseUrl === undefined) {
            states.push('root-consent-path-matched')
        }
        if (h.reqUrl === '/api/auth/consent/unknown') {
            states.push('unknown-consent-route-rejected')
        }
        if (modelExpectedRequestMatch(h.reqUrl, h.baseUrl, h.locationKind) && !h.responseOk) {
            states.push('non-ok-skipped')
        }
        if (h.reqUrl === 'http://[bad' || h.baseUrl === 'http://[bad-base') {
            states.push('invalid-url-rejected')
        }
        return states
    },
    model: modelClientTransport,
    driver: async (h, observe) => {
        const mods = await loadWireAndClient(observe)
        if (!mods) return
        if (h.locationKind === 'app') vi.stubGlobal('location', { origin: 'http://app.local' })
        else if (h.locationKind === 'opaque-null') vi.stubGlobal('location', { origin: 'null' })
        try {
            observe('pluginMeta', {
                id: mods.transport.consentFetchPlugin.id,
                name: mods.transport.consentFetchPlugin.name,
            })
            const matchRes = outcome(() => mods.transport.isConsentRequest(h.reqUrl, h.baseUrl))
            observe('reqMatch', matchRes)

            const fakeRequest: {
                url: string
                baseURL?: string
                jsonParser?: (text: string) => unknown
            } = {
                url: h.reqUrl,
                ...(h.baseUrl !== undefined ? { baseURL: h.baseUrl } : {}),
            }
            const iso = '2026-03-01T00:00:00.000Z'
            const samplePayload = { acceptedAt: new Date(iso) }
            const fakeResponse = new Response(JSON.stringify(samplePayload), {
                status: h.responseOk ? 200 : 500,
                headers: {
                    'content-type': 'application/json',
                    [mods.wire.consentDateHeader]: mods.wire.encodeConsentDates(samplePayload),
                },
            })
            observe(
                'onResponse',
                outcome(() => {
                    mods.transport.consentFetchPlugin.hooks.onResponse({
                        request: fakeRequest as unknown as Parameters<
                            typeof mods.transport.consentFetchPlugin.hooks.onResponse
                        >[0]['request'],
                        response: fakeResponse,
                        options: {},
                    } as unknown as Parameters<typeof mods.transport.consentFetchPlugin.hooks.onResponse>[0])
                    return null
                }),
            )
            const parserAttached = typeof fakeRequest.jsonParser === 'function'
            observe('parserAttached', parserAttached)
            let revivedDate = false
            if (parserAttached) {
                const parsed = fakeRequest.jsonParser!(JSON.stringify(samplePayload)) as { acceptedAt: unknown }
                revivedDate = parsed.acceptedAt instanceof Date
            }
            observe('revivedDate', revivedDate)
        } finally {
            vi.unstubAllGlobals()
        }
    },
    check: traceCheck('client-transport/request-and-plugin'),
    calibrations: [
        {
            name: 'SSR relative baseURL matches external origin',
            law: 'client-transport/request-and-plugin',
            history: { constructed: 'ssr-external' },
            corrupt: (trace) => replaceAt(trace, 'reqMatch', () => ({ returned: true })),
        },
        {
            name: 'non-ok response attaches date parser',
            law: 'client-transport/request-and-plugin',
            history: { constructed: 'non-ok-skipped' },
            corrupt: (trace) => replaceAt(trace, 'parserAttached', () => true),
        },
    ],
})

type DirtyField = 'clean' | 'isPending' | 'data' | 'error' | 'isRefetching'
type DefensiveSessionShape = 'null-session' | 'null-user' | 'undefined-state' | 'subscribe-null'
type FetchOutcomeMode = 'resolve' | 'http-error' | 'reject'
type RaceMode =
    | 'overlap-success'
    | 'overlap-reject'
    | 'epoch-stale-success'
    | 'epoch-stale-error'
    | 'epoch-stale-throw'
    | 'settle-reset-clear'
type LifecyclePhase =
    | 'unmounted-signal'
    | 'mount-switch-signout-refresh'
    | 'unmount-cleanup'
    | 'unmount-no-signal-switch'
    | 'ssr-isolation'

type ControllerTransitionHistory =
    | {
          readonly op: 'meta-and-helpers'
          readonly useRootExempt: boolean
          readonly useRegexExempt: boolean
          readonly docAccepted: boolean
          readonly routeKind:
              | 'doc-single'
              | 'other-single'
              | 'en-root'
              | 'en-doc'
              | 'root-star'
              | 'traversal-root-star'
              | 'invalid-wildcard'
              | 'invalid-doc-path'
              | 'regex-hit'
              | 'regex-miss'
              | 'unknown'
      }
    | {
          readonly op: 'unauth-and-defensive'
          readonly dirtyFieldOnUnauth: DirtyField
          readonly sessionShape: DefensiveSessionShape
      }
    | {
          readonly op: 'pending-and-manual'
          readonly checkMountAutoSkip: boolean
      }
    | {
          readonly op: 'fetch-and-race'
          readonly fetchMode: FetchOutcomeMode
          readonly raceMode: RaceMode
      }
    | {
          readonly op: 'store-lifecycle'
          readonly phase: LifecyclePhase
          readonly useRootExempt: boolean
      }

const controllerTransitionArb: Arbitrary<ControllerTransitionHistory> = weighted(
    [
        3,
        fc.record({
            op: fc.constant('meta-and-helpers' as const),
            useRootExempt: fc.boolean(),
            useRegexExempt: fc.boolean(),
            docAccepted: fc.boolean(),
            routeKind: fc.constantFrom(
                'doc-single' as const,
                'other-single' as const,
                'en-root' as const,
                'en-doc' as const,
                'root-star' as const,
                'traversal-root-star' as const,
                'invalid-wildcard' as const,
                'invalid-doc-path' as const,
                'regex-hit' as const,
                'regex-miss' as const,
                'unknown' as const,
            ),
        }),
    ],
    [
        3,
        fc.record({
            op: fc.constant('unauth-and-defensive' as const),
            dirtyFieldOnUnauth: fc.constantFrom<DirtyField>('clean', 'isPending', 'data', 'error', 'isRefetching'),
            sessionShape: fc.constantFrom<DefensiveSessionShape>(
                'null-session',
                'null-user',
                'undefined-state',
                'subscribe-null',
            ),
        }),
    ],
    [
        2,
        fc.record({
            op: fc.constant('pending-and-manual' as const),
            checkMountAutoSkip: fc.boolean(),
        }),
    ],
    [
        4,
        fc.record({
            op: fc.constant('fetch-and-race' as const),
            fetchMode: fc.constantFrom<FetchOutcomeMode>('resolve', 'http-error', 'reject'),
            raceMode: fc.constantFrom<RaceMode>(
                'overlap-success',
                'overlap-reject',
                'epoch-stale-success',
                'epoch-stale-error',
                'epoch-stale-throw',
                'settle-reset-clear',
            ),
        }),
    ],
    [
        3,
        fc.record({
            op: fc.constant('store-lifecycle' as const),
            phase: fc.constantFrom<LifecyclePhase>(
                'unmounted-signal',
                'mount-switch-signout-refresh',
                'unmount-cleanup',
                'unmount-no-signal-switch',
                'ssr-isolation',
            ),
            useRootExempt: fc.boolean(),
        }),
    ],
)

function modelMetaAndHelpers(h: Extract<ControllerTransitionHistory, { op: 'meta-and-helpers' }>): readonly Entry[] {
    const exemptMatches =
        h.routeKind === 'doc-single' ||
        h.routeKind === 'en-doc' ||
        ((h.routeKind === 'root-star' || h.routeKind === 'traversal-root-star') && h.useRootExempt) ||
        (h.routeKind === 'regex-hit' && true) ||
        (h.routeKind === 'unknown' && h.useRootExempt)
    return [
        [
            'pluginMeta',
            {
                id: 'consent',
                hasInferServerPlugin: true,
                pathMethods: {
                    '/consent/status': 'GET',
                    '/consent/accept': 'POST',
                    '/consent/revoke': 'POST',
                },
                fetchPluginsCount: 1,
                listenerSignal: '$consentSignal',
                acceptMatch: true,
                revokeMatch: true,
                otherMatch: false,
            },
        ],
        [
            'helpers',
            {
                hasConsentUndef: { returned: false },
                hasConsentTerms: { returned: h.docAccepted },
                hasConsentMarketing: { returned: false },
                routeExempt: { returned: exemptMatches },
            },
        ],
    ]
}

function modelControllerTransitions(h: ControllerTransitionHistory): readonly Entry[] {
    if (h.op === 'meta-and-helpers') return modelMetaAndHelpers(h)
    if (h.op === 'unauth-and-defensive') {
        const shouldClearDirty = h.dirtyFieldOnUnauth !== 'clean'
        return [
            [
                'unauth',
                {
                    initialSignalFalse: true,
                    nullDataIdle: { returned: true },
                    bindAuthUnauth: true,
                    dirtyCleared: shouldClearDirty,
                    cleanSkipsSet: true,
                    finalRet: { data: null, error: null },
                    sessionHandled: true,
                },
            ],
        ]
    }
    if (h.op === 'pending-and-manual') {
        return [
            [
                'pending',
                {
                    bindAuthPending: true,
                    ...(h.checkMountAutoSkip ? { pendingAutoSkipped: true } : {}),
                    refetchAwaitsResult: true,
                    fetchMethodIsGet: true,
                    ...(h.checkMountAutoSkip
                        ? {
                              authQuerySymbol: true,
                              mountImmediateRefetchSingleFetch: true,
                              autoMountFetchesWithoutSignal: true,
                              getDuringUnmountDelaySkipsAutoFetch: true,
                          }
                        : {}),
                    queryPersistence: {
                        actionQuerySent: { locale: 'ja', tag: 'a' },
                        signalResyncKeepsQuery: { locale: 'ja', tag: 'a' },
                        arglessRefetchKeepsQuery: { locale: 'ja', tag: 'a' },
                        atomRefetchUpdatesQuery: { locale: 'fr' },
                        emptyObjClearsQuery: {},
                        accountSwitchClearsQuery: {},
                        signOutClearsQuery: {},
                    },
                },
            ],
        ]
    }
    if (h.op === 'fetch-and-race') {
        const expectedFetchError =
            h.fetchMode === 'resolve' ? null : h.fetchMode === 'http-error' ? 'http boom' : 'current boom'
        return [
            [
                'race',
                {
                    onRequestSetsRefetching: true,
                    onRequestSetsPendingOnlyWhenNull: true,
                    afterFetchClean: true,
                    directSuccessClearsError: true,
                    fetchError: expectedFetchError,
                    fetchHasData: h.fetchMode === 'resolve',
                    unauthorizedClearsData: true,
                    serverErrorKeepsData: true,
                    raceClean: true,
                    actionExemptExplicit: true,
                    actionExemptFallback: h.fetchMode === 'resolve',
                },
            ],
        ]
    }
    return [
        [
            'lifecycle',
            h.phase === 'unmounted-signal'
                ? {
                      staleSignalResetsAndWaitsUntilSettled: true,
                      unmountedErrorSessionKeepsStale: true,
                      unmountedManualRefetchSyncsSession: true,
                      unmountedManualRefetchFailsClosedOnError: true,
                      unmountedManualRefetchSignoutSkipsConsentFetch: true,
                  }
                : h.phase === 'mount-switch-signout-refresh'
                  ? {
                        firstMountDoesNotReset: true,
                        dupSameUserSkipped: true,
                        pendingIgnored: true,
                        switchUserResetsAndNotifies: true,
                        sameUserNewSessionIdResetsAndNotifies: true,
                        signOutClearsWithoutNotify: true,
                        dupNullSkippedClear: true,
                        nullRefreshClearsBackToNotPending: true,
                        refreshIgnoresRefetchingThenCompletes: true,
                    }
                  : h.phase === 'unmount-no-signal-switch'
                    ? {
                          firstUnmountedUnauthRefetchKeepsEpochZero: true,
                          firstUnmountedAuthRefetchKeepsEpochZero: true,
                          sameUserUnmountedRefetchDoesNotReset: true,
                          pendingRefetchKeepsCachedUser: true,
                          unmountedExemptForSameUser: true,
                          remountSameUserNoReset: true,
                          unmountedSwitchBlocksExemptLeak: true,
                          unmountedRefetchSwitchResetsMidFlightAndDropsOn503: true,
                          sameUserNewSessionIdResetsAndDropsOn503: true,
                          atomRefetchSameUserNewSessionIdDropsOn503: true,
                          remountAfterSwitchWithoutSignalResets: true,
                          unmountedSignoutRefetchClearsWithoutFetch: true,
                          unauthNullDoesNotMatchNullCacheExempt: true,
                      }
                    : h.phase === 'ssr-isolation'
                      ? {
                            ssrOnMountSkippedSignal: true,
                            ssrActionRefetchNoop: true,
                            ssrScopedFetchNoop: true,
                            ssrColdStaysNull: true,
                            ssrRefetchAtomUntouched: true,
                            ssrQueryNotStored: {},
                            ssrExemptFallbackBlocked: true,
                            ssrExplicitStatusAllowed: true,
                        }
                      : { unmountCleansUpAndWaitsForStaleRefresh: true },
        ],
    ]
}

const CONTROLLER_STATES = [
    'clean-unauth-skip',
    'dirty-unauth-clear',
    'root-star-exempt',
    'regex-exempt',
    'pending-manual-await',
    'race-isolated',
    'lifecycle-transitions',
] as const

type ControllerState = (typeof CONTROLLER_STATES)[number]

function reachController(h: ControllerTransitionHistory): readonly ControllerState[] {
    if (h.op === 'meta-and-helpers') {
        const out: ControllerState[] = []
        if (h.useRootExempt) out.push('root-star-exempt')
        if (h.useRegexExempt) out.push('regex-exempt')
        return out
    }
    if (h.op === 'unauth-and-defensive') {
        return [h.dirtyFieldOnUnauth === 'clean' ? 'clean-unauth-skip' : 'dirty-unauth-clear']
    }
    if (h.op === 'pending-and-manual') return ['pending-manual-await']
    if (h.op === 'fetch-and-race') return ['race-isolated']
    return ['lifecycle-transitions']
}

type MockSessionState = AuthQueryState<{ user: { id: string }; session?: { id: string } }>
type MockError = NonNullable<MockSessionState['error']>
const makeError = (status: number, message: string): MockError => new BetterFetchError(status, 'Err', { message })
const makeRequest = (): Parameters<NonNullable<BetterFetchOption['onError']>>[0]['request'] => ({
    url: 'http://localhost/consent/status',
    headers: new Headers(),
    body: undefined,
    method: 'GET',
    signal: new AbortController().signal,
    retry: 0,
})

oracleProperty<ControllerTransitionHistory, readonly Entry[]>({
    id: 'client/controller-and-store-transitions',
    owns: ['packages/better-consent/src/client.ts'],
    law: {
        statement:
            'consentClient exposes consent pathMethods, fetchPlugins, atomListeners, and isExemptPath with controller fallback; scopedFetch skips unmounted pending calls, clears dirty unauthenticated state without redundant writes on clean state, isolates overlapping/reset/epoch-stale resolves and rejections cleanly, awaits refetch(), and transitions cleanly across $sessionSignal, onMount/unmount, and session subscribe.',
        authority: 'Spec §5.4 Nanostores client state isolation and helper behavior.',
        limits: 'Drives plugin getAtoms and getActions directly with a deterministic nanostores mock store.',
    },
    histories: {
        arbitrary: controllerTransitionArb,
        runs: 120,
        fixedSeeds: SEEDS,
        states: CONTROLLER_STATES,
        constructed: [
            {
                name: 'clean-root-regex',
                enters: ['root-star-exempt', 'regex-exempt'],
                build: (): ControllerTransitionHistory => ({
                    op: 'meta-and-helpers',
                    useRootExempt: true,
                    useRegexExempt: true,
                    docAccepted: true,
                    routeKind: 'root-star',
                }),
            },
            {
                name: 'traversal-root-star-and-invalid-doc',
                enters: ['root-star-exempt'],
                build: (): ControllerTransitionHistory => ({
                    op: 'meta-and-helpers',
                    useRootExempt: true,
                    useRegexExempt: false,
                    docAccepted: true,
                    routeKind: 'traversal-root-star',
                }),
            },
            {
                name: 'invalid-wildcard-prefix',
                enters: [],
                build: (): ControllerTransitionHistory => ({
                    op: 'meta-and-helpers',
                    useRootExempt: false,
                    useRegexExempt: false,
                    docAccepted: false,
                    routeKind: 'invalid-wildcard',
                }),
            },
            {
                name: 'invalid-doc-path-ignored',
                enters: [],
                build: (): ControllerTransitionHistory => ({
                    op: 'meta-and-helpers',
                    useRootExempt: false,
                    useRegexExempt: false,
                    docAccepted: false,
                    routeKind: 'invalid-doc-path',
                }),
            },
            {
                name: 'clean-unauth-skip',
                enters: ['clean-unauth-skip'],
                build: (): ControllerTransitionHistory => ({
                    op: 'unauth-and-defensive',
                    dirtyFieldOnUnauth: 'clean',
                    sessionShape: 'null-session',
                }),
            },
            {
                name: 'dirty-is-pending',
                enters: ['dirty-unauth-clear'],
                build: (): ControllerTransitionHistory => ({
                    op: 'unauth-and-defensive',
                    dirtyFieldOnUnauth: 'isPending',
                    sessionShape: 'null-user',
                }),
            },
            {
                name: 'dirty-data',
                enters: ['dirty-unauth-clear'],
                build: (): ControllerTransitionHistory => ({
                    op: 'unauth-and-defensive',
                    dirtyFieldOnUnauth: 'data',
                    sessionShape: 'undefined-state',
                }),
            },
            {
                name: 'dirty-error',
                enters: ['dirty-unauth-clear'],
                build: (): ControllerTransitionHistory => ({
                    op: 'unauth-and-defensive',
                    dirtyFieldOnUnauth: 'error',
                    sessionShape: 'subscribe-null',
                }),
            },
            {
                name: 'dirty-refetching',
                enters: ['dirty-unauth-clear'],
                build: (): ControllerTransitionHistory => ({
                    op: 'unauth-and-defensive',
                    dirtyFieldOnUnauth: 'isRefetching',
                    sessionShape: 'null-session',
                }),
            },
            {
                name: 'pending-manual-await',
                enters: ['pending-manual-await'],
                build: (): ControllerTransitionHistory => ({ op: 'pending-and-manual', checkMountAutoSkip: true }),
            },
            {
                name: 'race-overlap-success',
                enters: ['race-isolated'],
                build: (): ControllerTransitionHistory => ({
                    op: 'fetch-and-race',
                    fetchMode: 'resolve',
                    raceMode: 'overlap-success',
                }),
            },
            {
                name: 'lifecycle-mount-switch',
                enters: ['lifecycle-transitions'],
                build: (): ControllerTransitionHistory => ({
                    op: 'store-lifecycle',
                    phase: 'mount-switch-signout-refresh',
                    useRootExempt: false,
                }),
            },
            {
                name: 'lifecycle-unmount-no-signal-switch',
                enters: ['lifecycle-transitions'],
                build: (): ControllerTransitionHistory => ({
                    op: 'store-lifecycle',
                    phase: 'unmount-no-signal-switch',
                    useRootExempt: false,
                }),
            },
            {
                name: 'lifecycle-ssr-isolation',
                enters: ['lifecycle-transitions'],
                build: (): ControllerTransitionHistory => ({
                    op: 'store-lifecycle',
                    phase: 'ssr-isolation',
                    useRootExempt: false,
                }),
            },
            {
                name: 'lifecycle-unmounted-signal',
                enters: ['lifecycle-transitions'],
                build: (): ControllerTransitionHistory => ({
                    op: 'store-lifecycle',
                    phase: 'unmounted-signal',
                    useRootExempt: false,
                }),
            },
            {
                name: 'lifecycle-unmount-cleanup',
                enters: ['lifecycle-transitions'],
                build: (): ControllerTransitionHistory => ({
                    op: 'store-lifecycle',
                    phase: 'unmount-cleanup',
                    useRootExempt: false,
                }),
            },
        ],
    },
    work: { ratio: 1.1 },
    reached: reachController,
    model: modelControllerTransitions,
    driver: async (h, observe) => {
        const mods = await loadWireAndClient(observe)
        if (!mods) return

        const termsDoc: ConsentStatus<'terms'>['documents'][number] = {
            document: 'terms',
            version: '1',
            required: true,
            revocable: false,
            applicable: true,
            active: true,
            enforced: true,
            accepted: true,
            legacyAccepted: false,
            acceptedVersion: '1',
            acceptedAt: null,
            revokedAt: null,
            lastAction: null,
            variant: null,
            revision: null,
            revisions: null,
            acceptedRevision: null,
            effectiveAt: null,
            enforceAt: null,
            path: '/terms',
            scopes: [],
            upcoming: null,
        }
        const sampleTermsStatus: ConsentStatus<'terms'> = {
            hasPendingConsent: false,
            needsConsent: false,
            pendingDocuments: [],
            enforcedDocuments: [],
            documents: [termsDoc],
        }

        if (h.op === 'meta-and-helpers') {
            const exemptPatterns: (string | RegExp)[] = [
                ...(h.useRootExempt ? ['/*'] : []),
                ...(h.useRegexExempt ? [/^\/private$/gu] : []),
            ]
            const plugin = mods.client.consentClient({ exemptPaths: exemptPatterns })
            const listener = Array.isArray(plugin.atomListeners) ? plugin.atomListeners[0] : undefined
            observe('pluginMeta', {
                id: plugin.id,
                hasInferServerPlugin: Object.hasOwn(plugin, '$InferServerPlugin'),
                pathMethods: plugin.pathMethods,
                fetchPluginsCount: Array.isArray(plugin.fetchPlugins) ? plugin.fetchPlugins.length : null,
                listenerSignal: listener?.signal ?? null,
                acceptMatch: typeof listener?.matcher === 'function' ? listener.matcher('/consent/accept') : null,
                revokeMatch: typeof listener?.matcher === 'function' ? listener.matcher('/consent/revoke') : null,
                otherMatch: typeof listener?.matcher === 'function' ? listener.matcher('/sign-in/email') : null,
            })

            const regex = /^\/private$/gu
            const statusObj: ConsentStatus<'terms'> = {
                ...sampleTermsStatus,
                documents: [{ ...termsDoc, accepted: h.docAccepted }],
            }
            const multiStatus: ConsentStatus<'terms' | 'marketing'> = {
                ...sampleTermsStatus,
                documents: [
                    { ...termsDoc, accepted: h.docAccepted },
                    {
                        ...termsDoc,
                        document: 'marketing',
                        required: false,
                        revocable: true,
                        enforced: false,
                        accepted: false,
                        acceptedVersion: null,
                        path: null,
                    },
                ],
            }
            const routeOutcome = outcome(() => {
                if (h.routeKind === 'doc-single') return mods.client.isConsentExemptPath('/terms', statusObj)
                if (h.routeKind === 'other-single') return mods.client.isConsentExemptPath('/other', statusObj)
                if (h.routeKind === 'en-root')
                    return mods.client.isConsentExemptPath('/en', null, { exemptPaths: ['/'] })
                if (h.routeKind === 'en-doc')
                    return mods.client.isConsentExemptPath('/en/terms', null, { exemptPaths: ['/terms'] })
                if (h.routeKind === 'root-star')
                    return mods.client.isConsentExemptPath('/anything/here', null, {
                        exemptPaths: h.useRootExempt ? ['/*'] : [],
                    })
                if (h.routeKind === 'traversal-root-star')
                    return mods.client.isConsentExemptPath('/anything/here', null, {
                        exemptPaths: h.useRootExempt ? ['/a/../*'] : [],
                    })
                if (h.routeKind === 'invalid-wildcard') {
                    return (
                        mods.client.isConsentExemptPath('/en/legal/terms', null, {
                            exemptPaths: [...Array.from({ length: 60 }, () => '//admin/*'), 'admin/*', '/a/%2e%2e/*'],
                        }) || mods.client.isConsentExemptPath('/admin/users', null, { exemptPaths: ['//admin/*'] })
                    )
                }
                if (h.routeKind === 'invalid-doc-path') {
                    const badDocStatus: ConsentStatus<'terms'> = {
                        ...statusObj,
                        documents: [{ ...termsDoc, path: '//evil.com' }],
                    }
                    return mods.client.isConsentExemptPath('/terms', badDocStatus)
                }
                if (h.routeKind === 'regex-hit') {
                    return (
                        mods.client.isConsentExemptPath('/private', null, { exemptPaths: [regex] }) &&
                        mods.client.isConsentExemptPath('/private', null, { exemptPaths: [regex] })
                    )
                }
                if (h.routeKind === 'regex-miss') {
                    return mods.client.isConsentExemptPath('/public', null, { exemptPaths: [regex] })
                }
                return mods.client.isConsentExemptPath('/unknown', null, {
                    exemptPaths: h.useRootExempt ? ['/*'] : [],
                })
            })
            observe('helpers', {
                hasConsentUndef: outcome(() => mods.client.hasConsent(undefined, 'terms')),
                hasConsentTerms: outcome(() => mods.client.hasConsent(statusObj, 'terms')),
                hasConsentMarketing: outcome(() => mods.client.hasConsent(multiStatus, 'marketing')),
                routeExempt: routeOutcome,
            })
            return
        }

        const plugin = mods.client.consentClient({ exemptPaths: [] })
        type FetchFn = Parameters<typeof plugin.getAtoms>[0]
        const okFetch = (async (_url: string, options?: BetterFetchOption) => {
            await options?.onRequest?.({} as Parameters<NonNullable<BetterFetchOption['onRequest']>>[0])
            await options?.onSuccess?.({
                data: sampleTermsStatus,
            } as Parameters<NonNullable<BetterFetchOption['onSuccess']>>[0])
            return { data: sampleTermsStatus, error: null }
        }) as unknown as FetchFn

        vi.stubGlobal('window', new EventTarget())
        try {
            if (h.op === 'unauth-and-defensive') {
                const initAtoms = plugin.getAtoms(okFetch)
                const initialSignalFalse = !initAtoms.$consentSignal.get()
                const idleSess = atom<MockSessionState>({
                    data: null,
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                const nullDataIdle = outcome(() => {
                    plugin.getActions(okFetch, {
                        atoms: { ...initAtoms, session: idleSess, $sessionSignal: atom(false) },
                        notify: () => {},
                        listen: () => {},
                    })
                    const unsub = initAtoms.$consentSignal.subscribe(() => {})
                    unsub()
                    return !initAtoms.consentStatus.value.isPending
                })
                cleanStores(initAtoms.$consentSignal)

                const atomsUnauth = plugin.getAtoms(okFetch)
                const unauthInit = outcome(() =>
                    plugin.getActions(okFetch, {
                        atoms: { ...atomsUnauth, session: idleSess, $sessionSignal: atom(false) },
                        notify: () => {},
                        listen: () => {},
                    }),
                )
                if ('threw' in unauthInit) {
                    cleanStores(atomsUnauth.consentStatus, atomsUnauth.$consentSignal)
                    observe('unauth', { unauthInit })
                    return
                }
                const unauthAtom = atomsUnauth.consentStatus
                const bindAuthUnauth =
                    !unauthAtom.value.isPending &&
                    typeof unauthAtom.value.isRefetching === 'boolean' &&
                    !unauthAtom.value.isRefetching &&
                    typeof unauthAtom.value.refetch === 'function' &&
                    (atomsUnauth.$consentEpoch?.value ?? -1) === 1
                const unsubUnauth = unauthAtom.subscribe(() => {})
                unauthAtom.set({
                    ...unauthAtom.get(),
                    data: h.dirtyFieldOnUnauth === 'data' ? sampleTermsStatus : null,
                    error: h.dirtyFieldOnUnauth === 'error' ? makeError(500, 'e') : null,
                    isPending: h.dirtyFieldOnUnauth === 'isPending',
                    isRefetching: h.dirtyFieldOnUnauth === 'isRefetching',
                })
                let setCount = 0
                const origSet = unauthAtom.set.bind(unauthAtom)
                unauthAtom.set = (val: ReturnType<typeof unauthAtom.get>) => {
                    setCount++
                    origSet(val)
                }
                if (typeof unauthAtom.get().refetch === 'function') {
                    await unauthAtom.get().refetch()
                }
                const after = { ...unauthAtom.value }
                unsubUnauth()
                cleanStores(unauthAtom, atomsUnauth.$consentSignal)
                const dirtyCleared =
                    setCount >= 1 &&
                    !after.isPending &&
                    after.data === null &&
                    after.error === null &&
                    !after.isRefetching
                const cleanSkipsSet = h.dirtyFieldOnUnauth === 'clean' ? setCount === 0 : true

                let sessionHandled = false
                if (h.sessionShape === 'null-session') {
                    sessionHandled = !after.isPending
                } else if (h.sessionShape === 'null-user') {
                    const sessAtom = atom<MockSessionState>({
                        data: { user: null } as unknown as NonNullable<MockSessionState['data']>,
                        error: null,
                        isPending: false,
                        isRefetching: false,
                        refetch: async () => {},
                    })
                    const a = plugin.getAtoms(okFetch)
                    const out = outcome(() =>
                        plugin.getActions(okFetch, {
                            atoms: { ...a, session: sessAtom, $sessionSignal: atom(false) },
                            notify: () => {},
                            listen: () => {},
                        }),
                    )
                    const g = outcome(() => a.consentStatus.get().isPending)
                    cleanStores(a.consentStatus, a.$consentSignal)
                    sessionHandled = !('threw' in out) && 'returned' in g && g.returned === false
                } else if (h.sessionShape === 'undefined-state') {
                    const sessAtom = atom<MockSessionState>(undefined as unknown as MockSessionState)
                    const a = plugin.getAtoms(okFetch)
                    const out = outcome(() =>
                        plugin.getActions(okFetch, {
                            atoms: { ...a, session: sessAtom, $sessionSignal: atom(false) },
                            notify: () => {},
                            listen: () => {},
                        }),
                    )
                    const g = outcome(() => a.consentStatus.get().isPending)
                    cleanStores(a.consentStatus, a.$consentSignal)
                    sessionHandled =
                        !('threw' in out) && 'returned' in g && g.returned === false && !a.consentStatus.value.isPending
                } else {
                    const subAtoms = plugin.getAtoms(okFetch)
                    const subSess = atom<MockSessionState>({
                        data: { user: { id: 'u0' } },
                        error: null,
                        isPending: false,
                        isRefetching: false,
                        refetch: async () => {},
                    })
                    const subInit = outcome(() =>
                        plugin.getActions(okFetch, {
                            atoms: { ...subAtoms, session: subSess, $sessionSignal: atom(false) },
                            notify: () => {},
                            listen: () => {},
                        }),
                    )
                    if ('threw' in subInit) {
                        cleanStores(subAtoms.$consentSignal)
                        observe('unauth', { subInit })
                        return
                    }
                    const unsub = subAtoms.$consentSignal.subscribe(() => {})
                    const subOut = outcome(() =>
                        subSess.set({
                            data: null,
                            error: null,
                            isPending: false,
                            isRefetching: false,
                            refetch: async () => {},
                        }),
                    )
                    sessionHandled = !('threw' in subOut) && !subAtoms.consentStatus.get().isPending
                    unsub()
                    cleanStores(subAtoms.$consentSignal)
                }

                observe('unauth', {
                    initialSignalFalse,
                    nullDataIdle,
                    bindAuthUnauth,
                    dirtyCleared,
                    cleanSkipsSet,
                    finalRet: { data: after.data, error: after.error },
                    sessionHandled,
                })
                return
            }

            if (h.op === 'pending-and-manual') {
                const pendingSess = atom<MockSessionState>({
                    data: null,
                    error: null,
                    isPending: true,
                    isRefetching: false,
                    refetch: async () => {},
                })
                let fetchCount = 0
                let lastMethod: string | undefined
                let resolvedInMock = false
                let releaseManual!: () => void
                const manualGate = new Promise<void>((r) => {
                    releaseManual = r
                })
                const manualFetch = (async (_url: string, options?: BetterFetchOption) => {
                    fetchCount++
                    lastMethod = options?.method
                    await manualGate
                    resolvedInMock = true
                    const res = { data: sampleTermsStatus, error: null }
                    await options?.onSuccess?.({
                        data: sampleTermsStatus,
                    } as Parameters<NonNullable<BetterFetchOption['onSuccess']>>[0])
                    return res
                }) as unknown as FetchFn

                const atoms = plugin.getAtoms(manualFetch)
                const actions = plugin.getActions(manualFetch, {
                    atoms: { ...atoms, session: pendingSess, $sessionSignal: atom(false) },
                    notify: () => {},
                    listen: () => {},
                })
                const initialAtom = atoms.consentStatus.value
                const bindAuthPending =
                    initialAtom.data === null &&
                    initialAtom.error === null &&
                    initialAtom.isPending &&
                    typeof initialAtom.isRefetching === 'boolean' &&
                    !initialAtom.isRefetching &&
                    typeof initialAtom.refetch === 'function' &&
                    (atoms.$consentEpoch?.value ?? -1) === 0
                let pendingAutoSkipped: boolean | undefined
                let mountImmediateRefetchSingleFetch: boolean | undefined
                let autoMountFetchesWithoutSignal: boolean | undefined
                let getDuringUnmountDelaySkipsAutoFetch: boolean | undefined
                if (h.checkMountAutoSkip) {
                    const unsub = atoms.consentStatus.subscribe(() => {})
                    atoms.$consentSignal.set(!atoms.$consentSignal.get())
                    await Promise.resolve()
                    await Promise.resolve()
                    pendingAutoSkipped = fetchCount === 0
                    unsub()
                    cleanStores(atoms.consentStatus)

                    let immediateFetches = 0
                    const immFetch = (async (_url: string, opts?: BetterFetchOption) => {
                        immediateFetches++
                        await opts?.onRequest?.({} as Parameters<NonNullable<BetterFetchOption['onRequest']>>[0])
                        await opts?.onSuccess?.({
                            data: sampleTermsStatus,
                        } as Parameters<NonNullable<BetterFetchOption['onSuccess']>>[0])
                        return { data: sampleTermsStatus, error: null }
                    }) as unknown as FetchFn
                    const immAtoms = plugin.getAtoms(immFetch)
                    const immSess = atom<MockSessionState>({
                        data: { user: { id: 'u_imm' }, session: { id: 's_imm' } },
                        error: null,
                        isPending: false,
                        isRefetching: false,
                        refetch: async () => {},
                    })
                    const immActions = plugin.getActions(immFetch, {
                        atoms: { ...immAtoms, session: immSess, $sessionSignal: atom(false) },
                        notify: () => {},
                        listen: () => {},
                    })
                    const unsubImm = immAtoms.consentStatus.subscribe(() => {})
                    await immActions.consent.refetch()
                    await Promise.resolve()
                    await Promise.resolve()
                    mountImmediateRefetchSingleFetch = immediateFetches === 1
                    unsubImm()
                    cleanStores(immAtoms.consentStatus, immAtoms.$consentSignal)

                    let autoFetches = 0
                    const autoFetch = (async (_url: string, opts?: BetterFetchOption) => {
                        autoFetches++
                        await opts?.onRequest?.({} as Parameters<NonNullable<BetterFetchOption['onRequest']>>[0])
                        await opts?.onSuccess?.({
                            data: sampleTermsStatus,
                        } as Parameters<NonNullable<BetterFetchOption['onSuccess']>>[0])
                        return { data: sampleTermsStatus, error: null }
                    }) as unknown as FetchFn
                    const autoAtoms = plugin.getAtoms(autoFetch)
                    plugin.getActions(autoFetch, {
                        atoms: { ...autoAtoms, session: immSess, $sessionSignal: atom(false) },
                        notify: () => {},
                        listen: () => {},
                    })
                    const unsubAuto = autoAtoms.consentStatus.subscribe(() => {})
                    await Promise.resolve()
                    await Promise.resolve()
                    await Promise.resolve()
                    await Promise.resolve()
                    autoMountFetchesWithoutSignal = autoFetches === 1 && autoAtoms.consentStatus.value.data !== null
                    unsubAuto()
                    cleanStores(autoAtoms.consentStatus, autoAtoms.$consentSignal)

                    let getFetches = 0
                    const getFetch = (async (_url: string, opts?: BetterFetchOption) => {
                        getFetches++
                        await opts?.onSuccess?.({
                            data: sampleTermsStatus,
                        } as Parameters<NonNullable<BetterFetchOption['onSuccess']>>[0])
                        return { data: sampleTermsStatus, error: null }
                    }) as unknown as FetchFn
                    const getAtoms = plugin.getAtoms(getFetch)
                    plugin.getActions(getFetch, {
                        atoms: { ...getAtoms, session: immSess, $sessionSignal: atom(false) },
                        notify: () => {},
                        listen: () => {},
                    })
                    void getAtoms.consentStatus.get()
                    await Promise.resolve()
                    await Promise.resolve()
                    getAtoms.$consentSignal.set(!getAtoms.$consentSignal.get())
                    await Promise.resolve()
                    await Promise.resolve()
                    getDuringUnmountDelaySkipsAutoFetch = getFetches === 0
                    cleanStores(getAtoms.consentStatus, getAtoms.$consentSignal)
                }
                let settledBeforeGate = false
                const manualPromise = actions.consent.refetch().then(() => {
                    if (!resolvedInMock) settledBeforeGate = true
                })
                await Promise.resolve()
                await Promise.resolve()
                await Promise.resolve()
                releaseManual()
                await manualPromise
                cleanStores(atoms.$consentSignal)

                const seenQueries: Record<string, unknown>[] = []
                const qFetch = (async (_url: string, opts?: BetterFetchOption) => {
                    const captured = (opts?.query as Record<string, unknown> | undefined) ?? {}
                    seenQueries.push(structuredClone(captured))
                    captured.tampered = 'bad'
                    await opts?.onRequest?.({} as Parameters<NonNullable<BetterFetchOption['onRequest']>>[0])
                    await opts?.onSuccess?.({
                        data: sampleTermsStatus,
                    } as Parameters<NonNullable<BetterFetchOption['onSuccess']>>[0])
                    return { data: sampleTermsStatus, error: null }
                }) as unknown as FetchFn

                const qSess = atom<MockSessionState>({
                    data: { user: { id: 'u_q1' } },
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                const qAtoms = plugin.getAtoms(qFetch)
                const qActions = plugin.getActions(qFetch, {
                    atoms: { ...qAtoms, session: qSess, $sessionSignal: atom(false) },
                    notify: (name: string) => {
                        if (name === '$consentSignal') {
                            qAtoms.$consentSignal.set(!qAtoms.$consentSignal.get())
                        }
                    },
                    listen: () => {},
                })
                const qUnsubStatus = qAtoms.consentStatus.subscribe(() => {})
                const qUnsubSignal = qAtoms.$consentSignal.subscribe(() => {})
                await Promise.resolve()
                await Promise.resolve()
                seenQueries.length = 0

                const mutQuery: Record<string, unknown> = { locale: 'ja', tag: 'a' }
                const pActionQuery = qActions.consent.refetch({ query: mutQuery })
                mutQuery.locale = 'mutated'
                await pActionQuery
                const actionQuerySent = seenQueries.at(-1) ?? null

                qAtoms.$consentSignal.set(!qAtoms.$consentSignal.get())
                await Promise.resolve()
                await Promise.resolve()
                const signalResyncKeepsQuery = seenQueries.at(-1) ?? null

                await qActions.consent.refetch()
                const arglessRefetchKeepsQuery = seenQueries.at(-1) ?? null

                await qAtoms.consentStatus.get().refetch({ query: { locale: 'fr' } })
                const atomRefetchUpdatesQuery = seenQueries.at(-1) ?? null

                await qActions.consent.refetch({})
                const emptyObjClearsQuery = seenQueries.at(-1) ?? null

                await qAtoms.consentStatus.get().refetch({ query: { locale: 'de' } })
                seenQueries.length = 0
                qSess.set({
                    data: { user: { id: 'u_q2' } },
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                await Promise.resolve()
                await Promise.resolve()
                const accountSwitchClearsQuery = seenQueries.at(-1) ?? null

                await qActions.consent.refetch({ query: { locale: 'es' } })
                qSess.set({
                    data: null,
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                seenQueries.length = 0
                qSess.set({
                    data: { user: { id: 'u_q3' } },
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                await Promise.resolve()
                await Promise.resolve()
                const signOutClearsQuery = seenQueries.at(-1) ?? null

                qUnsubStatus()
                qUnsubSignal()
                cleanStores(qAtoms.consentStatus, qAtoms.$consentSignal)

                observe('pending', {
                    bindAuthPending,
                    ...(pendingAutoSkipped !== undefined ? { pendingAutoSkipped } : {}),
                    refetchAwaitsResult: !settledBeforeGate && resolvedInMock,
                    fetchMethodIsGet: lastMethod === 'GET',
                    ...(h.checkMountAutoSkip
                        ? {
                              authQuerySymbol:
                                  Reflect.get(atoms.consentStatus, Symbol.for('better-auth:auth-query')) === true,
                              mountImmediateRefetchSingleFetch,
                              autoMountFetchesWithoutSignal,
                              getDuringUnmountDelaySkipsAutoFetch,
                          }
                        : {}),
                    queryPersistence: {
                        actionQuerySent,
                        signalResyncKeepsQuery,
                        arglessRefetchKeepsQuery,
                        atomRefetchUpdatesQuery,
                        emptyObjClearsQuery,
                        accountSwitchClearsQuery,
                        signOutClearsQuery,
                    },
                })
                return
            }

            if (h.op === 'fetch-and-race') {
                let mode: 'resolve' | 'resolve-direct' | 'hold' | 'http-error' | 'http-401' | 'reject' = h.fetchMode
                let cbEvents: string[] = []
                let holdFireRequest: (() => Promise<void>) | undefined
                let holdResolve: ((v: { data: ConsentStatus<'terms'>; error: null }) => void) | undefined
                let holdReject: ((e: Error) => void) | undefined
                let holdRejectPlain: ((e: Error) => void) | undefined
                let skipErrCb = false

                const cbFetch = (async (_url: string, opts?: BetterFetchOption) => {
                    cbEvents.push('raw-enter')
                    if (mode === 'hold') {
                        return new Promise<{ data: ConsentStatus<'terms'>; error: null }>((res, rej) => {
                            holdFireRequest = async () => {
                                await opts?.onRequest?.(
                                    {} as Parameters<NonNullable<BetterFetchOption['onRequest']>>[0],
                                )
                            }
                            holdResolve = (v) => {
                                void Promise.resolve(
                                    opts?.onRequest?.({} as Parameters<NonNullable<BetterFetchOption['onRequest']>>[0]),
                                )
                                void Promise.resolve(
                                    opts?.onSuccess?.({
                                        data: sampleTermsStatus,
                                    } as Parameters<NonNullable<BetterFetchOption['onSuccess']>>[0]),
                                )
                                res(v)
                            }
                            holdReject = (e) => {
                                void Promise.resolve(
                                    opts?.onError?.({
                                        request: makeRequest(),
                                        error: makeError(500, e.message),
                                        response: new Response(null, { status: 500 }),
                                    }),
                                )
                                rej(e)
                            }
                            holdRejectPlain = (e) => {
                                if (skipErrCb) {
                                    rej(e)
                                    return
                                }
                                rej(e)
                            }
                        })
                    }
                    if (mode === 'http-error' || mode === 'http-401') {
                        const status = mode === 'http-401' ? 401 : 500
                        const msg = mode === 'http-401' ? 'unauth' : 'http boom'
                        await opts?.onRequest?.({} as Parameters<NonNullable<BetterFetchOption['onRequest']>>[0])
                        await opts?.onError?.({
                            request: makeRequest(),
                            error: makeError(status, msg),
                            response: new Response(null, { status }),
                        })
                        return { data: null, error: makeError(status, msg) }
                    }
                    if (mode === 'reject') {
                        await opts?.onRequest?.({} as Parameters<NonNullable<BetterFetchOption['onRequest']>>[0])
                        throw new Error('current boom')
                    }
                    if (mode === 'resolve-direct') {
                        await opts?.onSuccess?.({
                            data: sampleTermsStatus,
                        } as Parameters<NonNullable<BetterFetchOption['onSuccess']>>[0])
                        return { data: sampleTermsStatus, error: null }
                    }
                    await opts?.onRequest?.({} as Parameters<NonNullable<BetterFetchOption['onRequest']>>[0])
                    await opts?.onSuccess?.({
                        data: sampleTermsStatus,
                    } as Parameters<NonNullable<BetterFetchOption['onSuccess']>>[0])
                    return { data: sampleTermsStatus, error: null }
                }) as unknown as FetchFn

                const sessAtom = atom<MockSessionState>({
                    data: { user: { id: 'u1' } },
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                const atoms = plugin.getAtoms(cbFetch)
                const sigHooks = new Set<() => void>()
                const actions = plugin.getActions(cbFetch, {
                    atoms: { ...atoms, session: sessAtom, $sessionSignal: atom(false) },
                    notify: () => {},
                    listen: (_n: string, fn: () => void) => sigHooks.add(fn),
                })
                const unsub = atoms.$consentSignal.subscribe(() => {})
                await Promise.resolve()

                // Check selected fetchMode from a clean initial state
                mode = h.fetchMode
                await actions.consent.refetch().catch(() => {})
                const stAfterFetch = atoms.consentStatus.get()
                const afterFetchClean =
                    !stAfterFetch.isPending &&
                    !stAfterFetch.isRefetching &&
                    (h.fetchMode !== 'resolve' || stAfterFetch.error === null)
                let fetchError: string | null = null
                if (h.fetchMode === 'http-error') {
                    const errObj = stAfterFetch.error as { error?: { message?: unknown } } | null
                    fetchError = typeof errObj?.error?.message === 'string' ? errObj.error.message : null
                } else if (h.fetchMode === 'reject') {
                    fetchError = stAfterFetch.error instanceof Error ? stAfterFetch.error.message : null
                }
                const fetchHasData = stAfterFetch.data !== null
                const actionExemptExplicit = actions.consent.isExemptPath('/terms', sampleTermsStatus)
                const actionExemptFallback = actions.consent.isExemptPath('/terms')

                // Verify onRequest sets isPending: true when data is null and false when data exists,
                // plus 500 preserves data while 401 clears data.
                mode = 'resolve'
                await actions.consent.refetch()
                mode = 'http-error'
                await actions.consent.refetch()
                const serverErrorKeepsData = atoms.consentStatus.get().data !== null
                mode = 'http-401'
                await actions.consent.refetch()
                const unauthorizedClearsData = atoms.consentStatus.get().data === null
                mode = 'resolve-direct'
                await actions.consent.refetch()
                const directSuccessState = atoms.consentStatus.value
                const directSuccessClearsError =
                    directSuccessState.data !== null &&
                    directSuccessState.error === null &&
                    !directSuccessState.isPending &&
                    !directSuccessState.isRefetching
                mode = 'http-401'
                await actions.consent.refetch()

                holdFireRequest = undefined
                holdResolve = undefined
                mode = 'hold'
                const curDoneNull = actions.consent.refetch()
                await Promise.resolve()
                let pendingWhenNull = false
                if (typeof holdFireRequest === 'function') {
                    await (holdFireRequest as () => Promise<void>)()
                    const pendingSt = atoms.consentStatus.get()
                    pendingWhenNull = pendingSt.isPending && pendingSt.isRefetching && pendingSt.error === null
                }
                if (typeof holdResolve === 'function') {
                    ;(holdResolve as (v: { data: ConsentStatus<'terms'>; error: null }) => void)({
                        data: sampleTermsStatus,
                        error: null,
                    })
                }
                await curDoneNull

                holdFireRequest = undefined
                holdResolve = undefined
                mode = 'hold'
                const curDone = actions.consent.refetch()
                await Promise.resolve()
                let onRequestSetsRefetching = false
                let onRequestSetsPendingOnlyWhenNull = false
                if (typeof holdFireRequest === 'function') {
                    await (holdFireRequest as () => Promise<void>)()
                    onRequestSetsRefetching = atoms.consentStatus.get().isRefetching
                    onRequestSetsPendingOnlyWhenNull = pendingWhenNull && !atoms.consentStatus.get().isPending
                }
                if (typeof holdResolve === 'function') {
                    ;(holdResolve as (v: { data: ConsentStatus<'terms'>; error: null }) => void)({
                        data: sampleTermsStatus,
                        error: null,
                    })
                }
                await curDone

                let raceClean = false
                if (h.raceMode === 'overlap-success') {
                    holdResolve = undefined
                    mode = 'hold'
                    const req1Done = actions.consent.refetch().catch(() => {})
                    const req1Resolve = holdResolve
                    mode = 'resolve'
                    cbEvents = []
                    await actions.consent.refetch()
                    const req2Ran = cbEvents.includes('raw-enter')
                    const req2Won = atoms.consentStatus.get().data?.documents[0]?.document === 'terms'
                    cbEvents = []
                    const beforeStale = cbEvents.length
                    if (typeof req1Resolve === 'function') {
                        ;(req1Resolve as (v: { data: ConsentStatus<'terms'>; error: null }) => void)({
                            data: sampleTermsStatus,
                            error: null,
                        })
                    }
                    await req1Done
                    raceClean =
                        typeof req1Resolve === 'function' && req2Ran && req2Won && cbEvents.length === beforeStale
                } else if (h.raceMode === 'overlap-reject') {
                    holdReject = undefined
                    mode = 'hold'
                    const reqADone = atoms.consentStatus.get().refetch()
                    const rejectA = holdReject
                    mode = 'resolve'
                    await actions.consent.refetch()
                    if (typeof rejectA === 'function') {
                        ;(rejectA as (e: Error) => void)(new Error('late reject'))
                    }
                    await reqADone
                    raceClean = typeof rejectA === 'function' && atoms.consentStatus.get().error === null
                } else if (h.raceMode === 'epoch-stale-success') {
                    holdFireRequest = undefined
                    holdResolve = undefined
                    mode = 'hold'
                    const done = actions.consent.refetch()
                    const fire = holdFireRequest
                    const resolve = holdResolve
                    sessAtom.set({
                        data: null,
                        error: null,
                        isPending: false,
                        isRefetching: false,
                        refetch: async () => {},
                    })
                    if (typeof fire === 'function') {
                        await (fire as () => Promise<void>)()
                    }
                    if (typeof resolve === 'function') {
                        ;(resolve as (v: { data: ConsentStatus<'terms'>; error: null }) => void)({
                            data: sampleTermsStatus,
                            error: null,
                        })
                    }
                    await done
                    const st = atoms.consentStatus.get()
                    raceClean =
                        typeof fire === 'function' &&
                        typeof resolve === 'function' &&
                        st.data === null &&
                        st.error === null &&
                        !st.isPending &&
                        !st.isRefetching
                } else if (h.raceMode === 'epoch-stale-error') {
                    holdReject = undefined
                    mode = 'hold'
                    const done = actions.consent.refetch()
                    const reject = holdReject
                    sessAtom.set({
                        data: null,
                        error: null,
                        isPending: false,
                        isRefetching: false,
                        refetch: async () => {},
                    })
                    if (typeof reject === 'function') {
                        ;(reject as (e: Error) => void)(new Error('epoch stale onError'))
                    }
                    await done
                    raceClean = typeof reject === 'function' && atoms.consentStatus.get().error === null
                } else if (h.raceMode === 'epoch-stale-throw') {
                    holdRejectPlain = undefined
                    mode = 'hold'
                    skipErrCb = true
                    const done = actions.consent.refetch()
                    const reject = holdRejectPlain
                    sessAtom.set({
                        data: null,
                        error: null,
                        isPending: false,
                        isRefetching: false,
                        refetch: async () => {},
                    })
                    if (typeof reject === 'function') {
                        ;(reject as (e: Error) => void)(new Error('epoch stale throw'))
                    }
                    await done
                    raceClean = typeof reject === 'function' && atoms.consentStatus.get().error === null
                } else {
                    atoms.consentStatus.set({
                        ...atoms.consentStatus.get(),
                        data: sampleTermsStatus,
                        error: makeError(500, 'dirty1'),
                        isPending: false,
                        isRefetching: true,
                    })
                    for (const fn of sigHooks) fn()
                    for (const fn of sigHooks) fn()
                    const r = atoms.consentStatus.get()
                    const resetOk = r.data === null && r.error === null && r.isPending && !r.isRefetching
                    atoms.consentStatus.set({
                        ...atoms.consentStatus.get(),
                        data: sampleTermsStatus,
                        error: makeError(500, 'dirty2'),
                        isPending: true,
                        isRefetching: true,
                    })
                    sessAtom.set({
                        data: null,
                        error: null,
                        isPending: false,
                        isRefetching: false,
                        refetch: async () => {},
                    })
                    const c = atoms.consentStatus.get()
                    const clearOk = c.data === null && c.error === null && !c.isPending && !c.isRefetching
                    raceClean = resetOk && clearOk
                }

                unsub()
                cleanStores(atoms.$consentSignal)
                observe('race', {
                    onRequestSetsRefetching,
                    onRequestSetsPendingOnlyWhenNull,
                    afterFetchClean,
                    directSuccessClearsError,
                    fetchError,
                    fetchHasData,
                    unauthorizedClearsData,
                    serverErrorKeepsData,
                    raceClean,
                    actionExemptExplicit,
                    actionExemptFallback,
                })
                return
            }

            // op === 'store-lifecycle'
            if (h.phase === 'unmounted-signal') {
                const unmAtoms = plugin.getAtoms(okFetch)
                const unmHooks = new Set<() => void>()
                let unmNotify = 0
                let consentFetches = 0
                let sessionRefreshMode: 'ok-u2' | 'signout' | 'fail-error' | 'reject' = 'ok-u2'
                let unmSession!: ReturnType<typeof atom<MockSessionState>>
                const unmSessionRefetch = async () => {
                    if (sessionRefreshMode === 'reject') {
                        throw new Error('session refresh failed')
                    }
                    if (sessionRefreshMode === 'fail-error') {
                        unmSession.set({
                            data: { user: { id: 'u1' }, session: { id: 's1' } },
                            error: makeError(500, 'session error'),
                            isPending: false,
                            isRefetching: false,
                            refetch: unmSessionRefetch,
                        })
                        return
                    }
                    if (sessionRefreshMode === 'signout') {
                        unmSession.set({
                            data: null,
                            error: null,
                            isPending: false,
                            isRefetching: false,
                            refetch: unmSessionRefetch,
                        })
                        return
                    }
                    unmSession.set({
                        data: { user: { id: 'u2' }, session: { id: 's2' } },
                        error: null,
                        isPending: false,
                        isRefetching: false,
                        refetch: unmSessionRefetch,
                    })
                }
                unmSession = atom<MockSessionState>({
                    data: { user: { id: 'u1' }, session: { id: 's1' } },
                    error: null,
                    isPending: false,
                    isRefetching: true,
                    refetch: unmSessionRefetch,
                })
                const countingFetch = (async (_url: string, opts?: BetterFetchOption) => {
                    consentFetches++
                    return okFetch('/consent/status', opts)
                }) as unknown as FetchFn
                const unmStatusAtoms = plugin.getAtoms(countingFetch)
                const unmActions = plugin.getActions(countingFetch, {
                    atoms: { ...unmStatusAtoms, session: unmSession, $sessionSignal: atom(false) },
                    notify: (n: string) => {
                        if (n === '$consentSignal') unmNotify++
                    },
                    listen: (_n: string, fn: () => void) => unmHooks.add(fn),
                })

                // Unmounted $sessionSignal marks session stale, resets cache, and blocks remount notification until settled
                for (const fn of unmHooks) fn()
                for (const fn of unmHooks) fn()
                const epAfterSignal = unmStatusAtoms.$consentEpoch?.get() ?? -1
                const unsubUnm = unmStatusAtoms.$consentSignal.subscribe(() => {})
                const blockedWhileRefetching =
                    unmNotify === 0 && (unmStatusAtoms.$consentEpoch?.get() ?? -1) === epAfterSignal
                unmSession.set({
                    data: { user: { id: 'u1' }, session: { id: 's1' } },
                    error: makeError(500, 'err'),
                    isPending: false,
                    isRefetching: false,
                    refetch: unmSessionRefetch,
                })
                const unmountedErrorSessionKeepsStale = unmNotify === 0
                unmSession.set({
                    data: { user: { id: 'u1' }, session: { id: 's1' } },
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: unmSessionRefetch,
                })
                const staleSignalResetsAndWaitsUntilSettled =
                    blockedWhileRefetching &&
                    epAfterSignal === 1 &&
                    unmNotify === 1 &&
                    (unmStatusAtoms.$consentEpoch?.get() ?? -1) === 2
                unsubUnm()
                cleanStores(unmStatusAtoms.consentStatus, unmStatusAtoms.$consentSignal)

                // Manual refetch after unmounted $sessionSignal fails closed on session refresh error/throw
                for (const fn of unmHooks) fn()
                sessionRefreshMode = 'fail-error'
                await unmActions.consent.refetch()
                sessionRefreshMode = 'reject'
                await unmStatusAtoms.consentStatus.value.refetch()
                cleanStores(unmStatusAtoms.consentStatus, unmStatusAtoms.$consentSignal)
                const unmountedManualRefetchFailsClosedOnError =
                    consentFetches === 0 && unmStatusAtoms.consentStatus.value.data === null

                // Manual refetch after unmounted $sessionSignal sign-out skips /consent/status fetch and clears pending
                sessionRefreshMode = 'signout'
                await unmStatusAtoms.consentStatus.value.refetch()
                cleanStores(unmStatusAtoms.consentStatus, unmStatusAtoms.$consentSignal)
                const unmountedManualRefetchSignoutSkipsConsentFetch =
                    consentFetches === 0 &&
                    unmStatusAtoms.consentStatus.value.data === null &&
                    !unmStatusAtoms.consentStatus.value.isPending

                // Manual refetch after unmounted $sessionSignal switch refreshes session then fetches new user consent
                for (const fn of unmHooks) fn()
                sessionRefreshMode = 'ok-u2'
                await unmActions.consent.refetch({ query: { locale: 'ja' } })
                const syncedExemptAfterRefetch = unmActions.consent.isExemptPath('/terms')
                const unmountedManualRefetchSyncsSession =
                    consentFetches === 1 &&
                    syncedExemptAfterRefetch &&
                    unmStatusAtoms.consentStatus.value.data !== null &&
                    !unmStatusAtoms.consentStatus.value.isPending

                cleanStores(unmAtoms.$consentSignal, unmStatusAtoms.consentStatus, unmStatusAtoms.$consentSignal)
                observe('lifecycle', {
                    staleSignalResetsAndWaitsUntilSettled,
                    unmountedErrorSessionKeepsStale,
                    unmountedManualRefetchSyncsSession,
                    unmountedManualRefetchFailsClosedOnError,
                    unmountedManualRefetchSignoutSkipsConsentFetch,
                })
                return
            }

            const lifeAtoms = plugin.getAtoms(okFetch)
            const lifeHooks = new Set<() => void>()
            let lifeNotify = 0
            const lifeSession = atom<MockSessionState>({
                data: { user: { id: 'u1' } },
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            plugin.getActions(okFetch, {
                atoms: { ...lifeAtoms, session: lifeSession, $sessionSignal: atom(false) },
                notify: (n: string) => {
                    if (n === '$consentSignal') lifeNotify++
                },
                listen: (_n: string, fn: () => void) => lifeHooks.add(fn),
            })
            const emitSig = () => {
                for (const fn of lifeHooks) fn()
            }
            const ep = () => lifeAtoms.$consentEpoch?.get() ?? -1

            const unsub1 = lifeAtoms.$consentSignal.subscribe(() => {})
            if (h.phase === 'unmount-cleanup') {
                emitSig()
                emitSig()
                const epBefore = ep()
                const notifyBefore = lifeNotify
                unsub1()
                cleanStores(lifeAtoms.$consentSignal)
                lifeSession.set({
                    data: { user: { id: 'after_unmount' } },
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                const unsubWorked = ep() === epBefore && lifeNotify === notifyBefore
                emitSig()
                const epBeforeRemount = ep()
                lifeSession.set({
                    data: { user: { id: 'after_unmount' } },
                    error: null,
                    isPending: false,
                    isRefetching: true,
                    refetch: async () => {},
                })
                const unsub2 = lifeAtoms.$consentSignal.subscribe(() => {})
                const waitedWhileStale = ep() === epBeforeRemount && lifeNotify === notifyBefore
                lifeSession.set({
                    data: { user: { id: 'after_unmount' } },
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                const unmountCleansUpAndWaitsForStaleRefresh =
                    unsubWorked && waitedWhileStale && ep() === epBeforeRemount + 1 && lifeNotify === notifyBefore + 1
                unsub2()
                cleanStores(lifeAtoms.$consentSignal)
                observe('lifecycle', { unmountCleansUpAndWaitsForStaleRefresh })
                return
            }

            if (h.phase === 'unmount-no-signal-switch') {
                unsub1()
                cleanStores(lifeAtoms.$consentSignal)

                let fetchCalls = 0
                let failFetch = false
                let holdNext = false
                let notifyEntered: (() => void) | null = null
                let waitRelease: Promise<void> = Promise.resolve()
                const switchFetch = (async (_url: string, opts?: BetterFetchOption) => {
                    fetchCalls++
                    if (holdNext) {
                        holdNext = false
                        notifyEntered?.()
                        await waitRelease
                    }
                    if (failFetch) {
                        await opts?.onError?.({
                            request: makeRequest(),
                            error: makeError(503, 'unavailable'),
                            response: new Response(null, { status: 503 }),
                        })
                        return { data: null, error: makeError(503, 'unavailable') }
                    }
                    await opts?.onSuccess?.({
                        data: sampleTermsStatus,
                    } as Parameters<NonNullable<BetterFetchOption['onSuccess']>>[0])
                    return { data: sampleTermsStatus, error: null }
                }) as unknown as FetchFn

                // First unmounted refetch when unauthenticated -> switched=false, epoch stays 0
                const coldUnauthSession = atom<MockSessionState>({
                    data: null,
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                const coldUnauthAtoms = plugin.getAtoms(switchFetch)
                const coldUnauthActions = plugin.getActions(switchFetch, {
                    atoms: { ...coldUnauthAtoms, session: coldUnauthSession, $sessionSignal: atom(false) },
                    notify: () => {},
                    listen: () => {},
                })
                const epBeforeColdUnauth = coldUnauthAtoms.$consentEpoch?.get() ?? -1
                await coldUnauthActions.consent.refetch()
                const firstUnmountedUnauthRefetchKeepsEpochZero =
                    (coldUnauthAtoms.$consentEpoch?.get() ?? -1) === epBeforeColdUnauth
                coldUnauthAtoms.consentStatus.set({ ...coldUnauthAtoms.consentStatus.get(), data: sampleTermsStatus })
                const unauthNullDoesNotMatchNullCacheExempt = !coldUnauthActions.consent.isExemptPath('/terms')
                cleanStores(coldUnauthAtoms.$consentSignal)

                // First unmounted refetch when authenticated -> switched=false, epoch stays 0
                const swAtoms = plugin.getAtoms(switchFetch)
                const swSession = atom<MockSessionState>({
                    data: { user: { id: 'u1' } },
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                const swActions = plugin.getActions(switchFetch, {
                    atoms: { ...swAtoms, session: swSession, $sessionSignal: atom(false) },
                    notify: () => {},
                    listen: () => {},
                })
                const swEp = () => swAtoms.$consentEpoch?.get() ?? -1
                await swActions.consent.refetch()
                const firstUnmountedAuthRefetchKeepsEpochZero = swEp() === 0

                // Same user unmounted refetch does not reset epoch
                const epBeforeSameRefetch = swEp()
                await swActions.consent.refetch()
                const sameUserUnmountedRefetchDoesNotReset = swEp() === epBeforeSameRefetch

                // Pending session during manual refetch preserves cachedUserId (subsequent u1 refetch does not reset)
                swSession.set({
                    data: null,
                    error: null,
                    isPending: true,
                    isRefetching: false,
                    refetch: async () => {},
                })
                const epBeforePendingRefetch = swEp()
                await swActions.consent.refetch()
                swSession.set({
                    data: { user: { id: 'u1' } },
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                const epBeforeAfterPendingSameUser = swEp()
                await swActions.consent.refetch()
                const pendingRefetchKeepsCachedUser =
                    epBeforePendingRefetch === epBeforeAfterPendingSameUser && swEp() === epBeforeAfterPendingSameUser

                let unsubSw = swAtoms.$consentSignal.subscribe(() => {})
                const unmountedExemptForSameUser = (() => {
                    unsubSw()
                    cleanStores(swAtoms.$consentSignal)
                    return swActions.consent.isExemptPath('/terms')
                })()
                const epBeforeSameRemount = swEp()
                unsubSw = swAtoms.$consentSignal.subscribe(() => {})
                const remountSameUserNoReset =
                    swEp() === epBeforeSameRemount && swAtoms.consentStatus.get().data !== null
                unsubSw()
                cleanStores(swAtoms.$consentSignal)

                // Switch to u2 while unmounted without $sessionSignal -> isExemptPath blocks u1 leak
                const epBeforeU2Switch = swEp()
                swSession.set({
                    data: { user: { id: 'u2' } },
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                const unmountedSwitchBlocksExemptLeak = !swActions.consent.isExemptPath('/terms')

                // Held + failing 503 refetch while unmounted after silent switch -> mid-flight isPending=true & data=null, post-503 data=null
                failFetch = true
                holdNext = true
                const enteredPromise = new Promise<void>((res) => {
                    notifyEntered = res
                })
                let resolveRelease!: () => void
                waitRelease = new Promise<void>((res) => {
                    resolveRelease = res
                })
                const epBeforeUnmRefetch = swEp()
                const refetchPromise = swActions.consent.refetch().catch(() => {})
                await enteredPromise
                const midFlightResetPending =
                    swAtoms.consentStatus.get().isPending && swAtoms.consentStatus.get().data === null
                resolveRelease()
                await refetchPromise
                const unmountedRefetchSwitchResetsMidFlightAndDropsOn503 =
                    midFlightResetPending &&
                    swEp() === epBeforeU2Switch + 1 &&
                    swEp() === epBeforeUnmRefetch &&
                    swAtoms.consentStatus.get().data === null &&
                    !swActions.consent.isExemptPath('/terms')

                // Same user with new session.id while unmounted resets on 503 via both action refetch and atom refetch
                failFetch = false
                const sameUserAtoms = plugin.getAtoms(switchFetch)
                const sameUserSess = atom<MockSessionState>({
                    data: { user: { id: 'u1' }, session: { id: 's1' } },
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                const sameUserActions = plugin.getActions(switchFetch, {
                    atoms: { ...sameUserAtoms, session: sameUserSess, $sessionSignal: atom(false) },
                    notify: () => {},
                    listen: () => {},
                })
                await sameUserActions.consent.refetch()
                const loadedS1 = sameUserAtoms.consentStatus.get().data !== null
                sameUserSess.set({
                    data: { user: { id: 'u1' }, session: { id: 's2' } },
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                const blockedOnSessionSwitch = !sameUserActions.consent.isExemptPath('/terms')
                failFetch = true
                await sameUserActions.consent.refetch()
                const sameUserNewSessionIdResetsAndDropsOn503 =
                    loadedS1 &&
                    blockedOnSessionSwitch &&
                    sameUserAtoms.consentStatus.get().data === null &&
                    !sameUserActions.consent.isExemptPath('/terms')

                // Restore data on s2, mutate session value in place (without onSet), then call useConsentStatus.get().refetch() directly
                failFetch = false
                await sameUserActions.consent.refetch()
                cleanStores(sameUserAtoms.consentStatus, sameUserAtoms.$consentSignal)
                const loadedS2 = sameUserAtoms.consentStatus.value.data !== null
                const epBeforeInPlaceSwitch = sameUserAtoms.$consentEpoch?.get() ?? -1
                let sawPendingOnInPlaceSwitch = false
                const unsubPendingInPlace = onSet(sameUserAtoms.consentStatus, ({ newValue }) => {
                    if (newValue.isPending) sawPendingOnInPlaceSwitch = true
                })
                ;(sameUserSess as { value: MockSessionState }).value = {
                    data: { user: { id: 'u1' }, session: { id: 's3' } },
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                }
                failFetch = true
                await sameUserAtoms.consentStatus.value.refetch()
                unsubPendingInPlace()
                const droppedInPlace503 =
                    sawPendingOnInPlaceSwitch &&
                    (sameUserAtoms.$consentEpoch?.get() ?? -1) === epBeforeInPlaceSwitch + 1 &&
                    sameUserAtoms.consentStatus.value.data === null &&
                    !sameUserActions.consent.isExemptPath('/terms')
                // Restore data on s3, then transition to errorful null session (ignored by onSet) and refetch to exercise controller.clear()
                failFetch = false
                await sameUserAtoms.consentStatus.value.refetch()
                cleanStores(sameUserAtoms.consentStatus, sameUserAtoms.$consentSignal)
                const loadedS3 = sameUserAtoms.consentStatus.value.data !== null
                const epBeforeErrorSignout = sameUserAtoms.$consentEpoch?.get() ?? -1
                const fetchesBeforeErrorSignout = fetchCalls
                let sawPendingOnErrorSignout = false
                const unsubPendingClear = onSet(sameUserAtoms.consentStatus, ({ newValue }) => {
                    if (newValue.isPending) sawPendingOnErrorSignout = true
                })
                sameUserSess.set({
                    data: null,
                    error: makeError(401, 'unauth'),
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                await sameUserActions.consent.refetch()
                unsubPendingClear()
                const atomRefetchSameUserNewSessionIdDropsOn503 =
                    loadedS2 &&
                    droppedInPlace503 &&
                    loadedS3 &&
                    !sawPendingOnErrorSignout &&
                    (sameUserAtoms.$consentEpoch?.get() ?? -1) === epBeforeErrorSignout + 1 &&
                    fetchCalls === fetchesBeforeErrorSignout &&
                    sameUserAtoms.consentStatus.value.data === null &&
                    !sameUserAtoms.consentStatus.value.isPending &&
                    !sameUserActions.consent.isExemptPath('/terms')
                failFetch = false
                cleanStores(sameUserAtoms.consentStatus, sameUserAtoms.$consentSignal)

                // Restore sample data for u2, unmount, silent switch to u3 -> onSet resets immediately before remount
                failFetch = false
                unsubSw = swAtoms.$consentSignal.subscribe(() => {})
                await swActions.consent.refetch()
                const loadedU2 = swAtoms.consentStatus.get().data !== null
                unsubSw()
                cleanStores(swAtoms.consentStatus, swAtoms.$consentSignal)
                const epBeforeU3Switch = swEp()
                swSession.set({
                    data: { user: { id: 'u3' } },
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                const resetImmediatelyOnSwitch =
                    swEp() === epBeforeU3Switch + 1 && swAtoms.consentStatus.value.data === null
                unsubSw = swAtoms.$consentSignal.subscribe(() => {})
                const remountAfterSwitchWithoutSignalResets =
                    loadedU2 && resetImmediatelyOnSwitch && swAtoms.consentStatus.get().data === null
                await swActions.consent.refetch()
                unsubSw()
                cleanStores(swAtoms.consentStatus, swAtoms.$consentSignal)

                // Silent sign-out while unmounted clears immediately via onSet, and manual refetch emits zero fetches
                const epBeforeUnmSignout = swEp()
                let signoutSawPendingFlash = false
                const unsubFlash = onSet(swAtoms.consentStatus, ({ newValue }) => {
                    if (newValue.isPending) signoutSawPendingFlash = true
                })
                swSession.set({
                    data: null,
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                const clearedImmediatelyOnSet =
                    swEp() === epBeforeUnmSignout + 1 &&
                    !swAtoms.consentStatus.value.isPending &&
                    swAtoms.consentStatus.value.data === null
                swSession.set({
                    data: null,
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                const dupNullDidNotReset = swEp() === epBeforeUnmSignout + 1
                const fetchesBeforeSignout = fetchCalls
                await swActions.consent.refetch()
                unsubFlash()
                const unmountedSignoutRefetchClearsWithoutFetch =
                    !signoutSawPendingFlash &&
                    clearedImmediatelyOnSet &&
                    dupNullDidNotReset &&
                    fetchCalls === fetchesBeforeSignout &&
                    swEp() === epBeforeUnmSignout + 1 &&
                    !swAtoms.consentStatus.value.isPending &&
                    swAtoms.consentStatus.value.data === null

                observe('lifecycle', {
                    firstUnmountedUnauthRefetchKeepsEpochZero,
                    firstUnmountedAuthRefetchKeepsEpochZero,
                    sameUserUnmountedRefetchDoesNotReset,
                    pendingRefetchKeepsCachedUser,
                    unmountedExemptForSameUser,
                    remountSameUserNoReset,
                    unmountedSwitchBlocksExemptLeak,
                    unmountedRefetchSwitchResetsMidFlightAndDropsOn503,
                    sameUserNewSessionIdResetsAndDropsOn503,
                    atomRefetchSameUserNewSessionIdDropsOn503,
                    remountAfterSwitchWithoutSignalResets,
                    unmountedSignoutRefetchClearsWithoutFetch,
                    unauthNullDoesNotMatchNullCacheExempt,
                })
                return
            }

            if (h.phase === 'ssr-isolation') {
                unsub1()
                cleanStores(lifeAtoms.$consentSignal)

                let ssrFetches = 0
                let lastColdSsrQuery: Record<string, unknown> | null = null
                const ssrFetch = (async (_url: string, opts?: BetterFetchOption) => {
                    ssrFetches++
                    lastColdSsrQuery = structuredClone((opts?.query as Record<string, unknown> | undefined) ?? {})
                    await opts?.onRequest?.({} as Parameters<NonNullable<BetterFetchOption['onRequest']>>[0])
                    await opts?.onSuccess?.({
                        data: sampleTermsStatus,
                    } as Parameters<NonNullable<BetterFetchOption['onSuccess']>>[0])
                    return { data: sampleTermsStatus, error: null }
                }) as unknown as FetchFn

                const ssrAtoms = plugin.getAtoms(ssrFetch)
                const ssrSession = atom<MockSessionState>({
                    data: { user: { id: 'u1' } },
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                const ssrActions = plugin.getActions(ssrFetch, {
                    atoms: { ...ssrAtoms, session: ssrSession, $sessionSignal: atom(false) },
                    notify: () => {},
                    listen: () => {},
                })
                // Prime cache while in browser mode AND mount listener on $consentSignal before switching to SSR
                const unsubSsrStatus = ssrAtoms.consentStatus.subscribe(() => {})
                const unsubSsrSignal = ssrAtoms.$consentSignal.subscribe(() => {})
                ssrAtoms.$consentSignal.set(!ssrAtoms.$consentSignal.get())
                await ssrActions.consent.refetch()
                const fetchesAfterPrime = ssrFetches
                // Switch to SSR (window === undefined) and verify onMount(consentStatus) and scopedFetch isServer() guards
                vi.stubGlobal('window', undefined)
                const ssrMountAtoms = plugin.getAtoms(ssrFetch)
                const unsubSsrMount = ssrMountAtoms.consentStatus.subscribe(() => {})
                const ssrOnMountSkippedSignal = ssrMountAtoms.$consentSignal.lc === 0
                unsubSsrMount()
                cleanStores(ssrMountAtoms.consentStatus, ssrMountAtoms.$consentSignal)
                ssrAtoms.$consentSignal.set(!ssrAtoms.$consentSignal.get())
                await Promise.resolve()
                unsubSsrStatus()
                unsubSsrSignal()
                cleanStores(ssrAtoms.consentStatus, ssrAtoms.$consentSignal)
                const epBeforeSsrRefetch = ssrAtoms.$consentEpoch?.get() ?? -1
                ssrSession.set({
                    data: { user: { id: 'u2' } },
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                await ssrActions.consent.refetch()
                const ssrActionRefetchNoop =
                    ssrFetches === fetchesAfterPrime && (ssrAtoms.$consentEpoch?.get() ?? -1) === epBeforeSsrRefetch

                // Restore u1 session so activeId === cachedUserId; SSR must STILL block fallback & scopedFetch
                ssrSession.set({
                    data: { user: { id: 'u1' } },
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                await ssrAtoms.consentStatus.get().refetch()
                const ssrScopedFetchNoop = ssrFetches === fetchesAfterPrime
                const ssrExemptFallbackBlocked = !ssrActions.consent.isExemptPath('/terms')
                const ssrExplicitStatusAllowed = ssrActions.consent.isExemptPath('/terms', sampleTermsStatus)
                cleanStores(ssrAtoms.consentStatus, ssrAtoms.$consentSignal)

                // Fresh SSR client never mounts session subscription, mutates epoch/notify, or populates data
                const coldSsrAtoms = plugin.getAtoms(ssrFetch)
                let coldNotify = 0
                const coldSsrActions = plugin.getActions(ssrFetch, {
                    atoms: { ...coldSsrAtoms, session: ssrSession, $sessionSignal: atom(false) },
                    notify: (n: string) => {
                        if (n === '$consentSignal') coldNotify++
                    },
                    listen: () => {},
                })
                const unsubCold = coldSsrAtoms.$consentSignal.subscribe(() => {})
                ssrSession.set({
                    data: { user: { id: 'u2' } },
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                })
                await coldSsrActions.consent.refetch({ query: { leak: 'action' } })
                await coldSsrAtoms.consentStatus.get().refetch({ query: { leak: 'atom' } })
                const coldEp = coldSsrAtoms.$consentEpoch?.get() ?? -1
                const ssrColdStaysNull =
                    coldSsrAtoms.consentStatus.get().data === null &&
                    ssrFetches === fetchesAfterPrime &&
                    coldNotify === 0 &&
                    coldEp === 0
                const ssrRefetchAtomUntouched = !coldSsrAtoms.consentStatus.get().isRefetching
                unsubCold()
                cleanStores(coldSsrAtoms.consentStatus, coldSsrAtoms.$consentSignal)

                // Restoring browser window after SSR refetch({ query }) must show SSR never persisted query into lastQuery
                vi.stubGlobal('window', new EventTarget())
                lastColdSsrQuery = null
                await coldSsrActions.consent.refetch()
                const ssrQueryNotStored = lastColdSsrQuery

                observe('lifecycle', {
                    ssrOnMountSkippedSignal,
                    ssrActionRefetchNoop,
                    ssrScopedFetchNoop,
                    ssrColdStaysNull,
                    ssrRefetchAtomUntouched,
                    ssrQueryNotStored,
                    ssrExemptFallbackBlocked,
                    ssrExplicitStatusAllowed,
                })
                return
            }

            const firstMountDoesNotReset = lifeNotify === 1 && ep() === 0
            lifeSession.set({
                data: { user: { id: 'u1' } },
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const dupSameUserSkipped = lifeNotify === 1 && ep() === 0

            lifeSession.set({
                data: null,
                error: null,
                isPending: true,
                isRefetching: false,
                refetch: async () => {},
            })
            const pendingIgnored = lifeNotify === 1 && ep() === 0

            lifeSession.set({
                data: { user: { id: 'u2' }, session: { id: 's2a' } },
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const switchUserResetsAndNotifies = ep() === 1 && lifeNotify === 2

            lifeSession.set({
                data: { user: { id: 'u2' }, session: { id: 's2b' } },
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const sameUserNewSessionIdResetsAndNotifies = ep() === 2 && lifeNotify === 3

            lifeSession.set({
                data: null,
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const signOutClearsWithoutNotify =
                ep() === 3 && !lifeAtoms.consentStatus.get().isPending && lifeNotify === 3

            lifeSession.set({
                data: null,
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const dupNullSkippedClear = ep() === 3 && lifeNotify === 3

            emitSig()
            emitSig()
            const nullResetPending = ep() === 4 && lifeAtoms.consentStatus.get().isPending
            lifeSession.set({
                data: null,
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const nullRefreshClearsBackToNotPending =
                nullResetPending && ep() === 5 && !lifeAtoms.consentStatus.get().isPending && lifeNotify === 3

            lifeSession.set({
                data: { user: { id: 'u1' } },
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const epAfterU1 = ep()
            const notifyAfterU1 = lifeNotify
            emitSig()
            lifeSession.set({
                data: { user: { id: 'u1' } },
                error: null,
                isPending: false,
                isRefetching: true,
                refetch: async () => {},
            })
            const skippedWhileRefetching = ep() === epAfterU1 + 1 && lifeNotify === notifyAfterU1
            lifeSession.set({
                data: { user: { id: 'u1' } },
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const refreshIgnoresRefetchingThenCompletes =
                skippedWhileRefetching && ep() === epAfterU1 + 2 && lifeNotify === notifyAfterU1 + 1

            unsub1()
            cleanStores(lifeAtoms.$consentSignal)
            observe('lifecycle', {
                firstMountDoesNotReset,
                dupSameUserSkipped,
                pendingIgnored,
                switchUserResetsAndNotifies,
                sameUserNewSessionIdResetsAndNotifies,
                signOutClearsWithoutNotify,
                dupNullSkippedClear,
                nullRefreshClearsBackToNotPending,
                refreshIgnoresRefetchingThenCompletes,
            })
        } finally {
            vi.unstubAllGlobals()
        }
    },
    check: traceCheck('client/controller-and-store-transitions'),
    calibrations: [
        {
            name: 'dirty unauthenticated state not cleared',
            law: 'client/controller-and-store-transitions',
            history: { constructed: 'dirty-is-pending' },
            corrupt: (trace) =>
                replaceAt(trace, 'unauth', (c) => ({
                    ...(c as Record<string, unknown>),
                    dirtyCleared: false,
                })),
        },
        {
            name: 'manual refetch returns before fetch settles',
            law: 'client/controller-and-store-transitions',
            history: { constructed: 'pending-manual-await' },
            corrupt: (trace) =>
                replaceAt(trace, 'pending', (c) => ({
                    ...(c as Record<string, unknown>),
                    refetchAwaitsResult: false,
                })),
        },
    ],
})

type LocaleMode = 'default' | 'custom-normalized' | 'empty'

interface ClientHistory {
    readonly pathname: string
    readonly localeMode: LocaleMode
    readonly useExemptStatus: boolean
    readonly startSignedIn: boolean
    readonly triggerAccountSwitchRace: boolean
    readonly triggerSignOut: boolean
    readonly triggerAcceptRefetch: boolean
    readonly testDelayedUnmountedRefetch: boolean
}

const VALID_BCP47_MODEL_TAGS = new Set(['ja', 'en-us', 'es-419', 'zh-hans-cn', 'pt_br'])

const clientHistoryArb: Arbitrary<ClientHistory> = fc.record({
    pathname: fc.constantFrom(
        '/legal/terms',
        '/ja/legal/terms?tab=1',
        '/JA/legal/terms',
        '/en-US/settings/account',
        '/en-us/settings/account',
        '/es-419/legal/terms',
        '/zh-hans-CN/legal/terms',
        '/zh-HANS-CN/legal/terms',
        '/pt_br/legal/terms',
        '/in-app/legal/terms',
        '/id-123/legal/terms',
        '/zz/legal/terms',
        '/en-ZZ/legal/terms',
        '/en-zz/legal/terms',
        '/en-Xxxx/legal/terms',
        '/en-Zzzz/legal/terms',
        '/en-zzzz/legal/terms',
        '/xx-US/legal/terms',
        '/intl-jp/legal/terms',
        '/INTL-JP/legal/terms',
        '/legal/terms-other',
        '/dashboard/../legal/%74erms',
        '/legal/terms/',
        '/./legal/terms',
        'legal/terms',
        '//legal/terms',
        '//ja/legal/terms',
        '//evil.com/../legal/terms',
        '/settings/a\\b',
        '/settings/a\0b',
        '/settings/a%2Fb',
        '/settings/a%5Cb',
        '/settings/a%00b',
        '/settings/%2e',
        '/settings/%2e%2e',
        '/users/foo%2F..%2F..%2Flegal/terms',
        '/bad/%E0%A4%A',
    ),
    localeMode: fc.constantFrom<LocaleMode>('default', 'custom-normalized', 'empty'),
    useExemptStatus: fc.boolean(),
    startSignedIn: fc.boolean(),
    triggerAccountSwitchRace: fc.boolean(),
    triggerSignOut: fc.boolean(),
    triggerAcceptRefetch: fc.boolean(),
    testDelayedUnmountedRefetch: weighted([1, fc.constant(true)], [4, fc.constant(false)]),
})

function modelExempt(pathname: string, localeMode: LocaleMode, useExemptStatus: boolean): boolean {
    const base = pathname.replace(/[?#].*$/su, '')
    if (!base.startsWith('/') || base.includes('//') || base.includes('\\') || base.includes('\0')) {
        return false
    }
    const segs: string[] = []
    for (const s of base.split('/')) {
        if (!s || s === '.') continue
        if (s === '..') {
            segs.pop()
            continue
        }
        let decoded = s
        try {
            decoded = decodeURIComponent(s)
        } catch {
            // Ignore malformed escape.
        }
        if (
            decoded.includes('/') ||
            decoded.includes('\\') ||
            decoded.includes('\0') ||
            decoded === '.' ||
            decoded === '..'
        ) {
            return false
        }
        segs.push(decoded)
    }
    const norm = `/${segs.join('/')}`
    const parts = norm.slice(1).split('/').filter(Boolean)
    const cands = [norm]
    if (parts.length >= 2) {
        const firstLower = parts[0]!.toLowerCase()
        const isLoc =
            localeMode === 'custom-normalized'
                ? firstLower === 'intl-jp'
                : localeMode === 'default'
                  ? VALID_BCP47_MODEL_TAGS.has(firstLower)
                  : false
        if (isLoc) cands.push(`/${parts.slice(1).join('/')}`)
    }
    return cands.some(
        (c) => (useExemptStatus && c === '/legal/terms') || c === '/settings' || c.startsWith('/settings/'),
    )
}

function modelClient(h: ClientHistory): readonly Entry[] {
    const expectedNeeds = !h.startSignedIn
        ? null
        : h.triggerSignOut
          ? null
          : h.triggerAccountSwitchRace
            ? !h.triggerAcceptRefetch
            : false
    return [
        ['exempt', { returned: modelExempt(h.pathname, h.localeMode, h.useExemptStatus) }],
        ['hasConsentAccepted', { returned: h.useExemptStatus }],
        ['hasConsentMarketing', { returned: false }],
        ['finalNeedsConsent', expectedNeeds],
        ...(h.testDelayedUnmountedRefetch
            ? ([
                  [
                      'unmountedDelayedRefetch',
                      {
                          actionRequestCount: 1,
                          actionQuery: '?locale=ja',
                          actionDataNonNull: true,
                          actionIsPending: false,
                          atomRequestCount: 1,
                          atomQuery: '?locale=ja',
                          atomDataNonNull: true,
                          atomIsPending: false,
                          longUnmountSignoutFetches: 0,
                          longUnmountSignoutDataNull: true,
                          longUnmountSignoutPending: false,
                      },
                  ],
              ] as const)
            : []),
    ]
}

const CLIENT_STATES = [
    'locale-exempt-matched',
    'custom-locale-matched',
    'non-locale-rejected',
    'empty-locales-disabled',
    'sibling-boundary-safe',
    'unauthenticated-idle',
    'stale-epoch-discarded',
    'signout-cleared',
    'accept-listener-refetched',
    'unmounted-delayed-refetch',
] as const

function withTimeout<T>(promise: Promise<T>, label: string, ms = 80): Promise<T> {
    return new Promise<T>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`${label} timeout`)), ms)
        promise.then(
            (val) => {
                clearTimeout(timer)
                resolve(val)
            },
            (err: unknown) => {
                clearTimeout(timer)
                reject(err)
            },
        )
    })
}

async function waitForAtom(
    statusAtom: AuthQueryAtom<ConsentStatus<'terms'>>,
    predicate: (state: ReturnType<AuthQueryAtom<ConsentStatus<'terms'>>['get']>) => boolean,
): Promise<void> {
    if (predicate(statusAtom.get())) return
    await new Promise<void>((resolve, reject) => {
        const timeout = setTimeout(() => {
            unsub()
            reject(new Error('waitForAtom timeout'))
        }, 80)
        const unsub = statusAtom.subscribe((state) => {
            if (predicate(state)) {
                clearTimeout(timeout)
                unsub()
                resolve()
            }
        })
    })
}

oracleProperty<ClientHistory, readonly Entry[]>({
    id: 'client/helpers-and-session-isolation',
    owns: ['packages/better-consent/src/client.ts'],
    law: {
        statement:
            'hasConsent accurately reflects accepted documents; isConsentExemptPath normalizes traversals, percent escapes, and locale prefixes cleanly; and consentClient drops stale in-flight fetches on session transitions, clears state immediately on sign-out, and refreshes automatically after accept.',
        authority: 'Spec §5.4 Nanostores client state isolation and helper behavior.',
        limits: 'Browser DOM events and fetch transport are simulated in memory.',
    },
    histories: {
        arbitrary: clientHistoryArb,
        runs: 60,
        fixedSeeds: SEEDS,
        states: CLIENT_STATES,
        constructed: [
            {
                name: 'stale-race-and-accept-refresh',
                enters: ['locale-exempt-matched', 'stale-epoch-discarded', 'accept-listener-refetched'],
                build: () => ({
                    pathname: '/ja/legal/terms?tab=1',
                    localeMode: 'default',
                    useExemptStatus: true,
                    startSignedIn: true,
                    triggerAccountSwitchRace: true,
                    triggerSignOut: false,
                    triggerAcceptRefetch: true,
                    testDelayedUnmountedRefetch: false,
                }),
            },
            {
                name: 'custom-locale-and-signout',
                enters: ['custom-locale-matched', 'signout-cleared'],
                build: () => ({
                    pathname: '/INTL-JP/legal/terms',
                    localeMode: 'custom-normalized',
                    useExemptStatus: true,
                    startSignedIn: true,
                    triggerAccountSwitchRace: false,
                    triggerSignOut: true,
                    triggerAcceptRefetch: false,
                    testDelayedUnmountedRefetch: false,
                }),
            },
            {
                name: 'unauthenticated-and-sibling',
                enters: ['unauthenticated-idle', 'sibling-boundary-safe'],
                build: () => ({
                    pathname: '/legal/terms-other',
                    localeMode: 'default',
                    useExemptStatus: true,
                    startSignedIn: false,
                    triggerAccountSwitchRace: false,
                    triggerSignOut: false,
                    triggerAcceptRefetch: false,
                    testDelayedUnmountedRefetch: false,
                }),
            },
            {
                name: 'empty-locales-disables-implicit',
                enters: ['empty-locales-disabled'],
                build: () => ({
                    pathname: '/ja/legal/terms?tab=1',
                    localeMode: 'empty',
                    useExemptStatus: true,
                    startSignedIn: false,
                    triggerAccountSwitchRace: false,
                    triggerSignOut: false,
                    triggerAcceptRefetch: false,
                    testDelayedUnmountedRefetch: false,
                }),
            },
            {
                name: 'unmounted-delayed-refetch-and-signout',
                enters: ['unmounted-delayed-refetch'],
                build: () => ({
                    pathname: '/legal/terms',
                    localeMode: 'default',
                    useExemptStatus: true,
                    startSignedIn: false,
                    triggerAccountSwitchRace: false,
                    triggerSignOut: false,
                    triggerAcceptRefetch: false,
                    testDelayedUnmountedRefetch: true,
                }),
            },
            ...(
                [
                    '/in-app/legal/terms',
                    '/id-123/legal/terms',
                    '/zz/legal/terms',
                    '/en-ZZ/legal/terms',
                    '/en-zz/legal/terms',
                    '/en-Xxxx/legal/terms',
                    '/en-Zzzz/legal/terms',
                    '/en-zzzz/legal/terms',
                    '/xx-US/legal/terms',
                ] as const
            ).map((badPath) => ({
                name: `reject-non-locale-${badPath.split('/')[1]}`,
                enters: ['non-locale-rejected'] as const,
                build: (): ClientHistory => ({
                    pathname: badPath,
                    localeMode: 'default',
                    useExemptStatus: true,
                    startSignedIn: false,
                    triggerAccountSwitchRace: false,
                    triggerSignOut: false,
                    triggerAcceptRefetch: false,
                    testDelayedUnmountedRefetch: false,
                }),
            })),
            ...(
                [
                    '/zh-hans-CN/legal/terms',
                    '/zh-HANS-CN/legal/terms',
                    '/pt_br/legal/terms',
                    '/es-419/legal/terms',
                ] as const
            ).map((tagPath) => ({
                name: `accept-bcp47-${tagPath.split('/')[1]}`,
                enters: ['locale-exempt-matched'] as const,
                build: (): ClientHistory => ({
                    pathname: tagPath,
                    localeMode: 'default',
                    useExemptStatus: true,
                    startSignedIn: false,
                    triggerAccountSwitchRace: false,
                    triggerSignOut: false,
                    triggerAcceptRefetch: false,
                    testDelayedUnmountedRefetch: false,
                }),
            })),
            ...(
                [
                    'legal/terms',
                    '//legal/terms',
                    '//ja/legal/terms',
                    '//evil.com/../legal/terms',
                    '/settings/a\\b',
                    '/settings/a\0b',
                    '/settings/a%2Fb',
                    '/settings/a%5Cb',
                    '/settings/a%00b',
                    '/settings/%2e',
                    '/settings/%2e%2e',
                    '/users/foo%2F..%2F..%2Flegal/terms',
                    '/legal/terms/',
                    '/./legal/terms',
                ] as const
            ).map((edgePath, index) => ({
                name: `path-edge-${index}-${edgePath.replace(/[^a-z0-9]+/giu, '_')}`,
                enters: [] as const,
                build: (): ClientHistory => ({
                    pathname: edgePath,
                    localeMode: 'default',
                    useExemptStatus: true,
                    startSignedIn: false,
                    triggerAccountSwitchRace: false,
                    triggerSignOut: false,
                    triggerAcceptRefetch: false,
                    testDelayedUnmountedRefetch: false,
                }),
            })),
        ],
    },
    reached: (h) => {
        const states: string[] = []
        if (h.localeMode === 'default' && h.useExemptStatus && modelExempt(h.pathname, 'default', true))
            states.push('locale-exempt-matched')
        if (
            h.localeMode === 'custom-normalized' &&
            h.useExemptStatus &&
            (h.pathname === '/intl-jp/legal/terms' || h.pathname === '/INTL-JP/legal/terms')
        )
            states.push('custom-locale-matched')
        if (
            h.localeMode === 'default' &&
            !modelExempt(h.pathname, 'default', true) &&
            h.pathname.endsWith('/legal/terms')
        )
            states.push('non-locale-rejected')
        if (h.localeMode === 'empty' && !modelExempt(h.pathname, 'empty', true)) states.push('empty-locales-disabled')
        if (h.pathname === '/legal/terms-other') states.push('sibling-boundary-safe')
        if (!h.startSignedIn) states.push('unauthenticated-idle')
        if (h.startSignedIn && !h.triggerSignOut && h.triggerAccountSwitchRace) {
            states.push('stale-epoch-discarded')
            if (h.triggerAcceptRefetch) states.push('accept-listener-refetched')
        }
        if (h.startSignedIn && h.triggerSignOut) states.push('signout-cleared')
        if (h.testDelayedUnmountedRefetch) states.push('unmounted-delayed-refetch')
        return states
    },
    model: modelClient,
    driver: async (h, observe) => {
        const mods = await loadWireAndClient(observe)
        if (!mods) return

        const baseStatus: ConsentStatus<'terms'> = {
            hasPendingConsent: !h.useExemptStatus,
            needsConsent: !h.useExemptStatus,
            pendingDocuments: h.useExemptStatus ? [] : ['terms'],
            enforcedDocuments: h.useExemptStatus ? [] : ['terms'],
            documents: [
                {
                    document: 'terms',
                    version: '1',
                    required: true,
                    revocable: false,
                    applicable: true,
                    active: true,
                    enforced: true,
                    accepted: h.useExemptStatus,
                    legacyAccepted: false,
                    acceptedVersion: h.useExemptStatus ? '1' : null,
                    acceptedAt: null,
                    revokedAt: null,
                    lastAction: null,
                    variant: null,
                    revision: null,
                    revisions: null,
                    acceptedRevision: null,
                    effectiveAt: null,
                    enforceAt: null,
                    path: '/legal/terms',
                    scopes: [],
                    upcoming: null,
                },
            ],
        }

        observe(
            'exempt',
            outcome(() =>
                mods.client.isConsentExemptPath(h.pathname, h.useExemptStatus ? baseStatus : null, {
                    exemptPaths: ['/settings/*', '//bad/*', '//bad'],
                    ...(h.localeMode === 'custom-normalized'
                        ? { locales: [' //intl-jp// '] }
                        : h.localeMode === 'empty'
                          ? { locales: [] }
                          : {}),
                }),
            ),
        )
        observe(
            'hasConsentAccepted',
            outcome(() => mods.client.hasConsent(baseStatus, 'terms')),
        )
        observe(
            'hasConsentMarketing',
            outcome(() => mods.client.hasConsent(baseStatus, 'marketing' as 'terms')),
        )

        vi.stubGlobal('window', new EventTarget())
        vi.stubGlobal('document', Object.assign(new EventTarget(), { visibilityState: 'visible' }))
        try {
            let currentUser: 'A' | 'B' | null = h.startSignedIn ? 'A' : null
            let bAccepted = false
            let holdFetchA = false
            let releaseA!: () => void
            let startedA!: () => void
            const startedPromise = new Promise<void>((r) => {
                startedA = r
            })
            const releasePromise = new Promise<void>((r) => {
                releaseA = r
            })

            const makeStatusBody = (needsConsent: boolean): ConsentStatus<'terms'> => ({
                ...baseStatus,
                hasPendingConsent: needsConsent,
                needsConsent,
                pendingDocuments: needsConsent ? ['terms'] : [],
                enforcedDocuments: needsConsent ? ['terms'] : [],
                documents: [{ ...baseStatus.documents[0]!, accepted: !needsConsent }],
            })

            const customFetchImpl: typeof fetch = async (input) => {
                const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
                const path = new URL(url, 'http://localhost:3000').pathname
                if (path.endsWith('/get-session')) {
                    const sessionData = currentUser
                        ? {
                              user: { id: currentUser, email: `${currentUser}@example.com`, name: currentUser },
                              session: { id: `s_${currentUser}`, userId: currentUser },
                          }
                        : null
                    return new Response(JSON.stringify(sessionData), {
                        status: 200,
                        headers: { 'content-type': 'application/json' },
                    })
                }
                if (path.endsWith('/consent/accept')) {
                    bAccepted = true
                    const result = {
                        records: [],
                        changed: true,
                        output: 'ok',
                        status: makeStatusBody(false),
                        hooks: { status: 'skipped', failed: [] },
                    }
                    return new Response(JSON.stringify(result), {
                        status: 200,
                        headers: {
                            'content-type': 'application/json',
                            [mods.wire.consentDateHeader]: mods.wire.encodeConsentDates(result),
                        },
                    })
                }
                if (path.endsWith('/consent/status')) {
                    const shouldHold = holdFetchA
                    if (shouldHold) {
                        holdFetchA = false
                        startedA()
                        await releasePromise
                    }
                    const payload = makeStatusBody(currentUser === 'B' && !bAccepted)
                    return new Response(JSON.stringify(payload), {
                        status: 200,
                        headers: {
                            'content-type': 'application/json',
                            [mods.wire.consentDateHeader]: mods.wire.encodeConsentDates(payload),
                        },
                    })
                }
                return new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } })
            }

            let unsub: (() => void) | undefined
            try {
                const client = createAuthClient({
                    baseURL: 'http://localhost:3000',
                    plugins: [mods.client.consentClient({ exemptPaths: ['/settings/*'] })],
                    fetchOptions: { customFetchImpl, retry: 0 },
                    sessionOptions: { refetchOnWindowFocus: false, refetchInterval: 0 },
                })
                const statusAtom = client.$store.atoms.consentStatus as AuthQueryAtom<ConsentStatus<'terms'>>
                unsub = statusAtom.subscribe(() => {})
                if (!h.startSignedIn) {
                    await waitForAtom(statusAtom, (state) => !state.isPending)
                    observe('finalNeedsConsent', statusAtom.get().data?.needsConsent ?? null)
                } else {
                    await waitForAtom(statusAtom, (state) => state.data?.needsConsent === false)
                    if (h.triggerSignOut) {
                        currentUser = null
                        client.$store.notify('$sessionSignal')
                        await waitForAtom(statusAtom, (state) => state.data === null && !state.isPending)
                        observe('finalNeedsConsent', statusAtom.get().data?.needsConsent ?? null)
                    } else if (h.triggerAccountSwitchRace) {
                        holdFetchA = true
                        const staleCall = client.consent.refetch()
                        await withTimeout(startedPromise, 'startedPromise')
                        currentUser = 'B'
                        client.$store.notify('$sessionSignal')
                        await waitForAtom(statusAtom, (state) => state.data?.needsConsent === true)
                        releaseA()
                        await staleCall
                        if (h.triggerAcceptRefetch) {
                            await client.$fetch('/consent/accept', { method: 'POST', body: {} })
                            client.$store.notify('$consentSignal')
                            await waitForAtom(statusAtom, (state) => state.data?.needsConsent === false)
                        }
                        observe('finalNeedsConsent', statusAtom.get().data?.needsConsent ?? null)
                    } else {
                        observe('finalNeedsConsent', statusAtom.get().data?.needsConsent ?? null)
                    }
                }
            } catch (error) {
                observe('finalNeedsConsent', { clientFailed: errorClass(error) })
            } finally {
                releaseA()
                unsub?.()
            }

            if (h.testDelayedUnmountedRefetch) {
                vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
                try {
                    const runDelayedRefetchCheck = async (viaAtom: boolean) => {
                        let reqCount = 0
                        let lastSearch = ''
                        const delayedFetch: typeof fetch = async (input) => {
                            const url =
                                typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
                            const parsed = new URL(url, 'http://localhost:3000')
                            if (parsed.pathname.endsWith('/get-session')) {
                                return new Response(
                                    JSON.stringify({
                                        user: { id: 'A', email: 'A@example.com', name: 'A' },
                                        session: { id: 's_A', userId: 'A' },
                                    }),
                                    { status: 200, headers: { 'content-type': 'application/json' } },
                                )
                            }
                            if (parsed.pathname.endsWith('/consent/status')) {
                                reqCount++
                                lastSearch = parsed.search
                                await new Promise<void>((resolve) => {
                                    setTimeout(resolve, 10)
                                })
                                const payload = makeStatusBody(false)
                                return new Response(JSON.stringify(payload), {
                                    status: 200,
                                    headers: {
                                        'content-type': 'application/json',
                                        [mods.wire.consentDateHeader]: mods.wire.encodeConsentDates(payload),
                                    },
                                })
                            }
                            return new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } })
                        }
                        const dc = createAuthClient({
                            baseURL: 'http://localhost:3000',
                            plugins: [mods.client.consentClient()],
                            fetchOptions: { customFetchImpl: delayedFetch, retry: 0 },
                            sessionOptions: { refetchOnWindowFocus: false, refetchInterval: 0 },
                        })
                        let resolvedState = { dataNonNull: false, isPending: true }
                        const p = (
                            viaAtom
                                ? dc.useConsentStatus.get().refetch({ query: { locale: 'ja' } })
                                : dc.consent.refetch({ query: { locale: 'ja' } })
                        ).then(() => {
                            const st = dc.useConsentStatus.get()
                            resolvedState = { dataNonNull: st.data !== null, isPending: st.isPending }
                        })
                        await vi.advanceTimersByTimeAsync(1)
                        await vi.advanceTimersByTimeAsync(10)
                        await p
                        cleanStores(dc.$store.atoms.consentStatus, dc.$store.atoms.$consentSignal)
                        return {
                            reqCount,
                            lastSearch,
                            dataNonNull: resolvedState.dataNonNull,
                            isPending: resolvedState.isPending,
                        }
                    }

                    const actionRes = await runDelayedRefetchCheck(false)
                    const atomRes = await runDelayedRefetchCheck(true)

                    let longUser: string | null = 'A'
                    let longConsentFetches = 0
                    const longFetch: typeof fetch = async (input) => {
                        const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
                        const parsed = new URL(url, 'http://localhost:3000')
                        if (parsed.pathname.endsWith('/get-session')) {
                            const sessionBody = longUser
                                ? {
                                      user: { id: longUser, email: `${longUser}@example.com`, name: longUser },
                                      session: { id: `s_${longUser}`, userId: longUser },
                                  }
                                : null
                            return new Response(JSON.stringify(sessionBody), {
                                status: 200,
                                headers: { 'content-type': 'application/json' },
                            })
                        }
                        if (parsed.pathname.endsWith('/consent/status')) {
                            longConsentFetches++
                            const payload = makeStatusBody(false)
                            return new Response(JSON.stringify(payload), {
                                status: 200,
                                headers: {
                                    'content-type': 'application/json',
                                    [mods.wire.consentDateHeader]: mods.wire.encodeConsentDates(payload),
                                },
                            })
                        }
                        return new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } })
                    }
                    const lc = createAuthClient({
                        baseURL: 'http://localhost:3000',
                        plugins: [mods.client.consentClient()],
                        fetchOptions: { customFetchImpl: longFetch, retry: 0 },
                        sessionOptions: { refetchOnWindowFocus: false, refetchInterval: 0 },
                    })
                    const lcAtom = lc.$store.atoms.consentStatus as AuthQueryAtom<ConsentStatus<'terms'>>
                    const unsubLc = lcAtom.subscribe(() => {})
                    await vi.advanceTimersByTimeAsync(20)
                    unsubLc()
                    await vi.advanceTimersByTimeAsync(3500)
                    longUser = null
                    lc.$store.notify('$sessionSignal')
                    const fetchesBeforeLongRefetch = longConsentFetches
                    await lc.consent.refetch()
                    const longState = lc.useConsentStatus.get()
                    cleanStores(lc.$store.atoms.consentStatus, lc.$store.atoms.$consentSignal)

                    observe('unmountedDelayedRefetch', {
                        actionRequestCount: actionRes.reqCount,
                        actionQuery: actionRes.lastSearch,
                        actionDataNonNull: actionRes.dataNonNull,
                        actionIsPending: actionRes.isPending,
                        atomRequestCount: atomRes.reqCount,
                        atomQuery: atomRes.lastSearch,
                        atomDataNonNull: atomRes.dataNonNull,
                        atomIsPending: atomRes.isPending,
                        longUnmountSignoutFetches: longConsentFetches - fetchesBeforeLongRefetch,
                        longUnmountSignoutDataNull: longState.data === null,
                        longUnmountSignoutPending: longState.isPending,
                    })
                } finally {
                    vi.useRealTimers()
                }
            }
        } finally {
            vi.unstubAllGlobals()
        }
    },
    check: traceCheck('client/helpers-and-session-isolation'),
    calibrations: [
        {
            name: 'stale user A fetch overwrites user B state',
            law: 'client/helpers-and-session-isolation',
            history: { constructed: 'stale-race-and-accept-refresh' },
            corrupt: (trace) => replaceAt(trace, 'finalNeedsConsent', () => true),
        },
        {
            name: 'signout leaves prior user status intact',
            law: 'client/helpers-and-session-isolation',
            history: { constructed: 'custom-locale-and-signout' },
            corrupt: (trace) => replaceAt(trace, 'finalNeedsConsent', () => false),
        },
    ],
})
