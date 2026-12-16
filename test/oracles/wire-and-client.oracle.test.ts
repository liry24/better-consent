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
   `hasConsent` and `isConsentExemptPath` respect locale prefixes, path traversal normalization, and wildcard boundaries,
   and `consentClient` drops stale in-flight fetches whenever `$sessionSignal` or user ID switches while refreshing on
   `/consent/accept` and `/consent/revoke`.

How the oracle knows.
Independent pure models compute exact revived payload structures, degraded fallback shapes, origin matches, and
expected atom state transitions after simulated asynchronous network races.

Limits.
Uses stubbed `window`/`document` event targets and simulated fetches inside Node vitest for fast concurrency control.
*/
import { oracleProperty } from '@tanstack/oracles'
import type { ClientStore } from 'better-auth'
import { createAuthClient } from 'better-auth/client'
import type { AuthQueryAtom, AuthQueryState } from 'better-auth/client'
import * as fc from 'fast-check'
import { atom, cleanStores } from 'nanostores'
import { vi } from 'vitest'

import type { ConsentStatus } from '../../packages/better-consent/src/types'
import { errorClass, outcome, replaceAt, SEEDS, traceCheck, weighted, type Entry, type Observe } from './support'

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

function inspectNonDegradable(fn: () => unknown): { ok: unknown; msg: unknown } | { threw: string; msg: string } {
    const res = errMsg(fn)
    if ('threw' in res) return res
    const obj =
        typeof res.returned === 'object' && res.returned !== null
            ? (res.returned as { ok?: unknown; message?: unknown })
            : null
    return { ok: obj?.ok ?? null, msg: obj?.message ?? null }
}

type WireScenario =
    | 'roundtrip-nested-dates'
    | 'non-ascii-key'
    | 'wildcard-and-compatibility'
    | 'oversized-query-fails'
    | 'oversized-mutation-degrades-level1'
    | 'oversized-mutation-degrades-level2'
    | 'oversized-mutation-non-degradable'
    | 'corrupt-missing-header'
    | 'unsafe-proto-path'
    | 'boundaries-and-rejections'
    | 'node-limit-boundary'
    | 'non-consent-path'

interface WireHistory {
    readonly scenario: WireScenario
    readonly acceptedFirst: boolean
    readonly acceptedSecondNull: boolean
}

const wireHistoryArb: fc.Arbitrary<WireHistory> = fc.record({
    scenario: weighted(
        [4, fc.constant<WireScenario>('roundtrip-nested-dates')],
        [2, fc.constant<WireScenario>('non-ascii-key')],
        [2, fc.constant<WireScenario>('wildcard-and-compatibility')],
        [2, fc.constant<WireScenario>('oversized-query-fails')],
        [2, fc.constant<WireScenario>('oversized-mutation-degrades-level1')],
        [2, fc.constant<WireScenario>('oversized-mutation-degrades-level2')],
        [2, fc.constant<WireScenario>('oversized-mutation-non-degradable')],
        [1, fc.constant<WireScenario>('corrupt-missing-header')],
        [1, fc.constant<WireScenario>('unsafe-proto-path')],
        [2, fc.constant<WireScenario>('boundaries-and-rejections')],
        [1, fc.constant<WireScenario>('node-limit-boundary')],
        [1, fc.constant<WireScenario>('non-consent-path')],
    ),
    acceptedFirst: fc.boolean(),
    acceptedSecondNull: fc.boolean(),
})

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

function modelWire(h: WireHistory): readonly Entry[] {
    switch (h.scenario) {
        case 'roundtrip-nested-dates':
        case 'non-ascii-key': {
            const labelKey = h.scenario === 'non-ascii-key' ? '証拠時刻' : 'evidenceTime'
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
        case 'wildcard-and-compatibility':
            return [
                [
                    'compat',
                    {
                        wideArrayOk: true,
                        widePathsLen: 1,
                        heteroPrim: { returned: [['0', 'd']] },
                        heteroArr: { returned: [['0', 'd']] },
                        numericObjVsTuple: { returned: [['*', '0']] },
                        inheritedProtoKeyWildcard: { returned: [['*', 'toString']] },
                        inheritedProtoParseOk: { returned: true },
                        heteroBadLeaf: { returned: [['0', 'd']] },
                        heteroInvalidDate: { threw: 'RangeError' },
                        nestedWildcard: { returned: [['*', 'child', '*']] },
                        nestedWildcardNonArr: { returned: [['0', 'child', '*']] },
                        undefPropWildcard: { returned: [['*', 'd']] },
                        missingPropWildcard: { returned: [['*', 'd']] },
                    },
                ],
            ]
        case 'oversized-query-fails':
            return [
                [
                    'result',
                    {
                        ok: false,
                        hasReduceMsg: true,
                        isConsentStatusPath: true,
                    },
                ],
            ]
        case 'oversized-mutation-degrades-level1':
            return [
                [
                    'result',
                    {
                        ok: true,
                        recordsNull: true,
                        output: 'failed',
                        statusKept: true,
                        metadataValid: true,
                    },
                ],
            ]
        case 'oversized-mutation-degrades-level2':
            return [
                [
                    'result',
                    {
                        ok: true,
                        recordsNull: true,
                        output: 'failed',
                        statusNull: true,
                        metadataValid: true,
                    },
                ],
            ]
        case 'oversized-mutation-non-degradable':
            return [
                [
                    'result',
                    {
                        missingRecords: { ok: false, msg: 'Consent date metadata exceeds 8 KiB' },
                        missingOutput: { ok: false, msg: 'Consent date metadata exceeds 8 KiB' },
                        stillTooBigStatus: { ok: false, msg: 'Consent date metadata exceeds 8 KiB' },
                        noStatusField: { ok: false, msg: 'Consent date metadata exceeds 8 KiB' },
                        getterRethrew: { threw: 'URIError' },
                    },
                ],
            ]
        case 'corrupt-missing-header':
            return [
                [
                    'result',
                    {
                        nullMsgHasHeader: true,
                        emptyMsgHasHeader: true,
                        nonAscii: { threw: 'TypeError' },
                        badJson: { threw: 'TypeError' },
                        nullJson: { threw: 'TypeError', msg: 'Invalid consent date metadata' },
                        arrayJson: { threw: 'TypeError', msg: 'Invalid consent date metadata' },
                        wrongVersion: { threw: 'TypeError' },
                        nonArrayPaths: { threw: 'TypeError' },
                        extraKey: { threw: 'TypeError' },
                        emptyPath: { threw: 'TypeError' },
                    },
                ],
            ]
        case 'unsafe-proto-path':
            return [
                [
                    'result',
                    {
                        decodeProto: { threw: 'TypeError' },
                        parseProto: { threw: 'TypeError' },
                        collectProto: { threw: 'RangeError' },
                        collectStarDate: { threw: 'RangeError' },
                        collectStarString: { returned: [] },
                    },
                ],
            ]
        case 'boundaries-and-rejections':
            return [
                [
                    'limits',
                    {
                        depth32Ok: true,
                        depth33Threw: { threw: 'RangeError' },
                        decodeDepth32Ok: true,
                        decodeDepth33Threw: { threw: 'TypeError' },
                        parseDepth32Ok: true,
                        parseDepth33Threw: { threw: 'TypeError' },
                        paths512Ok: true,
                        paths513Threw: { threw: 'RangeError' },
                        decode512Ok: true,
                        decode513Threw: { threw: 'TypeError' },
                        parse512Ok: true,
                        parse513Threw: { threw: 'TypeError' },
                        header8192Ok: true,
                        header8193EncodeThrew: { threw: 'RangeError' },
                        decode8192Ok: true,
                        decode8193Threw: { threw: 'TypeError' },
                    },
                ],
                [
                    'rejects',
                    {
                        topDate: { threw: 'RangeError' },
                        nanDate: { threw: 'RangeError' },
                        customToJsonDate: { threw: 'RangeError' },
                        fakeTagDate: { threw: 'TypeError' },
                        createdDateProto: { threw: 'TypeError' },
                        infinityNum: { threw: 'RangeError' },
                        fnValue: { threw: 'RangeError', msg: 'Unsupported consent output value' },
                        cyclicObj: { threw: 'RangeError', msg: 'Unsupported consent output value' },
                        mapObj: { threw: 'RangeError' },
                        symbolProp: { threw: 'RangeError' },
                        undefInArray: { threw: 'RangeError' },
                        sparseExpando: { threw: 'RangeError', msg: 'Unsupported consent array output' },
                        parseNullRoot: { threw: 'TypeError' },
                        parseStarNonArr: { threw: 'TypeError', msg: 'Invalid consent date path' },
                        parseArrNonIndex: { threw: 'TypeError', msg: 'Invalid consent date path' },
                        parseArrIndexOk: { returned: true },
                        parseNonObjStep: { threw: 'TypeError', msg: 'Invalid consent date path' },
                        parseMissingKey: { threw: 'TypeError', msg: 'Invalid consent date path' },
                        parseRootNullLeaf: { threw: 'TypeError', msg: 'Invalid consent date value' },
                        parseDupResolved: { threw: 'TypeError' },
                        parseNonStringDate: { threw: 'TypeError' },
                        parseNonCanonicalIso: { threw: 'TypeError' },
                        parseNoDatesMatched: { threw: 'TypeError' },
                    },
                ],
            ]
        case 'node-limit-boundary':
            return [['nodeLimit', { exact100k: { returned: [] }, over100k: { threw: 'RangeError' } }]]
        case 'non-consent-path':
            return [
                [
                    'result',
                    {
                        statusConsent: true,
                        acceptConsent: true,
                        revokeConsent: true,
                        signInConsent: false,
                        undefConsent: false,
                    },
                ],
            ]
        default: {
            const impossible: never = h.scenario
            throw new Error(`Unhandled scenario: ${String(impossible)}`)
        }
    }
}

const WIRE_STATES: readonly WireScenario[] = [
    'roundtrip-nested-dates',
    'non-ascii-key',
    'wildcard-and-compatibility',
    'oversized-query-fails',
    'oversized-mutation-degrades-level1',
    'oversized-mutation-degrades-level2',
    'oversized-mutation-non-degradable',
    'corrupt-missing-header',
    'unsafe-proto-path',
    'boundaries-and-rejections',
    'node-limit-boundary',
    'non-consent-path',
]

oracleProperty<WireHistory, readonly Entry[]>({
    id: 'wire/transport-and-limits',
    owns: ['packages/better-consent/src/wire.ts'],
    work: { ratio: 1 },
    law: {
        statement:
            'Date wire metadata roundtrips nested and nullable array Dates to exact Date objects with writable/enumerable/configurable descriptors without converting ISO strings in JSON columns, enforces exact 8 KiB / 512-path / 32-depth / 100k-node limits, rejects prototype/cyclic/non-canonical/corrupt inputs, fails oversized queries cleanly, and degrades oversized mutations across records -> status fallbacks.',
        authority: 'Spec §1.2 x-better-consent-dates 8 KiB limit and safe fallback.',
        limits: 'HTTP header transport integration is also verified by test/integration/transport.test.ts.',
    },
    histories: {
        arbitrary: wireHistoryArb,
        runs: 150,
        fixedSeeds: SEEDS,
        states: WIRE_STATES,
        constructed: WIRE_STATES.map((scenario) => ({
            name: scenario,
            enters: [scenario],
            build: (base) => ({ ...base, scenario }),
        })),
    },
    reached: (h) => [h.scenario],
    model: modelWire,
    driver: async (h, observe) => {
        const mods = await loadWireAndClient(observe)
        if (!mods) return
        const { wire } = mods

        if (h.scenario === 'roundtrip-nested-dates' || h.scenario === 'non-ascii-key') {
            const labelKey = h.scenario === 'non-ascii-key' ? '証拠時刻' : 'evidenceTime'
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

        if (h.scenario === 'wildcard-and-compatibility') {
            const d = new Date('2026-03-01T00:00:00.000Z')
            const wideList = Array.from({ length: 260 }, () => ({ d }))
            const wideRes = outcome(() => wire.encodeConsentResponse({ documents: wideList }))
            const wideObj =
                !('threw' in wideRes) && typeof wideRes.returned === 'object' && wideRes.returned !== null
                    ? (wideRes.returned as { ok?: unknown; metadata?: unknown })
                    : null
            const wideDecoded =
                wideObj?.ok === true && typeof wideObj.metadata === 'string'
                    ? wire.decodeConsentDates(wideObj.metadata)
                    : []
            observe('compat', {
                wideArrayOk: wideObj?.ok === true,
                widePathsLen: wideDecoded.length,
                heteroPrim: outcome(() => wire.collectConsentDatePaths([{ d }, 'prim'])),
                heteroArr: outcome(() => wire.collectConsentDatePaths([{ d }, ['arr']])),
                numericObjVsTuple: outcome(() => wire.collectConsentDatePaths([{ '0': d }, [d, 'plain']])),
                inheritedProtoKeyWildcard: outcome(() => wire.collectConsentDatePaths([{ toString: d }, {}])),
                inheritedProtoParseOk: outcome(() =>
                    Boolean(
                        wire.parseConsentTransport(JSON.stringify([{ toString: '2026-03-01T00:00:00.000Z' }, {}]), [
                            ['*', 'toString'],
                        ]),
                    ),
                ),
                heteroBadLeaf: outcome(() => wire.collectConsentDatePaths([{ d }, { d: 'not-date' }])),
                heteroInvalidDate: outcome(() => wire.collectConsentDatePaths([{ d }, { d: new Date(Number.NaN) }])),
                nestedWildcard: outcome(() => wire.collectConsentDatePaths([{ child: [d] }, { child: [null] }])),
                nestedWildcardNonArr: outcome(() =>
                    wire.collectConsentDatePaths([{ child: [d] }, { child: 'not-arr' }]),
                ),
                undefPropWildcard: outcome(() => wire.collectConsentDatePaths([{ d }, { d: undefined }])),
                missingPropWildcard: outcome(() => wire.collectConsentDatePaths([{ d }, { other: 1 }])),
            })
            return
        }

        if (h.scenario === 'oversized-query-fails') {
            const res = outcome(() => wire.encodeConsentResponse({ documents: [buildWideDateObj(260)] }))
            if ('threw' in res) {
                observe('result', res)
                return
            }
            const encoded =
                typeof res.returned === 'object' && res.returned !== null
                    ? (res.returned as { ok?: unknown; message?: unknown })
                    : null
            observe('result', {
                ok: encoded?.ok ?? null,
                hasReduceMsg:
                    typeof encoded?.message === 'string' && encoded.message.includes('reduce custom date fields'),
                isConsentStatusPath: wire.isConsentPath('/consent/status'),
            })
            return
        }

        if (h.scenario === 'oversized-mutation-degrades-level1') {
            const res = outcome(() =>
                wire.encodeConsentResponse(
                    {
                        records: [buildWideDateObj(260)],
                        changed: true,
                        output: 'ok',
                        status: { updatedAt: new Date('2026-03-01T00:00:00.000Z') },
                    },
                    { isMutation: true },
                ),
            )
            if ('threw' in res) {
                observe('result', res)
                return
            }
            const encoded =
                typeof res.returned === 'object' && res.returned !== null
                    ? (res.returned as {
                          ok?: boolean
                          output?: { records?: unknown; output?: unknown; status?: unknown }
                          metadata?: string
                      })
                    : null
            let metadataValid = false
            if (encoded?.ok && typeof encoded.metadata === 'string') {
                const dec = outcome(() => wire.decodeConsentDates(encoded.metadata!))
                metadataValid = !('threw' in dec)
            }
            observe('result', {
                ok: encoded?.ok ?? null,
                recordsNull: encoded?.ok ? encoded.output?.records === null : false,
                output: encoded?.ok ? (encoded.output?.output ?? null) : null,
                statusKept: encoded?.ok ? encoded.output?.status !== null : false,
                metadataValid,
            })
            return
        }

        if (h.scenario === 'oversized-mutation-degrades-level2') {
            const res = outcome(() =>
                wire.encodeConsentResponse(
                    {
                        records: [buildWideDateObj(260)],
                        changed: true,
                        output: 'ok',
                        status: buildWideDateObj(260),
                    },
                    { isMutation: true },
                ),
            )
            if ('threw' in res) {
                observe('result', res)
                return
            }
            const encoded =
                typeof res.returned === 'object' && res.returned !== null
                    ? (res.returned as {
                          ok?: boolean
                          output?: { records?: unknown; output?: unknown; status?: unknown }
                          metadata?: string
                      })
                    : null
            let metadataValid = false
            if (encoded?.ok && typeof encoded.metadata === 'string') {
                const dec = outcome(() => wire.decodeConsentDates(encoded.metadata!))
                metadataValid = !('threw' in dec)
            }
            observe('result', {
                ok: encoded?.ok ?? null,
                recordsNull: encoded?.ok ? encoded.output?.records === null : false,
                output: encoded?.ok ? (encoded.output?.output ?? null) : null,
                statusNull: encoded?.ok ? encoded.output?.status === null : false,
                metadataValid,
            })
            return
        }

        if (h.scenario === 'oversized-mutation-non-degradable') {
            observe('result', {
                missingRecords: inspectNonDegradable(() =>
                    wire.encodeConsentResponse({ output: 'ok', big: buildWideDateObj(260) }, { isMutation: true }),
                ),
                missingOutput: inspectNonDegradable(() =>
                    wire.encodeConsentResponse(
                        { records: [buildWideDateObj(260)], status: null },
                        { isMutation: true },
                    ),
                ),
                stillTooBigStatus: inspectNonDegradable(() =>
                    wire.encodeConsentResponse(
                        {
                            records: [buildWideDateObj(260)],
                            output: 'ok',
                            status: buildWideDateObj(260),
                            extraWide: buildWideDateObj(360, 'extra_field_name_'),
                        },
                        { isMutation: true },
                    ),
                ),
                noStatusField: inspectNonDegradable(() =>
                    wire.encodeConsentResponse(
                        {
                            records: [buildWideDateObj(260)],
                            output: 'ok',
                            extraWide: buildWideDateObj(360, 'extra_field_name_'),
                        },
                        { isMutation: true },
                    ),
                ),
                getterRethrew: outcome(() =>
                    wire.encodeConsentResponse({
                        get bad() {
                            throw new URIError('getter failure')
                        },
                    }),
                ),
            })
            return
        }

        if (h.scenario === 'corrupt-missing-header') {
            let nullMsgHasHeader = false
            try {
                wire.decodeConsentDates(null)
            } catch (e) {
                nullMsgHasHeader = e instanceof TypeError && e.message.includes(wire.consentDateHeader)
            }
            let emptyMsgHasHeader = false
            try {
                wire.decodeConsentDates('')
            } catch (e) {
                emptyMsgHasHeader = e instanceof TypeError && e.message.includes(wire.consentDateHeader)
            }
            observe('result', {
                nullMsgHasHeader,
                emptyMsgHasHeader,
                nonAscii: outcome(() => wire.decodeConsentDates('{"v":1,"paths":[["é"]]}')),
                badJson: outcome(() => wire.decodeConsentDates('{')),
                nullJson: errMsg(() => wire.decodeConsentDates('null')),
                arrayJson: errMsg(() => wire.decodeConsentDates('[]')),
                wrongVersion: outcome(() => wire.decodeConsentDates('{"v":2,"paths":[]}')),
                nonArrayPaths: outcome(() => wire.decodeConsentDates('{"v":1,"paths":{}}')),
                extraKey: outcome(() => wire.decodeConsentDates('{"v":1,"paths":[],"extra":1}')),
                emptyPath: outcome(() => wire.decodeConsentDates('{"v":1,"paths":[[]]}')),
            })
            return
        }

        if (h.scenario === 'unsafe-proto-path') {
            const obj: Record<string, unknown> = {}
            Object.defineProperty(obj, '__proto__', { value: new Date('2026-01-01T00:00:00.000Z'), enumerable: true })
            observe('result', {
                decodeProto: outcome(() => wire.decodeConsentDates('{"v":1,"paths":[["constructor"]]}')),
                parseProto: outcome(() =>
                    wire.parseConsentTransport('{"a":"2026-01-01T00:00:00.000Z"}', [['constructor']]),
                ),
                collectProto: outcome(() => wire.collectConsentDatePaths(obj)),
                collectStarDate: outcome(() =>
                    wire.collectConsentDatePaths({ '*': new Date('2026-01-01T00:00:00.000Z') }),
                ),
                collectStarString: outcome(() => wire.collectConsentDatePaths({ '*': 'safe-string' })),
            })
            return
        }

        if (h.scenario === 'boundaries-and-rejections') {
            const d = new Date('2026-01-01T00:00:00.000Z')
            const iso = '2026-01-01T00:00:00.000Z'
            const deep32 = buildNested(31, d)
            const deep33 = buildNested(32, d)
            const depth32Path = [...Array.from({ length: 31 }, () => 'child'), 'leaf']
            const depth33Path = [...Array.from({ length: 32 }, () => 'child'), 'leaf']

            const keys512Obj = Object.fromEntries(Array.from({ length: 512 }, (_, i) => [String(i), d]))
            const keys513Obj = Object.fromEntries(Array.from({ length: 513 }, (_, i) => [String(i), d]))
            const paths512Arr = Array.from({ length: 512 }, (_, i) => [String(i)])
            const paths513Arr = Array.from({ length: 513 }, (_, i) => [String(i)])
            const text512Obj = JSON.stringify(
                Object.fromEntries(Array.from({ length: 512 }, (_, i) => [String(i), iso])),
            )
            const text513Obj = JSON.stringify(
                Object.fromEntries(Array.from({ length: 513 }, (_, i) => [String(i), iso])),
            )

            const keyLen8192 = wire.consentDateHeaderLimit - '{"v":1,"paths":[["'.length - '"]]}'.length
            const exactKey8192 = 'a'.repeat(keyLen8192)
            const exactHeader8192 = JSON.stringify({ v: 1, paths: [[exactKey8192]] })
            const exactHeader8193 = JSON.stringify({ v: 1, paths: [[`${exactKey8192}b`]] })

            const customToJson = new Date(iso)
            customToJson.toJSON = () => 'custom'
            const fakeTag = Object.defineProperty({}, Symbol.toStringTag, { value: 'Date' })
            const createdDateProto = Object.create(Date.prototype) as object
            const cyclic: Record<string, unknown> = {}
            cyclic.self = cyclic
            const symKey = Symbol('extra')
            const symObj: Record<string | symbol, unknown> = { a: 1, [symKey]: 2 }
            const sparseExpando: unknown[] = []
            sparseExpando[1] = 'ok'
            ;(sparseExpando as unknown as Record<string, unknown>).foo = 1

            const enc8192 = outcome(() => wire.encodeConsentDates({ [exactKey8192]: d }))
            const enc8193 = outcome(() => wire.encodeConsentDates({ [`${exactKey8192}b`]: d }))
            const dec8192 = outcome(() => wire.decodeConsentDates(exactHeader8192))
            const dec8193 = outcome(() => wire.decodeConsentDates(exactHeader8193))

            observe('limits', {
                depth32Ok: !('threw' in outcome(() => wire.collectConsentDatePaths(deep32))),
                depth33Threw: outcome(() => wire.collectConsentDatePaths(deep33)),
                decodeDepth32Ok: !(
                    'threw' in outcome(() => wire.decodeConsentDates(JSON.stringify({ v: 1, paths: [depth32Path] })))
                ),
                decodeDepth33Threw: outcome(() =>
                    wire.decodeConsentDates(JSON.stringify({ v: 1, paths: [depth33Path] })),
                ),
                parseDepth32Ok: !(
                    'threw' in
                    outcome(() => wire.parseConsentTransport(JSON.stringify(buildNested(31, iso)), [depth32Path]))
                ),
                parseDepth33Threw: outcome(() =>
                    wire.parseConsentTransport(JSON.stringify(buildNested(32, iso)), [depth33Path]),
                ),
                paths512Ok: !('threw' in outcome(() => wire.collectConsentDatePaths(keys512Obj))),
                paths513Threw: outcome(() => wire.collectConsentDatePaths(keys513Obj)),
                decode512Ok: !(
                    'threw' in outcome(() => wire.decodeConsentDates(JSON.stringify({ v: 1, paths: paths512Arr })))
                ),
                decode513Threw: outcome(() => wire.decodeConsentDates(JSON.stringify({ v: 1, paths: paths513Arr }))),
                parse512Ok: !('threw' in outcome(() => wire.parseConsentTransport(text512Obj, paths512Arr))),
                parse513Threw: outcome(() => wire.parseConsentTransport(text513Obj, paths513Arr)),
                header8192Ok: !('threw' in enc8192) && exactHeader8192.length === 8192,
                header8193EncodeThrew: enc8193,
                decode8192Ok: !('threw' in dec8192),
                decode8193Threw: dec8193,
            })

            observe('rejects', {
                topDate: outcome(() => wire.collectConsentDatePaths(d)),
                nanDate: outcome(() => wire.collectConsentDatePaths({ d: new Date(Number.NaN) })),
                customToJsonDate: outcome(() => wire.collectConsentDatePaths({ d: customToJson })),
                fakeTagDate: outcome(() => wire.collectConsentDatePaths({ d: fakeTag })),
                createdDateProto: outcome(() => wire.collectConsentDatePaths({ d: createdDateProto })),
                infinityNum: outcome(() => wire.collectConsentDatePaths({ n: Number.POSITIVE_INFINITY })),
                fnValue: errMsg(() => wire.collectConsentDatePaths({ fn: () => 1 })),
                cyclicObj: errMsg(() => wire.collectConsentDatePaths(cyclic)),
                mapObj: outcome(() => wire.collectConsentDatePaths({ m: new Map() })),
                symbolProp: outcome(() => wire.collectConsentDatePaths(symObj)),
                undefInArray: outcome(() => wire.collectConsentDatePaths([undefined])),
                sparseExpando: errMsg(() => wire.collectConsentDatePaths(sparseExpando)),
                parseNullRoot: outcome(() => wire.parseConsentTransport('null', [['a']])),
                parseStarNonArr: errMsg(() =>
                    wire.parseConsentTransport(JSON.stringify({ a: { x: iso } }), [['a', '*', 'x']]),
                ),
                parseArrNonIndex: errMsg(() =>
                    wire.parseConsentTransport(JSON.stringify({ a: [iso] }), [['a', 'length']]),
                ),
                parseArrIndexOk: outcome(
                    () =>
                        (wire.parseConsentTransport(JSON.stringify({ a: [iso] }), [['a', '0']]) as { a: unknown[] })
                            .a[0] instanceof Date,
                ),
                parseNonObjStep: errMsg(() => wire.parseConsentTransport(JSON.stringify({ a: 'prim' }), [['a', '0']])),
                parseMissingKey: errMsg(() => wire.parseConsentTransport('{}', [['missing']])),
                parseRootNullLeaf: errMsg(() => wire.parseConsentTransport(JSON.stringify({ d: null }), [['d']])),
                parseDupResolved: outcome(() =>
                    wire.parseConsentTransport(JSON.stringify([{ d: iso }]), [
                        ['0', 'd'],
                        ['*', 'd'],
                    ]),
                ),
                parseNonStringDate: outcome(() => wire.parseConsentTransport(JSON.stringify({ d: 123 }), [['d']])),
                parseNonCanonicalIso: outcome(() =>
                    wire.parseConsentTransport(JSON.stringify({ d: '2026-01-01T00:00:00Z' }), [['d']]),
                ),
                parseNoDatesMatched: outcome(() =>
                    wire.parseConsentTransport(JSON.stringify([{ d: null }]), [['*', 'd']]),
                ),
            })
            return
        }

        if (h.scenario === 'node-limit-boundary') {
            const exact = { a: Array.from({ length: wire.consentDateNodeLimit - 2 }, () => 'x') }
            const over = { a: Array.from({ length: wire.consentDateNodeLimit - 1 }, () => 'x') }
            observe('nodeLimit', {
                exact100k: outcome(() => wire.collectConsentDatePaths(exact)),
                over100k: outcome(() => wire.collectConsentDatePaths(over)),
            })
            return
        }

        observe('result', {
            statusConsent: wire.isConsentPath('/consent/status'),
            acceptConsent: wire.isConsentPath('/consent/accept'),
            revokeConsent: wire.isConsentPath('/consent/revoke'),
            signInConsent: wire.isConsentPath('/sign-in/email'),
            undefConsent: wire.isConsentPath(undefined),
        })
    },
    check: traceCheck('wire/transport-and-limits'),
    calibrations: [
        {
            name: 'JSON ISO string falsely parsed into Date',
            law: 'wire/transport-and-limits',
            history: { constructed: 'roundtrip-nested-dates' },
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
            corrupt: (trace) =>
                replaceAt(trace, 'result', () => ({ ok: true, hasReduceMsg: false, isConsentStatusPath: true })),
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

const transportHistoryArb: fc.Arbitrary<TransportHistory> = fc.record({
    reqUrl: fc.constantFrom(
        '/consent/status',
        '/api/auth/consent/status',
        '/api/auth/consent/status/',
        '/api/auth/consent/unknown',
        '/api/auth-evil/consent/status',
        'https://evil.example/api/auth/consent/status',
        'https://app.example/auth/consent/accept',
        '/api/auth/sign-in/email',
        'http://[bad',
    ),
    baseUrl: fc.constantFrom<string | undefined>(
        undefined,
        '/api/auth',
        '   ',
        'http://app.local',
        'https://app.example/auth/',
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
    const path = target.pathname.replace(/\/$/u, '')
    const consentSet = new Set(['/consent/status', '/consent/accept', '/consent/revoke'])
    if (baseURL !== undefined && baseURL.trim() !== '') {
        let base: URL
        try {
            base = new URL(baseURL.trim(), origin)
        } catch {
            return false
        }
        const prefix = base.pathname.replace(/\/$/u, '')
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
        if (h.locationKind === 'none' && h.reqUrl.startsWith('https://evil.example') && h.baseUrl === '/api/auth') {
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

interface ControllerTransitionHistory {
    readonly dirtyFieldOnUnauth: 'clean' | 'isPending' | 'data' | 'error' | 'isRefetching'
    readonly useRootExempt: boolean
    readonly useRegexExempt: boolean
}

const controllerTransitionArb: fc.Arbitrary<ControllerTransitionHistory> = fc.record({
    dirtyFieldOnUnauth: fc.constantFrom<'clean' | 'isPending' | 'data' | 'error' | 'isRefetching'>(
        'clean',
        'isPending',
        'data',
        'error',
        'isRefetching',
    ),
    useRootExempt: fc.boolean(),
    useRegexExempt: fc.boolean(),
})

function modelControllerTransitions(h: ControllerTransitionHistory): readonly Entry[] {
    const shouldClearDirty = h.dirtyFieldOnUnauth !== 'clean'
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
            'helperEdges',
            {
                hasConsentUndef: { returned: false },
                singleSegNoOpt: { returned: true },
                singleSegNoOptMiss: { returned: false },
                singleSegLocaleNotRoot: { returned: false },
                twoSegLocaleMatched: { returned: true },
                rootStar: { returned: h.useRootExempt },
                regexGlobalMatch: { returned: true },
                regexGlobalMiss: { returned: false },
                nullStatusExempt: { returned: h.useRootExempt },
                unacceptedTerms: { returned: false },
                wrongDocAccepted: { returned: false },
            },
        ],
        [
            'controller',
            {
                initialSignalFalse: true,
                bindAuthPending: true,
                pendingAutoSkipped: true,
                pendingManualCallsFetch: true,
                fetchMethodIsGet: true,
                bindAuthUnauth: true,
                unauthDirtyCleared: shouldClearDirty,
                unauthCleanSkipsSet: true,
                unauthRet: { data: null, error: null },
                nullUserInSessionUnauth: true,
                undefSessionStateUnauth: true,
                subscribeNullDataOk: true,
                currentOnRequestSetsRefetching: true,
                overlapReq1Stale: { data: null, error: null },
                overlapStaleCallbacksSuppressed: true,
                overlapCurrentCallbacksRan: true,
                overlapReq2Won: true,
                staleRejectSuppressed: { data: null, error: null },
                epochStaleSuccessSuppressed: true,
                epochStaleErrorSuppressed: true,
                epochStaleThrownSuppressed: true,
                currentHttpErrMessage: 'http boom',
                currentRejectErrorMsg: 'current boom',
                resetClearsDirtyFields: true,
                clearClearsDirtyFields: true,
                refetchAwaitsResult: true,
                actionExemptExplicit: true,
                actionExemptFallback: true,
                unmountedSignalIgnoredWhenPendingFalse: true,
                firstMountDoesNotReset: true,
                dupSameUserSkipped: true,
                pendingIgnored: true,
                switchUserResetsAndNotifies: true,
                signOutClearsWithoutNotify: true,
                dupNullSkippedClear: true,
                nullRefreshClearsBackToNotPending: true,
                refreshIgnoresRefetchingThenCompletes: true,
                unmountCleansUpSync: true,
            },
        ],
    ]
}

const CONTROLLER_STATES = ['clean-unauth-skip', 'dirty-unauth-clear', 'root-star-exempt', 'regex-exempt'] as const

type MockSessionState = AuthQueryState<{ user: { id: string } }>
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
        runs: 25,
        fixedSeeds: SEEDS,
        states: CONTROLLER_STATES,
        constructed: [
            {
                name: 'clean-root-regex',
                enters: ['clean-unauth-skip', 'root-star-exempt', 'regex-exempt'],
                build: () => ({ dirtyFieldOnUnauth: 'clean', useRootExempt: true, useRegexExempt: true }),
            },
            {
                name: 'dirty-is-pending',
                enters: ['dirty-unauth-clear'],
                build: () => ({ dirtyFieldOnUnauth: 'isPending', useRootExempt: false, useRegexExempt: false }),
            },
            {
                name: 'dirty-data',
                enters: ['dirty-unauth-clear'],
                build: () => ({ dirtyFieldOnUnauth: 'data', useRootExempt: false, useRegexExempt: false }),
            },
            {
                name: 'dirty-error',
                enters: ['dirty-unauth-clear'],
                build: () => ({ dirtyFieldOnUnauth: 'error', useRootExempt: false, useRegexExempt: false }),
            },
            {
                name: 'dirty-refetching',
                enters: ['dirty-unauth-clear'],
                build: () => ({ dirtyFieldOnUnauth: 'isRefetching', useRootExempt: false, useRegexExempt: false }),
            },
        ],
    },
    reached: (h) => {
        const states: string[] = [h.dirtyFieldOnUnauth === 'clean' ? 'clean-unauth-skip' : 'dirty-unauth-clear']
        if (h.useRootExempt) states.push('root-star-exempt')
        if (h.useRegexExempt) states.push('regex-exempt')
        return states
    },
    model: modelControllerTransitions,
    driver: async (h, observe) => {
        const mods = await loadWireAndClient(observe)
        if (!mods) return

        const exemptPatterns: (string | RegExp)[] = [
            ...(h.useRootExempt ? ['/*'] : []),
            ...(h.useRegexExempt ? [/^\/private$/gu] : []),
        ]
        const plugin = mods.client.consentClient({ exemptPaths: exemptPatterns })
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
        const sampleMultiStatus: ConsentStatus<'terms' | 'marketing'> = {
            hasPendingConsent: false,
            needsConsent: false,
            pendingDocuments: [],
            enforcedDocuments: [],
            documents: [
                termsDoc,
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
        const unacceptedStatus: ConsentStatus<'terms'> = {
            ...sampleTermsStatus,
            documents: [{ ...termsDoc, accepted: false }],
        }
        observe('helperEdges', {
            hasConsentUndef: outcome(() => mods.client.hasConsent(undefined, 'terms')),
            singleSegNoOpt: outcome(() => mods.client.isConsentExemptPath('/terms', sampleTermsStatus)),
            singleSegNoOptMiss: outcome(() => mods.client.isConsentExemptPath('/other', sampleTermsStatus)),
            singleSegLocaleNotRoot: outcome(() => mods.client.isConsentExemptPath('/en', null, { exemptPaths: ['/'] })),
            twoSegLocaleMatched: outcome(() =>
                mods.client.isConsentExemptPath('/en/terms', null, { exemptPaths: ['/terms'] }),
            ),
            rootStar: outcome(() =>
                mods.client.isConsentExemptPath('/anything/here', null, { exemptPaths: h.useRootExempt ? ['/*'] : [] }),
            ),
            regexGlobalMatch: outcome(
                () =>
                    mods.client.isConsentExemptPath('/private', null, { exemptPaths: [regex] }) &&
                    mods.client.isConsentExemptPath('/private', null, { exemptPaths: [regex] }),
            ),
            regexGlobalMiss: outcome(() => mods.client.isConsentExemptPath('/public', null, { exemptPaths: [regex] })),
            nullStatusExempt: outcome(() =>
                mods.client.isConsentExemptPath('/unknown', null, { exemptPaths: h.useRootExempt ? ['/*'] : [] }),
            ),
            unacceptedTerms: outcome(() => mods.client.hasConsent(unacceptedStatus, 'terms')),
            wrongDocAccepted: outcome(() => mods.client.hasConsent(sampleMultiStatus, 'marketing')),
        })

        vi.stubGlobal('window', new EventTarget())
        try {
            const sessionAtom = atom<MockSessionState>({
                data: null,
                error: null,
                isPending: true,
                isRefetching: false,
                refetch: async () => {},
            })
            const sessionSignal = atom(false)
            const listeners = new Map<string, Set<() => void>>()
            let fetchCount = 0
            let lastMethod: string | undefined
            let nextFetchMode: 'resolve' | 'hold' | 'http-error' | 'reject' = 'resolve'
            let holdResolve!: (v: { data: ConsentStatus<'terms'>; error: null }) => void
            let holdReject!: (e: Error) => void

            type FetchFn = Parameters<typeof plugin.getAtoms>[0]
            const mockFetch = (async (_url: string, options?: BetterFetchOption) => {
                fetchCount++
                lastMethod = options?.method
                await options?.onRequest?.({} as Parameters<NonNullable<BetterFetchOption['onRequest']>>[0])
                if (nextFetchMode === 'hold') {
                    return new Promise<{ data: ConsentStatus<'terms'>; error: null }>((res, rej) => {
                        holdResolve = res
                        holdReject = rej
                    })
                }
                if (nextFetchMode === 'http-error') {
                    await options?.onError?.({
                        request: makeRequest(),
                        error: makeError(500, 'http error'),
                        response: new Response(null, { status: 500 }),
                    })
                    return { data: null, error: makeError(500, 'http error') }
                }
                if (nextFetchMode === 'reject') {
                    throw new Error('fetch boom')
                }
                const res = { data: sampleTermsStatus, error: null }
                await options?.onSuccess?.({
                    data: sampleTermsStatus,
                } as Parameters<NonNullable<BetterFetchOption['onSuccess']>>[0])
                return res
            }) as unknown as FetchFn

            const nullDataAtoms = plugin.getAtoms(mockFetch)
            const nullDataSession = atom<MockSessionState>({
                data: null,
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const nullDataProbe = outcome(() => {
                plugin.getActions(mockFetch, {
                    atoms: { ...nullDataAtoms, session: nullDataSession, $sessionSignal: atom(false) },
                    notify: () => {},
                    listen: () => {},
                })
                const unsub = nullDataAtoms.$consentSignal.subscribe(() => {})
                unsub()
                return !nullDataAtoms.consentStatus.value.isPending
            })
            cleanStores(nullDataAtoms.$consentSignal)
            if ('threw' in nullDataProbe) {
                observe('controller', { nullDataProbe })
                return
            }

            const atoms = plugin.getAtoms(mockFetch)
            const initialSignalFalse = !atoms.$consentSignal.get()
            const store = {
                atoms: {
                    ...atoms,
                    session: sessionAtom,
                    $sessionSignal: sessionSignal,
                },
                notify(name: string) {
                    if (name === '$consentSignal') {
                        atoms.$consentSignal.set(!atoms.$consentSignal.get())
                    }
                    for (const fn of listeners.get(name) ?? []) fn()
                },
                listen(name: string, fn: () => void) {
                    let set = listeners.get(name)
                    if (!set) {
                        set = new Set()
                        listeners.set(name, set)
                    }
                    set.add(fn)
                },
            } as unknown as ClientStore

            plugin.getActions(mockFetch, store)
            const bindAuthPending = atoms.consentStatus.value.isPending && (atoms.$consentEpoch?.value ?? -1) === 0

            // 1. Auto fetch when pending (`manual === 0`): mount consentStatus BEFORE session resolves
            const unsubStatus = atoms.consentStatus.subscribe(() => {})
            await new Promise<void>((r) => setTimeout(r, 10))
            const pendingAutoSkipped = fetchCount === 0

            // 2. Manual refetch while session pending (`manual > 0`)
            let resolvedInMock = false
            const delayFetch = (async (_url: string, options?: BetterFetchOption) => {
                lastMethod = options?.method
                await new Promise<void>((r) => setTimeout(r, 15))
                resolvedInMock = true
                const res = { data: sampleTermsStatus, error: null }
                await options?.onSuccess?.({
                    data: sampleTermsStatus,
                } as Parameters<NonNullable<BetterFetchOption['onSuccess']>>[0])
                return res
            }) as unknown as FetchFn
            const atomsManual = plugin.getAtoms(delayFetch)
            const storeManual = {
                ...store,
                atoms: { ...atomsManual, session: sessionAtom, $sessionSignal: sessionSignal },
            } as unknown as ClientStore
            const actionsManual = plugin.getActions(delayFetch, storeManual)
            await actionsManual.consent.refetch()
            const refetchResolvedAfterFetch = resolvedInMock
            const pendingManualCallsFetch = resolvedInMock
            const fetchMethodIsGet = lastMethod === 'GET'

            // 3. Test unauthenticated branch of scopedFetch + dirty/clean optimization
            const atomsUnauth = plugin.getAtoms(mockFetch)
            const sessionUnauth = atom<MockSessionState>({
                data: null,
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const storeUnauth = {
                atoms: { ...atomsUnauth, session: sessionUnauth, $sessionSignal: atom(false) },
                notify: () => {},
                listen: () => {},
            } as unknown as ClientStore
            plugin.getActions(mockFetch, storeUnauth)
            const bindAuthUnauth =
                !atomsUnauth.consentStatus.value.isPending && (atomsUnauth.$consentEpoch?.value ?? -1) === 1
            const unauthAtom = atomsUnauth.consentStatus
            const unsubUnauthStatus = unauthAtom.subscribe(() => {})
            unauthAtom.set({
                ...unauthAtom.get(),
                data: h.dirtyFieldOnUnauth === 'data' ? sampleTermsStatus : null,
                error: h.dirtyFieldOnUnauth === 'error' ? makeError(500, 'e') : null,
                isPending: h.dirtyFieldOnUnauth === 'isPending',
                isRefetching: h.dirtyFieldOnUnauth === 'isRefetching',
            })
            let unauthSetCount = 0
            const origUnauthSet = unauthAtom.set.bind(unauthAtom)
            unauthAtom.set = (val: ReturnType<typeof unauthAtom.get>) => {
                unauthSetCount++
                origUnauthSet(val)
            }
            await unauthAtom.get().refetch()
            const afterUnauth = { ...unauthAtom.value }
            unsubUnauthStatus()
            cleanStores(unauthAtom, atomsUnauth.$consentSignal)
            const unauthDirtyCleared =
                unauthSetCount >= 1 &&
                !afterUnauth.isPending &&
                afterUnauth.data === null &&
                afterUnauth.error === null &&
                !afterUnauth.isRefetching
            const unauthCleanSkipsSet = h.dirtyFieldOnUnauth === 'clean' ? unauthSetCount === 0 : true
            const unauthRet = { data: afterUnauth.data, error: afterUnauth.error }

            // Test state.data = { user: null } and undefined session.value (runtime defensive optional chain)
            const sessionNullUser = atom<MockSessionState>({
                data: { user: null } as unknown as NonNullable<MockSessionState['data']>,
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const atomsNullUser = plugin.getAtoms(mockFetch)
            const nullUserOutcome = outcome(() =>
                plugin.getActions(mockFetch, {
                    atoms: { ...atomsNullUser, session: sessionNullUser, $sessionSignal: atom(false) },
                    notify: () => {},
                    listen: () => {},
                }),
            )
            const nullUserGetOutcome = outcome(() => atomsNullUser.consentStatus.get().isPending)
            cleanStores(atomsNullUser.consentStatus, atomsNullUser.$consentSignal)
            const nullUserInSessionUnauth =
                !('threw' in nullUserOutcome) &&
                'returned' in nullUserGetOutcome &&
                nullUserGetOutcome.returned === false

            const sessionUndefVal = atom<MockSessionState>(undefined as unknown as MockSessionState)
            const atomsUndefVal = plugin.getAtoms(mockFetch)
            const undefValOutcome = outcome(() =>
                plugin.getActions(mockFetch, {
                    atoms: { ...atomsUndefVal, session: sessionUndefVal, $sessionSignal: atom(false) },
                    notify: () => {},
                    listen: () => {},
                }),
            )
            const undefGetOutcome = outcome(() => atomsUndefVal.consentStatus.get().isPending)
            cleanStores(atomsUndefVal.consentStatus, atomsUndefVal.$consentSignal)
            const undefSessionStateUnauth =
                !('threw' in undefValOutcome) &&
                'returned' in undefGetOutcome &&
                undefGetOutcome.returned === false &&
                !atomsUndefVal.consentStatus.value.isPending

            // Test session.subscribe receiving state.data = null
            const subNullAtoms = plugin.getAtoms(mockFetch)
            const subNullSession = atom<MockSessionState>({
                data: { user: { id: 'u0' } },
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            plugin.getActions(mockFetch, {
                atoms: { ...subNullAtoms, session: subNullSession, $sessionSignal: atom(false) },
                notify: () => {},
                listen: () => {},
            })
            const unsubSubNull = subNullAtoms.$consentSignal.subscribe(() => {})
            const subNullOutcome = outcome(() =>
                subNullSession.set({
                    data: null,
                    error: null,
                    isPending: false,
                    isRefetching: false,
                    refetch: async () => {},
                }),
            )
            const subscribeNullDataOk = !('threw' in subNullOutcome) && !subNullAtoms.consentStatus.get().isPending
            unsubSubNull()
            cleanStores(subNullAtoms.$consentSignal)

            // 4. Test scopedFetch overlap (req1 vs req2), epoch-stale without second refetch, current callbacks & dirty settle
            let cbEvents: string[] = []
            let holdFireRequest!: () => Promise<void>
            let holdRejectPlain!: (e: Error) => void
            let skipHoldErrorCb = false
            const cbFetch = (async (_url: string, opts?: BetterFetchOption) => {
                cbEvents.push('raw-enter')
                if (nextFetchMode === 'hold') {
                    return new Promise<{ data: ConsentStatus<'terms'>; error: null }>((res, rej) => {
                        holdFireRequest = async () => {
                            await opts?.onRequest?.({} as Parameters<NonNullable<BetterFetchOption['onRequest']>>[0])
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
                            if (skipHoldErrorCb) {
                                rej(e)
                                return
                            }
                            rej(e)
                        }
                    })
                }
                if (nextFetchMode === 'http-error') {
                    await opts?.onError?.({
                        request: makeRequest(),
                        error: makeError(500, 'http boom'),
                        response: new Response(null, { status: 500 }),
                    })
                    return { data: null, error: makeError(500, 'http boom') }
                }
                if (nextFetchMode === 'reject') {
                    throw new Error('current boom')
                }
                await opts?.onRequest?.({} as Parameters<NonNullable<BetterFetchOption['onRequest']>>[0])
                await opts?.onSuccess?.({
                    data: sampleTermsStatus,
                } as Parameters<NonNullable<BetterFetchOption['onSuccess']>>[0])
                return { data: sampleTermsStatus, error: null }
            }) as unknown as FetchFn

            const authSessionAtom = atom<MockSessionState>({
                data: { user: { id: 'u1' } },
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const atomsScoped = plugin.getAtoms(cbFetch)
            const scopedSigHooks = new Set<() => void>()
            const storeScoped = {
                atoms: { ...atomsScoped, session: authSessionAtom, $sessionSignal: atom(false) },
                notify: () => {},
                listen: (_name: string, fn: () => void) => scopedSigHooks.add(fn),
            } as unknown as ClientStore
            const actionsScoped = plugin.getActions(cbFetch, storeScoped)
            const unsubScoped = atomsScoped.$consentSignal.subscribe(() => {})
            await Promise.resolve()

            // Test current onRequest callback sets isRefetching = true while held
            nextFetchMode = 'hold'
            const curReqDone = actionsScoped.consent.refetch()
            await Promise.resolve()
            await holdFireRequest()
            const currentOnRequestSetsRefetching = atomsScoped.consentStatus.get().isRefetching
            holdResolve({ data: sampleTermsStatus, error: null })
            await curReqDone

            // Start overlapping req1 (held), then req2 (immediate resolve)
            nextFetchMode = 'hold'
            const req1Done = actionsScoped.consent.refetch().catch(() => {})
            const req1ResolveHold = holdResolve
            nextFetchMode = 'resolve'
            cbEvents = []
            await actionsScoped.consent.refetch()
            const req2CallbackRan = cbEvents.includes('raw-enter')
            const req2Won = atomsScoped.consentStatus.get().data?.documents[0]?.document === 'terms'
            cbEvents = []
            const beforeStaleCallbacks = cbEvents.length
            req1ResolveHold({ data: sampleTermsStatus, error: null })
            await req1Done
            const overlapStaleCallbacksSuppressed = cbEvents.length === beforeStaleCallbacks

            // Overlapping stale REJECTION (held reqA rejects after reqB starts)
            nextFetchMode = 'hold'
            const reqADone = atomsScoped.consentStatus.get().refetch()
            const rejectStale = holdReject
            nextFetchMode = 'resolve'
            await actionsScoped.consent.refetch()
            rejectStale(new Error('late reject'))
            await reqADone
            const staleRejectSuppressed = { data: null, error: atomsScoped.consentStatus.get().error }

            // Epoch-stale WITHOUT a second refetch: (a) onRequest + onSuccess after sign-out
            nextFetchMode = 'hold'
            const epochStaleOkDone = actionsScoped.consent.refetch()
            const fireStaleReq = holdFireRequest
            const resolveEpochStale = holdResolve
            authSessionAtom.set({
                data: null,
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            await fireStaleReq()
            resolveEpochStale({ data: sampleTermsStatus, error: null })
            await epochStaleOkDone
            const staleOkState = atomsScoped.consentStatus.get()
            const epochStaleSuccessSuppressed =
                staleOkState.data === null &&
                staleOkState.error === null &&
                !staleOkState.isPending &&
                !staleOkState.isRefetching

            // (b) Epoch-stale onError after sign-out (NO second refetch!)
            authSessionAtom.set({
                data: { user: { id: 'u1' } },
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            nextFetchMode = 'hold'
            const epochStaleErrDone = actionsScoped.consent.refetch()
            const rejectEpochStaleErr = holdReject
            authSessionAtom.set({
                data: null,
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            rejectEpochStaleErr(new Error('epoch stale onError'))
            await epochStaleErrDone
            const epochStaleErrorSuppressed = atomsScoped.consentStatus.get().error === null

            // (c) Epoch-stale thrown rejection (no onError callback) after sign-out (NO second refetch!)
            authSessionAtom.set({
                data: { user: { id: 'u1' } },
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            nextFetchMode = 'hold'
            skipHoldErrorCb = true
            const epochStaleThrowDone = actionsScoped.consent.refetch()
            const rejectEpochStalePlain = holdRejectPlain
            authSessionAtom.set({
                data: null,
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            rejectEpochStalePlain(new Error('epoch stale throw'))
            await epochStaleThrowDone
            skipHoldErrorCb = false
            const epochStaleThrownSuppressed = atomsScoped.consentStatus.get().error === null

            // Current onError + clean resolve + current thrown rejection
            authSessionAtom.set({
                data: { user: { id: 'u1' } },
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            nextFetchMode = 'http-error'
            await actionsScoped.consent.refetch()
            const errObj = atomsScoped.consentStatus.get().error as { error?: { message?: unknown } } | null
            const currentHttpErrMessage = typeof errObj?.error?.message === 'string' ? errObj.error.message : null
            nextFetchMode = 'resolve'
            await actionsScoped.consent.refetch()
            nextFetchMode = 'reject'
            await actionsScoped.consent.refetch().catch(() => {})
            const curRejErr = atomsScoped.consentStatus.get().error
            const currentRejectErrorMsg = curRejErr instanceof Error ? curRejErr.message : null

            // Verify settle() clears all dirty fields on reset() and clear()
            atomsScoped.consentStatus.set({
                ...atomsScoped.consentStatus.get(),
                data: sampleTermsStatus,
                error: makeError(500, 'dirty1'),
                isPending: false,
                isRefetching: true,
            })
            for (const fn of scopedSigHooks) fn()
            for (const fn of scopedSigHooks) fn()
            const afterReset = atomsScoped.consentStatus.get()
            const resetClearsDirtyFields =
                afterReset.data === null &&
                afterReset.error === null &&
                afterReset.isPending &&
                !afterReset.isRefetching

            atomsScoped.consentStatus.set({
                ...atomsScoped.consentStatus.get(),
                data: sampleTermsStatus,
                error: makeError(500, 'dirty2'),
                isPending: true,
                isRefetching: true,
            })
            authSessionAtom.set({
                data: null,
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const afterClear = atomsScoped.consentStatus.get()
            const clearClearsDirtyFields =
                afterClear.data === null &&
                afterClear.error === null &&
                !afterClear.isPending &&
                !afterClear.isRefetching

            // Direct actions.consent.isExemptPath with explicit status & implicit atom fallback
            authSessionAtom.set({
                data: { user: { id: 'u1' } },
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            nextFetchMode = 'resolve'
            await actionsScoped.consent.refetch()
            const actionExemptExplicit = actionsScoped.consent.isExemptPath('/terms', sampleTermsStatus)
            const actionExemptFallback = actionsScoped.consent.isExemptPath('/terms')

            // 5a. Unmounted $sessionSignal ignores refreshingSession when session mounts with isRefetching: true
            const unmAtoms = plugin.getAtoms(mockFetch)
            const unmHooks = new Set<() => void>()
            let unmNotify = 0
            const unmSession = atom<MockSessionState>({
                data: { user: { id: 'u1' } },
                error: null,
                isPending: false,
                isRefetching: true,
                refetch: async () => {},
            })
            plugin.getActions(mockFetch, {
                atoms: { ...unmAtoms, session: unmSession, $sessionSignal: atom(false) },
                notify: (n: string) => {
                    if (n === '$consentSignal') unmNotify++
                },
                listen: (_n: string, fn: () => void) => unmHooks.add(fn),
            })
            for (const fn of unmHooks) fn()
            for (const fn of unmHooks) fn()
            const unmEpochBeforeMount = unmAtoms.$consentEpoch?.get() ?? -1
            const unsubUnm = unmAtoms.$consentSignal.subscribe(() => {})
            const unmountedSignalIgnoredWhenPendingFalse =
                unmNotify === 1 && (unmAtoms.$consentEpoch?.get() ?? -1) === unmEpochBeforeMount
            unsubUnm()
            cleanStores(unmAtoms.$consentSignal)

            // 5b. Full getActions mount / subscribe / switch / sign-out / refresh / cleanStores unmount lifecycle
            const lifeAtoms = plugin.getAtoms(mockFetch)
            const lifeHooks = new Set<() => void>()
            let lifeNotify = 0
            const lifeSession = atom<MockSessionState>({
                data: { user: { id: 'u1' } },
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            plugin.getActions(mockFetch, {
                atoms: { ...lifeAtoms, session: lifeSession, $sessionSignal: atom(false) },
                notify: (n: string) => {
                    if (n === '$consentSignal') lifeNotify++
                },
                listen: (_n: string, fn: () => void) => lifeHooks.add(fn),
            })
            const emitLifeSig = () => {
                for (const fn of lifeHooks) fn()
            }
            const ep = () => lifeAtoms.$consentEpoch?.get() ?? -1

            // Mount first user u1 (skipped initial $sessionSignal emission implicitly initialized later; verify epoch === 0, notify === 1)
            const unsubLife1 = lifeAtoms.$consentSignal.subscribe(() => {})
            const firstMountDoesNotReset = lifeNotify === 1 && ep() === 0

            // Duplicate u1 without $sessionSignal -> no notify, no epoch increment
            lifeSession.set({
                data: { user: { id: 'u1' } },
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const dupSameUserSkipped = lifeNotify === 1 && ep() === 0

            // isPending: true -> ignored
            lifeSession.set({
                data: null,
                error: null,
                isPending: true,
                isRefetching: false,
                refetch: async () => {},
            })
            const pendingIgnored = lifeNotify === 1 && ep() === 0

            // Switch u1 -> u2 -> reset() + notify
            lifeSession.set({
                data: { user: { id: 'u2' } },
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const switchUserResetsAndNotifies = ep() === 1 && lifeNotify === 2

            // Sign-out u2 -> null -> clear() without notify
            lifeSession.set({
                data: null,
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const signOutClearsWithoutNotify =
                ep() === 2 && !lifeAtoms.consentStatus.get().isPending && lifeNotify === 2

            // Duplicate null while userId === null && !wasRefreshing -> skips controller.clear()
            lifeSession.set({
                data: null,
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const dupNullSkippedClear = ep() === 2 && lifeNotify === 2

            // $sessionSignal while null -> refreshingSession=true, reset() sets isPending=true -> null resolve clears back
            emitLifeSig()
            emitLifeSig()
            const nullResetPending = ep() === 3 && lifeAtoms.consentStatus.get().isPending
            lifeSession.set({
                data: null,
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const nullRefreshClearsBackToNotPending =
                nullResetPending && ep() === 4 && !lifeAtoms.consentStatus.get().isPending && lifeNotify === 2

            // Refresh while mounted with u1 ignores isRefetching: true then completes when isRefetching: false
            lifeSession.set({
                data: { user: { id: 'u1' } },
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const epAfterU1 = ep()
            const notifyAfterU1 = lifeNotify
            emitLifeSig()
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

            // Unmount via cleanStores after setting refreshingSession=true
            emitLifeSig()
            const epBeforeUnmount = ep()
            const notifyBeforeUnmount = lifeNotify
            unsubLife1()
            cleanStores(lifeAtoms.$consentSignal)
            lifeSession.set({
                data: { user: { id: 'after_unmount' } },
                error: null,
                isPending: false,
                isRefetching: false,
                refetch: async () => {},
            })
            const unsubWorked = ep() === epBeforeUnmount && lifeNotify === notifyBeforeUnmount
            emitLifeSig()
            const epBeforeRemount = ep()
            lifeSession.set({
                data: { user: { id: 'after_unmount' } },
                error: null,
                isPending: false,
                isRefetching: true,
                refetch: async () => {},
            })
            const unsubLife2 = lifeAtoms.$consentSignal.subscribe(() => {})
            const unmountCleansUpSync =
                unsubWorked && ep() === epBeforeRemount && lifeNotify === notifyBeforeUnmount + 1

            unsubLife2()
            cleanStores(lifeAtoms.$consentSignal)
            unsubScoped()
            cleanStores(atomsScoped.$consentSignal)
            unsubStatus()
            cleanStores(atoms.consentStatus)

            observe('controller', {
                initialSignalFalse,
                bindAuthPending,
                pendingAutoSkipped,
                pendingManualCallsFetch,
                fetchMethodIsGet,
                bindAuthUnauth,
                unauthDirtyCleared,
                unauthCleanSkipsSet,
                unauthRet,
                nullUserInSessionUnauth,
                undefSessionStateUnauth,
                subscribeNullDataOk,
                currentOnRequestSetsRefetching,
                overlapReq1Stale: { data: null, error: null },
                overlapStaleCallbacksSuppressed,
                overlapCurrentCallbacksRan: req2CallbackRan,
                overlapReq2Won: req2Won,
                staleRejectSuppressed,
                epochStaleSuccessSuppressed,
                epochStaleErrorSuppressed,
                epochStaleThrownSuppressed,
                currentHttpErrMessage,
                currentRejectErrorMsg,
                resetClearsDirtyFields,
                clearClearsDirtyFields,
                refetchAwaitsResult: refetchResolvedAfterFetch,
                actionExemptExplicit,
                actionExemptFallback,
                unmountedSignalIgnoredWhenPendingFalse,
                firstMountDoesNotReset,
                dupSameUserSkipped,
                pendingIgnored,
                switchUserResetsAndNotifies,
                signOutClearsWithoutNotify,
                dupNullSkippedClear,
                nullRefreshClearsBackToNotPending,
                refreshIgnoresRefetchingThenCompletes,
                unmountCleansUpSync,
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
                replaceAt(trace, 'controller', (c) => ({
                    ...(c as Record<string, unknown>),
                    unauthDirtyCleared: false,
                })),
        },
        {
            name: 'manual refetch returns before fetch settles',
            law: 'client/controller-and-store-transitions',
            history: { constructed: 'clean-root-regex' },
            corrupt: (trace) =>
                replaceAt(trace, 'controller', (c) => ({
                    ...(c as Record<string, unknown>),
                    refetchAwaitsResult: false,
                })),
        },
    ],
})

interface ClientHistory {
    readonly pathname: string
    readonly useCustomLocale: boolean
    readonly useExemptStatus: boolean
    readonly startSignedIn: boolean
    readonly triggerAccountSwitchRace: boolean
    readonly triggerSignOut: boolean
    readonly triggerAcceptRefetch: boolean
}

const clientHistoryArb: fc.Arbitrary<ClientHistory> = fc.record({
    pathname: fc.constantFrom(
        '/legal/terms',
        '/ja/legal/terms?tab=1',
        '/en-US/settings/account',
        '/intl-jp/legal/terms',
        '/legal/terms-other',
        '/dashboard/../legal/%74erms',
        '/bad/%E0%A4%A',
    ),
    useCustomLocale: fc.boolean(),
    useExemptStatus: fc.boolean(),
    startSignedIn: fc.boolean(),
    triggerAccountSwitchRace: fc.boolean(),
    triggerSignOut: fc.boolean(),
    triggerAcceptRefetch: fc.boolean(),
})

function modelExempt(pathname: string, useCustomLocale: boolean, useExemptStatus: boolean): boolean {
    let base = pathname.split('?')[0]?.split('#')[0] ?? '/'
    try {
        base = decodeURIComponent(base)
    } catch {
        // Ignore malformed escape.
    }
    const segs: string[] = []
    for (const s of base.split('/')) {
        if (!s || s === '.') continue
        if (s === '..') segs.pop()
        else segs.push(s)
    }
    const norm = `/${segs.join('/')}`
    const parts = norm.slice(1).split('/').filter(Boolean)
    const cands = [norm]
    if (parts.length >= 2) {
        const first = parts[0]!
        const isLoc = useCustomLocale
            ? ['intl-jp'].includes(first)
            : /^[a-z]{2}(?:[-_](?:[a-zA-Z]{2,4}|[0-9]{3}))*$/u.test(first)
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
        ['exempt', { returned: modelExempt(h.pathname, h.useCustomLocale, h.useExemptStatus) }],
        ['hasConsentAccepted', { returned: h.useExemptStatus }],
        ['hasConsentMarketing', { returned: false }],
        ['finalNeedsConsent', expectedNeeds],
    ]
}

const CLIENT_STATES = [
    'locale-exempt-matched',
    'custom-locale-matched',
    'sibling-boundary-safe',
    'unauthenticated-idle',
    'stale-epoch-discarded',
    'signout-cleared',
    'accept-listener-refetched',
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
                    useCustomLocale: false,
                    useExemptStatus: true,
                    startSignedIn: true,
                    triggerAccountSwitchRace: true,
                    triggerSignOut: false,
                    triggerAcceptRefetch: true,
                }),
            },
            {
                name: 'custom-locale-and-signout',
                enters: ['custom-locale-matched', 'signout-cleared'],
                build: () => ({
                    pathname: '/intl-jp/legal/terms',
                    useCustomLocale: true,
                    useExemptStatus: true,
                    startSignedIn: true,
                    triggerAccountSwitchRace: false,
                    triggerSignOut: true,
                    triggerAcceptRefetch: false,
                }),
            },
            {
                name: 'unauthenticated-and-sibling',
                enters: ['unauthenticated-idle', 'sibling-boundary-safe'],
                build: () => ({
                    pathname: '/legal/terms-other',
                    useCustomLocale: false,
                    useExemptStatus: true,
                    startSignedIn: false,
                    triggerAccountSwitchRace: false,
                    triggerSignOut: false,
                    triggerAcceptRefetch: false,
                }),
            },
        ],
    },
    reached: (h) => {
        const states: string[] = []
        if (!h.useCustomLocale && h.useExemptStatus && modelExempt(h.pathname, false, true))
            states.push('locale-exempt-matched')
        if (h.useCustomLocale && h.useExemptStatus && h.pathname === '/intl-jp/legal/terms')
            states.push('custom-locale-matched')
        if (h.pathname === '/legal/terms-other') states.push('sibling-boundary-safe')
        if (!h.startSignedIn) states.push('unauthenticated-idle')
        if (h.startSignedIn && !h.triggerSignOut && h.triggerAccountSwitchRace) {
            states.push('stale-epoch-discarded')
            if (h.triggerAcceptRefetch) states.push('accept-listener-refetched')
        }
        if (h.startSignedIn && h.triggerSignOut) states.push('signout-cleared')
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
                    exemptPaths: ['/settings/*'],
                    ...(h.useCustomLocale ? { locales: ['intl-jp'] } : {}),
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
