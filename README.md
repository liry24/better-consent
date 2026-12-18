# better-consent

Headless terms, policy consent ledger, and optional opt-in management plugin for [Better Auth](https://www.better-auth.com/) (`^1.7.29`).

`better-consent` keeps legal text out of your database: store `document`, `version`, `revision` hashes, effective/enforcement schedules, and typed evidence columns in a strictly append-only event ledger while your application renders and hosts documents anywhere.

## Highlights

- **Single unified append-only ledger**: models mandatory terms (`required: true, revocable: false`), optional opt-ins (`required: false, revocable: true`), and GDPR Art. 7 revocable mandatory consents (`required: true, revocable: true`) as immutable `accept` / `revoke` events.
- **Two-stage rollouts**: separate `effectiveAt` (banner & early acceptance) from `enforceAt` (hard blocking via `enforce` or `assertConsent`), with `upcoming` release metadata.
- **Three version sources**: static code definitions, built-in DB-managed `releases` (`consentRelease` table), or any dynamic metadata `resolve` function with single-flight `resolveCache`.
- **Fail-closed security**: consent writes require `getAuthoritativeSessionFromCtx`, reject impersonated sessions unless `allowImpersonation: true`, and never silently fall back to static versions on DB or resolver failures.
- **Framework-agnostic & SSR-safe client**: `better-consent/client` imports no server runtime code, revives `Date` paths via `x-better-consent-dates`, and isolates cached state across `$sessionSignal` and account switches.

## Installation

```bash
bun add better-consent
```

Peer dependencies:

- `better-auth` `^1.7.29`
- `@better-auth/core` `^1.7.29`
- `@better-fetch/fetch` `^1.3.1`
- `better-call` `^1.4.0`

## Quickstart

### Server (`auth.ts`)

```ts
import { betterAuth } from 'better-auth'
import { consent } from 'better-consent'
import * as z from 'zod'

export const auth = betterAuth({
  database,
  plugins: [
    consent({
      documents: {
        terms: {
          version: '2026-01-01',
          revision: 'sha256-terms-v1',
          path: '/legal/terms',
          scopes: ['app'],
        },
        marketing: {
          version: '2026-01-01',
          required: false,
          revocable: true,
        },
      },
      fields: {
        source: {
          type: 'string',
          validate: z.enum(['signup', 'banner', 'settings']),
        },
        ipCountry: {
          type: 'string',
          input: false,
          resolve: ({ headers }) => headers.get('cf-ipcountry') ?? 'unknown',
        },
      },
    }),
  ],
})
```

### Client (`auth-client.ts`)

Pass `typeof auth` with a type-only import so server modules are never bundled into browser code:

```ts
import { createAuthClient } from 'better-auth/client'
import { consentClient, hasConsent, isConsentExemptPath } from 'better-consent/client'
import type { auth } from './auth'

export const authClient = createAuthClient({
  plugins: [
    consentClient<typeof auth>({
      exemptPaths: ['/settings/account'],
    }),
  ],
})

// One-shot fetch
const { data: status } = await authClient.consent.status()
const canEmail = hasConsent(status, 'marketing')
const bypassGate = isConsentExemptPath('/ja/legal/terms', status)

// Reactive subscription (Better Auth exposes the `consentStatus` atom as `useConsentStatus`)
// e.g. in framework clients: const { data: reactiveStatus } = authClient.useConsentStatus()
// or in vanilla stores: authClient.useConsentStatus.get()
// Pass optional query params to refetch(); they persist across subsequent `$consentSignal` resyncs until cleared
// via `refetch({})`, sign-out, or account switch:
// await authClient.consent.refetch({ query: { locale: 'ja' } })
```

During SSR (`typeof window === 'undefined'`), module-scoped `authClient.consent.refetch()` calls and shared-atom fallbacks in `authClient.consent.isExemptPath()` are disabled so user state can never leak across server requests. Always use stateless `await authClient.consent.status({ fetchOptions: { headers } })` (or `auth.api.getUserConsentStatus`) and pass the resolved `status` explicitly to `isConsentExemptPath(pathname, status)`.

When `locales` is omitted, `isConsentExemptPath` only strips strict BCP-47 locale prefixes validated via `Intl.DisplayNames` (rejecting non-locale prefixes like `/in-app/*` or `/id-123/*`). Explicit `locales` entries are normalized by trimming whitespace, stripping leading/trailing slashes, and matching case-insensitively; pass `locales: []` to disable prefix stripping or an explicit allowlist when top-level routes collide with valid 2-letter ISO 639-1 language codes (such as `/my/*` or `/id/*`).

## Version Sources

### 1. Static Code Definitions

Declare `version`, optional `revision` or localized `revisions`, `effectiveAt`, and `enforceAt` directly on `documents`.

### 2. Built-in DB Catalog (`releases: { enabled: true }`)

Enable the `consentRelease` table to schedule releases cleanly:

```ts
consent({
  documents: {
    terms: { version: '1.0.0' }, // optional initial version when 0 DB rows exist
  },
  releases: {
    enabled: true,
    fields: {
      summary: { type: 'string', required: false },
    },
  },
})

await auth.api.publishConsentRelease({
  body: {
    document: 'terms',
    version: '2.0.0',
    revisions: { en: 'hash-en-v2', ja: 'hash-ja-v2' },
    effectiveAt: new Date('2026-06-01T00:00:00.000Z'),
    enforceAt: new Date('2026-07-01T00:00:00.000Z'),
    fields: { summary: 'Updated arbitration clause' },
  },
})
```

- Effective releases (`effectiveAt <= now`) are immutable; publishing differing metadata throws `409 CONSENT_RELEASE_IMMUTABLE`, while identical metadata is idempotent.
- If querying `consentRelease` fails, `better-consent` fails closed with `503 CONSENT_SOURCE_UNAVAILABLE` rather than downgrading to a static initial version.

### 3. Dynamic Resolver (`resolve` + `resolveCache`)

Resolve versions and hashes from an external CMS, file catalog, or content package:

```ts
consent({
  context: ({ user, headers }) => ({
    // Prefer persisted user attributes over volatile IP headers to avoid travel/VPN lockouts
    // and keep background/admin checks consistent with HTTP requests.
    region: typeof user?.billingRegion === 'string'
      ? user.billingRegion
      : (headers.get('cf-ipcountry') ?? 'US'),
  }),
  documents: {
    terms: {},
    euNotice: { version: '1.0.0', when: (ctx) => ctx.region === 'EU' },
  },
  resolve: async ({ context, documents }) => loadPolicyManifest(context.region, documents),
  resolveCache: {
    ttlMs: 60_000,
    staleIfError: true,
    key: ({ context }) => context.region,
  },
})
```

Note on TypeScript inference: place `context` before `documents` so `documents.when` infers `TContext` automatically on the first pass, or annotate `context: ({ user, headers }: ConsentContextInput) => ...` when declaring `documents` first or passing pre-declared hook/resolver functions.

## Localized Revisions & Legacy Migration

- **i18n**: Agreement state tracks `(userId, document, version)` so switching UI languages does not force re-consent. When `revision` or `revisions` is configured, `accept` validates that the submitted hash matches and persists `(variant, revision)` on the ledger row.
- **Legacy cutoff (`legacyAcceptedAt`)**: Applies only to applicable required documents (or optional documents with explicit `allowLegacy: true`) when a user has zero explicit `consent` rows for that document and `legacyAcceptedAt >= doc.effectiveAt`. Static `Date` cutoffs fail closed unless `user.createdAt <= legacyAcceptedAt`; function resolvers receive `document` alongside `{ userId, user, session, context, headers }`. Once any explicit event (including `revoke`) is recorded, `legacyAcceptedAt` is never consulted again for that document.

## Enforcement, Safelist & Plugin Order

```ts
betterAuth({
  plugins: [
    bearer(), // Always register header-transform plugins BEFORE consent()
    consent({
      documents: { terms: { version: '1.0.0' } },
      enforce: {
        enabled: true,
        excludePaths: ['/public/*'],
      },
    }),
  ],
})
```

- `better-consent` verifies plugin order at initialization and throws a `BetterAuthError` if `bearer` is registered after `consent`.
- Deadlock-prevention routes are always exempt from `enforce`: exact matches (`/get-session`, `/sign-out`, `/revoke-sessions`, `/revoke-other-sessions`, `/delete-anonymous-user`, `/admin/stop-impersonating`, `/verify-email`, `/send-verification-email`, `/request-password-reset`, `/magic-link/verify`, `/one-time-token/verify`, `/error`, `/ok`) and segment prefixes matching the exact path or `/*` (`/revoke-session`, `/delete-user`, `/sign-in`, `/sign-up`, `/callback`, `/oauth2`, `/two-factor`, `/multi-session`, `/reset-password`, `/email-otp`, `/phone-number`, `/consent`).
- Set `enforce: { enabled: true, authoritativeSession: true }` to bypass Better Auth's `cookieCache` via `getAuthoritativeSessionFromCtx` when user attributes driving `context` / `when` rules can change mid-session (e.g., billing country updates) and must be enforced immediately.
- Writes from impersonated sessions are rejected with `403 CONSENT_IMPERSONATION_FORBIDDEN` unless `allowImpersonation: true`.
- Actively banned users (`user.banned === true` with no expiry or future `banExpires`) cannot accept documents (`403 CONSENT_USER_BANNED`), while `POST /consent/revoke` remains permitted to preserve GDPR Art. 7(3) withdrawal rights.

## Simultaneous Sign-up Consent

```ts
consent({
  documents: { terms: { version: '1.0.0' } },
  signup: {
    mode: 'require', // 'off' | 'accept' | 'require'
    paths: ['/sign-up/email'],
    field: 'consent',
  },
})
```

Validation runs in `hooks.before` and writes happen in `databaseHooks.user.create.after` via Better Auth's `defineRequestState`, supporting both HTTP requests and direct `auth.api.signUpEmail` calls while remaining safe with synthetic duplicate-email responses.

- **Pre-signup contract**: Because `hooks.before` validates before the `user` row exists, `context`, field `resolve`, and `hooks.accept.before` receive `user: null`, `userId: ''`, and `session: null`.
- **Post-signup status**: Once `databaseHooks.user.create.after` commits the consent rows, `legacyAcceptedAt` is evaluated for the created `user` (`session: null`) and failures are logged rather than aborting signup; `hooks.accept.after` receives the resulting `status` with `userId: user.id` and `session: null`.

## Schema Overrides & Account Deletion

```ts
consent({
  documents: { terms: { version: '1.0.0' } },
  schema: userReference('set null'), // Keeps anonymized ledger rows on user deletion
})
```

Generate Drizzle/Prisma/SQL schemas directly with the Better Auth CLI (`npx auth generate`).

## Hooks & Server-Only Endpoints

- `hooks.accept.before` / `hooks.revoke.before`: run before DB writes; throwing aborts the batch with zero rows written.
- `hooks.accept.after` / `hooks.revoke.after` / `hooks.transfer.after`: receive `structuredClone`-isolated payloads after persistence. Errors do not roll back committed consent rows; instead they invoke `onHookError` and set `hooks: { status: 'failed', failed: [...] }`.
- Server-only endpoints on `auth.api`:
  - `assertConsent`: enforce all applicable documents, or pass `{ documents: ['sellerTerms'] }` / `{ scope: 'seller' }` for Just-in-Time feature gating.
  - `getUserConsentStatus`: evaluate consent status for any `userId` (and optional `now` / `context`).
  - `listUserConsents`: descending keyset cursor history audit log.
  - `transferUserConsents`: idempotently copy consent rows from an anonymous/old user to a target user inside `onLinkAccount`.
  - `publishConsentRelease` / `listConsentReleases`: available when `releases.enabled === true`.

## License

MIT
