# TwinTrace Architecture

TwinTrace is a two-service product: a static React SPA (deployable to Netlify) and a Node.js
Express API (deployable to Render, Fly, Docker, or any Node host). The frontend and backend are
independent deployments connected by `VITE_API_URL`.

```
┌────────────────────────┐         ┌─────────────────────────────────┐
│  client/ (React + Vite) │  HTTP   │  server/ (Express + node:sqlite)│
│  - Overview dashboard   │ ──────► │  - auth (scrypt, HttpOnly cookie)│
│  - OAuth URL scanner    │  JSON   │  - scans / apps / overview       │
│    (local engine in-    │         │  - subscription + billing        │
│     browser, offline)   │         │  - extension API (key auth)      │
│  - Connected apps       │         │  - account deletion              │
│  - Reports / Upgrade    │         │  - preserved: engine, lab, PG/   │
└────────────────────────┘         │    PDF reports                    │
        ▲                          └──────────────┬──────────────────┘
        │ local analysis only                     │
┌───────┴──────────────────┐                      │
│ extension/ (MV3)         │  optional sync with  │
│  - service worker        │  X-TwinTrace-Key     │
│  - consent-page banner   │ ────────────────────►│
│  - DNR blocking rules    │                      │
│  - popup (5 tabs)        │                      │
└──────────────────────────┘                      │
                                                  ▼
                                        ┌──────────────────┐
                                        │ SQLite (WAL)     │
                                        │ users, sessions, │
                                        │ oauth_scans,     │
                                        │ connected_apps,  │
                                        │ subscriptions,   │
                                        │ billing_history, │
                                        │ api_keys, +      │
                                        │ engine tables    │
                                        └──────────────────┘
```

## The OAuth engine (single source of truth)

`server/src/oauth/` contains the three core modules, used unchanged by the server, the client
(Vite bundles the same ESM modules into the browser), and - as a generated classic-script copy -
the extension:

1. **`scopes.js`** - the Google scope catalogue (~60 scopes). Each entry: scope id, service, data
   category, access type, sensitivity (`informational|low|medium|high|critical`), capabilities,
   plain-language summary and detail, and the official Google documentation URL.
   `scripts/gen-catalogue.mjs` regenerates `extension/catalogue.js`; a unit test
   (`server/test/unit/oauth_engine.test.js`) fails if the copies diverge.
2. **`parser.js`** - pure URL parser. Never fetches, opens, or stores anything. Extracts
   authorization endpoint, provider (Google endpoints verified against Google's documented list,
   other providers recognized), client_id, redirect_uri, scopes, response_type, access_type,
   prompt, include_granted_scopes, state, nonce, PKCE, and hosted-domain parameters. Detects
   callback URLs carrying `code`/`access_token`/`id_token`/`refresh_token` (in query or fragment)
   and `sanitizeUrl()` strips those values for any persistence.
3. **`risk.js`** - explainable rule engine. Findings carry level, permission, reason, impact,
   evidence, action, and `source: verified|inferred`. Rules cover per-scope sensitivity, scope
   combination rules (read+send, settings+mail, cloud+personal data, administrative scopes),
   parameter hygiene (missing state, implicit flow, missing/weak PKCE, HTTP endpoints, loopback
   redirects, offline access), and honest limitations. The overall level is the maximum finding
   level - no arbitrary scores.

## API surface

All routes are under `/api`, authenticated by HttpOnly session cookies (except the extension API,
authenticated by `X-TwinTrace-Key`). Input validation via `server/src/lib/validate.js`; scan
endpoints are rate-limited; every query is scoped by user id.

| Area | Endpoints |
| --- | --- |
| Auth | `POST /auth/register`, `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`, `POST /auth/change-password`, `POST /auth/logout-all` |
| Overview | `GET /overview` |
| Scans | `POST /scans` (save), `POST /scans/analyze` (no save), `GET /scans`, `GET /scans/:id`, `DELETE /scans/:id` |
| Connected apps | `GET/POST /apps`, `PATCH /apps/:id`, `POST /apps/:id/review`, `DELETE /apps/:id` |
| Subscription | `GET /subscription`, `GET /subscription/billing/history`, `POST /subscription/billing/checkout`, `POST /subscription/billing/webhook` (HMAC-verified, sessionless) |
| Extension (key auth) | `POST /extension/assess`, `POST /extension/events` |
| Keys | `GET/POST /keys`, `POST /keys/:id/revoke` |
| Account | `DELETE /account` (irreversible full wipe) |
| Preserved dev capabilities | `/projects`, `/experiments`, `/lab`, `/stats`, `/privacy-guard`, `/intelligence`, `/validation`, `/fixture` (differential engine + lab, not in product navigation) |

## Entitlements and billing

`server/src/auth/entitlements.js` is the single entitlement authority: the client displays it, but
the server enforces it (saved-report caps for free accounts, premium gates on the extension API and
key creation). Payments use Stripe's REST API with node's built-in `fetch` - no SDK. The webhook
verifies the `Stripe-Signature` HMAC with `timingSafeEqual`, rejects replays older than 5 minutes,
and runs before session middleware (webhooks authenticate by signature). Without Stripe
configuration the checkout endpoint answers `501` with a clear message; no code path can fabricate
a successful payment.

## Data model

`server/src/db/migrations/004_oauth_security_platform.sql` adds `oauth_scans` (sanitized URL only),
`connected_apps`, `subscriptions`, `billing_history`, `api_keys`. Earlier migrations keep the
preserved engine tables (`users`, `sessions`, `projects`, `experiments`, privacy-guard and
validation tables). PostgreSQL migration path: the data-access wrapper
(`server/src/db/index.js`) mirrors the better-sqlite3 surface deliberately so a Postgres adapter
can replace it without touching repos; see docs/DEPLOYMENT.md.

## Extension

MV3 service worker + content scripts:

- **Detection:** `tabs.onUpdated` matches `accounts.google.com/o/oauth2/*` (and `/signin/oauth`);
  scopes are classified locally with the generated catalogue; a badge is set; the event is stored
  in local history; and - when account sync is configured - only the **sanitized** URL is POSTed to
  `/api/extension/events` (premium).
- **Consent banner:** the content script renders a fixed banner on consent pages listing every
  requested permission with its service, sensitivity, and meaning - before the user approves. It
  informs only; it never blocks or alters Google's flow.
- **Protection:** `declarativeNetRequest` dynamic rules enforce the user's blocked-domain list in
  protection mode; the static tracker ruleset is enabled only in protection mode. A request must
  actually be prevented (DNR block) before anything is reported as BLOCK.
- **Form guard:** content script inspects form field *names* (never values) before submission and
  gates third-party secret submissions per mode.

`scripts/test-extension.mjs` loads the unpacked extension in real headless Chromium and asserts the
service worker, popup, catalogue, and inspection UI work.

## Preserved capabilities

The differential experiment engine (Playwright four-run capture, controlled `.test` fixtures,
simulated OAuth/magic-link/OTP/passkey/SSO flows) remains fully functional with its own tests and
API routes. It powers the lab fixture set for development and testing; it is intentionally not in
the primary product navigation.
