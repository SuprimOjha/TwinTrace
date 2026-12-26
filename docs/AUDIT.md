# TwinTrace Repository Audit (Phase 1)

Date: 2026-12-27 · Auditor: full-stack review against the product spec
(Google OAuth permission intelligence platform).

## What the repository contains

| Area | Status | Notes |
| --- | --- | --- |
| `server/` Express API | Working | scrypt password hashing, HttpOnly session cookies, login rate limiting, per-user data isolation, node:sqlite data layer with SQL migrations, JSON/PDF reports. |
| Controlled experiment engine | Working | Playwright four-run capture/compare engine against local `.test` fixtures. Kept intact as a development/testing capability (not part of primary navigation). |
| Authentication Flow Lab | Working | Seven simulated auth scenarios. Preserved in the codebase but removed from primary navigation per product spec. |
| `client/` React 19 + Vite SPA | Working, needs restructure | Light theme with restrained blue accent already implemented. Navigation overloaded with unrelated sections. |
| `extension/` MV3 extension | Partial | Request observation, local sensitive-field classification, declarativeNetRequest rules, popup with modes. Needs Google consent-page OAuth inspection and TwinTrace API wiring. |
| Tests | Working | `node --test` unit + integration + Playwright e2e. |

## Problems identified (must fix)

1. **Navigation overload.** Primary nav exposes Privacy Guard, Privacy Policies,
   Pricing Intelligence, Startup Validation, Authentication Lab, Projects,
   Experiment history, Reports, Billing, Settings. Product spec requires a
   focused workspace: Overview, Scan OAuth URL, Connected Applications,
   Security Reports, Upgrade, Settings.
2. **Fake security results in the static demo fallback.** `client/src/api.js`
   contains a localStorage "static demo" that fabricates experiment verdicts
   (PASS/FAIL/CANNOT DECIDE) and fabricated Privacy Guard scan assessments in
   the browser when no backend is connected. This violates the evidence-based
   results requirement and is removed. The OAuth URL scanner works fully
   offline because parsing/classification is local; saving scan reports
   requires the backend and the UI says so honestly.
3. **Duplicate client entry.** `client/app.html` + `client/src/App.jsx` +
   `client/src/views/*` form a parallel mini-app that is not part of the Vite
   build (single `index.html` entry) and duplicates Dashboard/Auth views.
   Removed.
4. **Broken stray server files.** `server/index.js` and `server/workspace.js`
   import `./capture.js`, `./runs.js`, `./compare.js` which do not exist at
   that path; they are leftovers of an older layout and are removed. The real
   server is `server/src/index.js`.
5. **No Google scope catalogue or explainable risk engine.** A small
   hardcoded list of ~20 scopes exists in `client/src/lib/oauthInspector.js`
   with no sensitivity model. Replaced by a rule-based catalogue (~60 Google
   scopes with service, data category, access type, sensitivity, capabilities,
   plain-language explanation, official documentation reference) shared by
   server, client and extension.
6. **No OAuth URL scanner feature.** The URL parser exists only as a helper
   used by the Auth Lab. Promoted to a first-class product feature: local
   parsing only, never opens/fetches the URL, warns when a callback URL
   containing authorization codes or tokens is pasted, distinguishes verified
   facts from inferred findings.
7. **No connected-application records, no subscription backend.** Billing page
   was client-side only (no server verification). Added real data model,
   entitlement checks server-side, checkout + webhook architecture (Stripe
   compatible, honest "not configured" mode), billing history, extension API
   keys.
8. **No account/data deletion.** Settings now offers full account deletion.
9. **Onboarding tour targets removed pages.** Guided tour (driver.js)
   referenced old navigation; removed with its dependency.
10. **Personal email exposure + mixed commit identities.** Repository history
    contained commits authored with a sandbox email, a collaborator identity
    and personal Gmail addresses. Full history was rewritten to a single
    account-attributed noreply identity.

## Reused without modification

- `server/src/auth/*` (passwords, cookies, middleware, rate limiter)
- `server/src/db/*` migration runner and adapter (PostgreSQL swap path documented)
- `server/src/engine/*`, `server/src/fixtures/*`, `server/src/routes/lab.js`,
  `server/src/routes/experiments.js` (preserved capability)
- `client/src/components/ui.jsx` primitives, `styles/` design tokens
- `extension/` core observation + DNR enforcement
