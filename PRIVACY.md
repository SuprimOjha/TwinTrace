# TwinTrace Privacy Notice

Last updated: 2026-12-27

This document states exactly what TwinTrace collects, what it stores, why, whether it is shared,
and how to delete it.

## What TwinTrace does NOT do

- TwinTrace never requests, stores, or transmits **Google passwords**.
- TwinTrace never collects **browser cookies** or session data from other sites.
- TwinTrace never requests Gmail, Drive, or other Google data scopes for itself. The optional
  Google account connection uses only `openid email profile` (basic identity), and only when
  `GOOGLE_CLIENT_ID` is configured server-side.
- TwinTrace never stores **raw OAuth authorization codes, access tokens, refresh tokens, or
  complete sensitive callback URLs**. When a pasted URL contains such values they are stripped
  before any storage, and the report only records that they were present.
- TwinTrace never sends the URL you paste to an external service, AI or otherwise. Scanning is
  local; only you decide to save a sanitized report to your account.

## What TwinTrace collects and stores

| Data | Why | Shared? |
| --- | --- | --- |
| Email address + scrypt password hash | Account authentication. Passwords are hashed (scrypt, N=16384, r=8, p=1) and never stored in plaintext. | Never. |
| Server-side sessions | Keeping you signed in. Referenced by a hashed random token in an HttpOnly, SameSite=Lax cookie (Secure in production). | Never. |
| OAuth URL assessments you save | Your security reports. Endpoints, parameters, scope classifications, findings - with secrets stripped. | Never. |
| Connected-application records you create | Your review history. Names, developers, connection types, recorded permissions, review status. | Never. |
| Extension API keys | Authenticating the premium extension to your account. Only a SHA-256 hash is stored; the full key is displayed once. | Never (the key itself stays in your browser). |
| Subscription + billing records | Premium entitlements verified server-side. Payment card data is handled entirely by the payment provider (Stripe); TwinTrace stores only references and event history. | With the payment provider as required to process the subscription. |
| Extension OAuth detections (Premium, optional) | Syncing detected authorization requests into your Security Reports. Only the **sanitized** URL (codes/tokens removed) is transmitted. | Never. |

## What the browser extension stores locally

Monitoring mode, rules, trusted/blocked domains, and the event history live in
`chrome.storage.local` on your device. Sensitive values (passwords, card numbers, tokens) are
never retained - the extension inspects **field/parameter names only** and treats encrypted or
unknown payloads as unknown, never as "safe". Nothing leaves your browser unless you configure
account sync with your own server URL and extension key.

## Logging

Server logs contain request metadata (method, path, status, timing) for operational health.
They are redacted: authorization codes, tokens, and user content are never written to logs.

## Data isolation

Every record is scoped to your user id at the database layer, and every API endpoint enforces
that scope. Tests in the repository assert cross-account access fails (`server/test/integration/oauth_platform.test.js`).

## Deleting your data

- **Single reports/records:** delete individually from Security Reports or Connected Applications.
- **Everything:** Settings → *Delete account and data* (type DELETE to confirm). This permanently
  removes your account, sessions, scan reports, application records, extension keys,
  subscription/billing records, and every other record tied to your user id - verified by
  automated tests.
- **Extension local history:** popup → History → Clear, or remove the extension entirely.
- **Google-side grants:** revoke applications at
  [Google's connected-apps page](https://myaccount.google.com/connections) - this is the authority
  that controls what apps can actually access; TwinTrace's records are your notes, not the grants.

## Known limits

- TwinTrace's assessments describe what permissions *could* allow. They are not a verdict about an
  application's actual behavior, and a clean report is not a safety guarantee.
- The scope catalogue is generated from Google's public documentation and may lag changes Google
  makes; unrecognized scopes are labeled unknown.
