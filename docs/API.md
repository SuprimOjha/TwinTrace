# TwinTrace API

Base URL: `/api` · All bodies are JSON. Session auth uses an HttpOnly cookie; the extension API
uses the `X-TwinTrace-Key` header. Every resource is scoped to the authenticated user.

Errors: `400` with `{ error, field? }` for validation failures, `401` unauthenticated,
`403` with `upgradeRequired: true` when a premium gate applies, `404` not found,
`429` rate limited, `501` capability not configured (e.g. payments).

## Auth
| Method | Path | Body | Notes |
| --- | --- | --- | --- |
| POST | `/auth/register` | `{ email, password, displayName? }` | 201 `{ user }` + session cookie |
| POST | `/auth/login` | `{ email, password }` | 200 `{ user }`; failures are rate-limited |
| POST | `/auth/logout` | - | clears the session |
| GET | `/auth/me` | - | 200 `{ user }` or 401 |
| POST | `/auth/change-password` | `{ currentPassword, newPassword }` | |
| POST | `/auth/logout-all` | - | revokes all sessions |

## Workspace
| Method | Path | Notes |
| --- | --- | --- |
| GET | `/overview` | Real counts: `{ apps: {total, reviewed, needingAttention, highRisk}, scans: {total, highRisk, byLevel}, recentScans[], permissionChanges[], googleConnection }` |

## OAuth URL scans
| Method | Path | Body/Query | Notes |
| --- | --- | --- | --- |
| POST | `/scans/analyze` | `{ url }` | Assessment only - nothing stored. Rate limited. |
| POST | `/scans` | `{ url }` | Analyze + save sanitized report (free plan caps stored reports server-side). 201 `{ id, createdAt, assessment }`. |
| GET | `/scans` | - | `{ scans[], counts }` newest first |
| GET | `/scans/:id` | - | single report |
| DELETE | `/scans/:id` | - | remove |

Assessment shape (abridged):
```json
{
  "endpoint": { "host": "accounts.google.com", "path": "/o/oauth2/v2/auth" },
  "provider": { "provider": "Google", "isGoogle": true, "endpointKnown": true },
  "isCallbackUrl": false,
  "params": { "clientId": "...", "redirectUri": "...", "responseType": "code",
               "scopes": [ { "id": "...", "known": true, "service": "Gmail",
                             "sensitivity": "high", "capabilities": ["..."], "docs": "https://..." } ],
               "statePresent": true, "pkce": { "present": true, "method": "S256" } },
  "findings": [ { "level": "High", "source": "verified", "title": "...", "permission": "...",
                  "reason": "...", "impact": "...", "evidence": "...", "action": "..." } ],
  "counts": { "High": 1 },
  "overall": { "level": "High", "summary": "..." },
  "warnings": [], "limitations": ["..."]
}
```

## Connected applications
| Method | Path | Body | Notes |
| --- | --- | --- | --- |
| GET | `/apps` | - | `{ apps[], counts }` |
| POST | `/apps` | `{ name, developer?, homepage?, connectionType, grantedScopes?, source?, notes? }` | Risk computed server-side from the recorded scopes. `connectionType`: `sign_in_only \| data_access \| unknown`. |
| PATCH | `/apps/:id` | partial fields | re-computes risk when scopes change |
| POST | `/apps/:id/review` | `{ status }` | sets review status + timestamp |
| DELETE | `/apps/:id` | - | |

## Subscription & billing
| Method | Path | Notes |
| --- | --- | --- |
| GET | `/subscription` | `{ plan, premium, status, entitlements, currentPeriodEnd, paymentProviderConfigured, priceCents }` |
| GET | `/subscription/billing/history` | `{ items[] }` |
| POST | `/subscription/billing/checkout` | Stripe Checkout session when configured; `501` with a clear message otherwise. |
| POST | `/subscription/billing/webhook` | Sessionless. Verifies `Stripe-Signature` (HMAC-SHA256, 5-minute tolerance). Handles `checkout.session.completed`, `customer.subscription.updated|deleted`. |

## Extension API (header `X-TwinTrace-Key`, premium)
| Method | Path | Body | Notes |
| --- | --- | --- | --- |
| POST | `/extension/assess` | `{ url }` | classification via the shared engine |
| POST | `/extension/events` | `{ type: "oauth_detected", url }` | stores a sanitized scan (source `extension`); other event types are acknowledged but not stored (extension keeps them locally) |

## Extension keys
| Method | Path | Notes |
| --- | --- | --- |
| GET | `/keys` | list active keys (prefix only) |
| POST | `/keys` | premium-gated; the full key is returned exactly once |
| POST | `/keys/:id/revoke` | |

## Account
| Method | Path | Body | Notes |
| --- | --- | --- | --- |
| DELETE | `/account` | `{ confirm: "DELETE" }` | irreversible: removes account, sessions, scans, apps, keys, subscription/billing records |

## Preserved development/testing capabilities
`/projects`, `/experiments` (+ `/status`, `/report.json`, `/report.pdf`), `/lab`, `/stats`,
`/privacy-guard`, `/intelligence`, `/validation`, `/fixture` - the differential experiment engine
and Authentication Lab, kept for development and testing; not part of the product navigation.
See docs/AUDIT.md.
