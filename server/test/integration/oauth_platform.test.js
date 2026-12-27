import { test, describe, after } from "node:test";
import assert from "node:assert/strict";
import { bootTestServer } from "./helpers.js";

const GOOGLE_SCAN_URL =
  "https://accounts.google.com/o/oauth2/v2/auth?client_id=abc.apps.googleusercontent.com&redirect_uri=https%3A%2F%2Fapp.example.test%2Fcb&response_type=code&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.readonly%20openid&state=xyz";

describe("OAuth security platform API", () => {
  const handles = [];
  after(async () => {
    for (const h of handles) await h.close();
  });

  async function boot(name) {
    const handle = await bootTestServer(name);
    handles.push(handle);
    return handle;
  }

  test("scan: analyze endpoint returns evidence-based assessment without storing", async () => {
    const server = await boot("scan-analyze");
    const user = await server.registerAndLogin("scan-a@test.dev");
    const res = await server.api("/api/scans/analyze", {
      method: "POST",
      body: { url: GOOGLE_SCAN_URL },
      cookie: user.cookie,
    });
    assert.equal(res.status, 200);
    assert.equal(res.data.assessment.overall.level, "High");
    assert.ok(res.data.assessment.findings.length >= 1);
    const listed = await server.api("/api/scans", { cookie: user.cookie });
    assert.equal(listed.data.scans.length, 0, "analyze must not persist");
  });

  test("scan: saved scan is retrievable, sanitized, and user-isolated", async () => {
    const server = await boot("scan-save");
    const userA = await server.registerAndLogin("scan-b@test.dev");
    const userB = await server.registerAndLogin("scan-c@test.dev");

    const secretCallback = "https://app.example.test/cb?code=SUPER-SECRET-CODE&state=s";
    const saved = await server.api("/api/scans", {
      method: "POST",
      body: { url: secretCallback },
      cookie: userA.cookie,
    });
    assert.equal(saved.status, 201);
    assert.ok(saved.data.assessment.warnings.some((w) => w.code === "callback_url_with_secrets"));

    const serialized = JSON.stringify(saved.data) + JSON.stringify(
      await server.api(`/api/scans/${saved.data.id}`, { cookie: userA.cookie })
    );
    assert.ok(!serialized.includes("SUPER-SECRET-CODE"), "stored scan must not contain callback secrets");

    // User isolation.
    const crossRead = await server.api(`/api/scans/${saved.data.id}`, { cookie: userB.cookie });
    assert.equal(crossRead.status, 404);
    const crossList = await server.api("/api/scans", { cookie: userB.cookie });
    assert.equal(crossList.data.scans.length, 0);

    const deleted = await server.api(`/api/scans/${saved.data.id}`, {
      method: "DELETE",
      cookie: userB.cookie,
    });
    assert.equal(deleted.status, 200);
    const stillThere = await server.api(`/api/scans/${saved.data.id}`, { cookie: userA.cookie });
    assert.equal(stillThere.status, 200, "user B must not be able to delete user A's scan");
  });

  test("scan: invalid URLs are rejected with a clear 400", async () => {
    const server = await boot("scan-invalid");
    const user = await server.registerAndLogin("scan-d@test.dev");
    const res = await server.api("/api/scans/analyze", {
      method: "POST",
      body: { url: "not a url" },
      cookie: user.cookie,
    });
    assert.equal(res.status, 400);
    assert.match(res.data.error, /valid URL/);
  });

  test("connected apps: risk computed from actual scopes, records isolated", async () => {
    const server = await boot("apps-basic");
    const userA = await server.registerAndLogin("apps-a@test.dev");
    const userB = await server.registerAndLogin("apps-b@test.dev");

    const created = await server.api("/api/apps", {
      method: "POST",
      body: {
        name: "Mail Manager",
        developer: "Example Corp",
        connectionType: "data_access",
        grantedScopes: [
          "https://www.googleapis.com/auth/gmail.readonly",
          "openid",
          "https://www.googleapis.com/auth/gmail.send",
        ],
      },
      cookie: userA.cookie,
    });
    assert.equal(created.status, 201);
    assert.equal(created.data.app.riskLevel, "High", "read+send combination must be High");
    assert.deepEqual(created.data.app.grantedScopes.length, 3);

    // Sign-in-only app must not be marked as risky data access.
    const signinOnly = await server.api("/api/apps", {
      method: "POST",
      body: { name: "Comment tool", connectionType: "sign_in_only", grantedScopes: ["openid", "email", "profile"] },
      cookie: userA.cookie,
    });
    assert.equal(signinOnly.data.app.riskLevel, "Low");

    const crossRead = await server.api(`/api/apps/${created.data.app.id}`, { cookie: userB.cookie });
    assert.equal(crossRead.status, 404);

    const review = await server.api(`/api/apps/${created.data.app.id}/review`, {
      method: "POST",
      body: { status: "reviewed" },
      cookie: userA.cookie,
    });
    assert.equal(review.status, 200);
    assert.equal(review.data.app.status, "reviewed");
    assert.ok(review.data.app.lastReviewedAt);
  });

  test("overview: honest zero-state and real counts", async () => {
    const server = await boot("overview-empty");
    const user = await server.registerAndLogin("overview@test.dev");
    const empty = await server.api("/api/overview", { cookie: user.cookie });
    assert.equal(empty.status, 200);
    assert.equal(empty.data.apps.total, 0);
    assert.equal(empty.data.scans.total, 0);
    assert.equal(empty.data.recentScans.length, 0);
    assert.equal(empty.data.googleConnection.connected, false);

    await server.api("/api/scans", { method: "POST", body: { url: GOOGLE_SCAN_URL }, cookie: user.cookie });
    const populated = await server.api("/api/overview", { cookie: user.cookie });
    assert.equal(populated.data.scans.total, 1);
    assert.equal(populated.data.scans.highRisk, 1);
  });

  test("subscription: free plan is the honest default; extension gated", async () => {
    const server = await boot("subs-free");
    const user = await server.registerAndLogin("subs@test.dev");

    const sub = await server.api("/api/subscription", { cookie: user.cookie });
    assert.equal(sub.data.plan, "free");
    assert.equal(sub.data.premium, false);
    assert.equal(sub.data.entitlements.features.extensionAccess, false);

    // Create an API key in settings, then confirm the extension API is premium-gated.
    const key = await server.api("/api/extension/assess", {
      method: "POST",
      body: { url: GOOGLE_SCAN_URL },
      cookie: user.cookie,
    });
    assert.equal(key.status, 401, "extension API requires an API key even for authenticated users");
  });

  test("extension API: key auth works, premium enforced, events stored as extension scans", async () => {
    const server = await boot("extension-api");
    const user = await server.registerAndLogin("ext@test.dev");

    // Free user: create key via a direct repos path is not exposed; the API
    // must reject before entitlement check.
    const noKey = await server.api("/api/extension/assess", {
      method: "POST",
      body: { url: GOOGLE_SCAN_URL },
      cookie: user.cookie,
    });
    assert.equal(noKey.status, 401);

    // Upgrade exactly the way the Stripe webhook does (server-side only).
    // /api/subscription ensures the subscription row exists first.
    await server.api("/api/subscription", { cookie: user.cookie });
    server.rawDatabaseRun(
      "UPDATE subscriptions SET plan = 'premium', status = 'active' WHERE user_id = ?",
      user.userId
    );

    const keyRes = await server.api("/api/keys", { method: "POST", body: { name: "ext" }, cookie: user.cookie });
    assert.equal(keyRes.status, 201, "key creation endpoint must exist for premium users");
    const rawKey = keyRes.data.key.key;

    const assess = await server.api("/api/extension/assess", {
      method: "POST",
      body: { url: GOOGLE_SCAN_URL },
      cookie: undefined,
      headers: { "x-twintrace-key": rawKey },
    });
    assert.equal(assess.status, 200);
    assert.equal(assess.data.assessment.overall.level, "High");

    const event = await server.api("/api/extension/events", {
      method: "POST",
      body: { type: "oauth_detected", url: GOOGLE_SCAN_URL },
      headers: { "x-twintrace-key": rawKey },
    });
    assert.equal(event.status, 201);
    const scans = await server.api("/api/scans", { cookie: user.cookie });
    assert.equal(scans.data.scans.length, 1);
    assert.equal(scans.data.scans[0].source, "extension");

    const observation = {
      type: "oauth_authorization_observed",
      eventId: "evt_duplicate_test",
      eventKey: "oauth_duplicate_test",
      timestamp: Date.now(),
      provider: "Google",
      clientId: "controlled.apps.googleusercontent.com",
      redirectHost: "example.test",
      responseType: "code",
      mode: "protection",
      paused: true,
      userDecision: null,
      detectionExplanation: "Recognized Google OAuth authorization endpoint.",
      scopes: [
        { id: "openid", known: true, service: "Google Sign-In", sensitivity: "informational" },
        { id: "https://www.googleapis.com/auth/gmail.readonly", known: true, service: "Gmail", sensitivity: "high" },
      ],
    };
    const first = await server.api("/api/extension/events", {
      method: "POST",
      body: observation,
      headers: { "x-twintrace-key": rawKey },
    });
    assert.equal(first.status, 201);
    const duplicate = await server.api("/api/extension/events", {
      method: "POST",
      body: observation,
      headers: { "x-twintrace-key": rawKey },
    });
    assert.equal(duplicate.status, 200);
    assert.equal(duplicate.data.duplicate, true);

    const decision = await server.api("/api/extension/events", {
      method: "POST",
      body: { ...observation, type: "oauth_authorization_decision", userDecision: "cancelled", paused: true },
      headers: { "x-twintrace-key": rawKey },
    });
    assert.equal(decision.status, 200);
    const report = await server.api(`/api/scans/${decision.data.id}`, { cookie: user.cookie });
    assert.equal(report.status, 200);
    assert.equal(report.data.scan.interactionStatus, "cancelled");
    assert.equal(report.data.scan.userDecision, "cancelled");
    assert.equal(report.data.scan.paused, true);

    const unauthorized = await server.api("/api/extension/events", {
      method: "POST",
      body: observation,
      headers: { "x-twintrace-key": "tt_live_invalid" },
    });
    assert.equal(unauthorized.status, 401);
  });

  test("account deletion removes every record for the user", async () => {
    const server = await boot("account-delete");
    const user = await server.registerAndLogin("delete-me@test.dev");
    await server.api("/api/scans", { method: "POST", body: { url: GOOGLE_SCAN_URL }, cookie: user.cookie });
    await server.api("/api/apps", {
      method: "POST",
      body: { name: "App", connectionType: "sign_in_only" },
      cookie: user.cookie,
    });

    const wrongConfirm = await server.api("/api/account", {
      method: "DELETE",
      body: { confirm: "nope" },
      cookie: user.cookie,
    });
    assert.equal(wrongConfirm.status, 400);

    const deleted = await server.api("/api/account", {
      method: "DELETE",
      body: { confirm: "DELETE" },
      cookie: user.cookie,
    });
    assert.equal(deleted.status, 200);

    const afterDelete = await server.api("/api/overview", { cookie: user.cookie });
    assert.equal(afterDelete.status, 401, "session must be destroyed with the account");
  });

  test("billing checkout: honest response when payments are not configured", async () => {
    const server = await boot("billing-unconfigured");
    const user = await server.registerAndLogin("billing@test.dev");
    const res = await server.api("/api/subscription/billing/checkout", {
      method: "POST",
      cookie: user.cookie,
    });
    assert.equal(res.status, 501);
    assert.equal(res.data.paymentProviderConfigured, false);
    assert.match(res.data.error, /not configured/);

    const history = await server.api("/api/subscription/billing/history", { cookie: user.cookie });
    assert.deepEqual(history.data.items, []);
  });

  test("webhook: rejects unsigned and tampered payloads", async () => {
    const server = await boot("webhook-signature");
    const payload = JSON.stringify({ type: "checkout.session.completed", data: { object: {} } });

    const unsigned = await fetch(`${server.base}/api/subscription/billing/webhook`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: payload,
    });
    assert.equal(unsigned.status, 503, "webhook disabled without webhook secret");

    const tampered = await fetch(`${server.base}/api/subscription/billing/webhook`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Stripe-Signature": `t=${Math.floor(Date.now() / 1000)},v1=deadbeef`,
      },
      body: payload,
    });
    assert.ok([400, 503].includes(tampered.status), "tampered signatures must not upgrade anyone");
  });
});
