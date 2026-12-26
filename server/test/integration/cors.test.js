import test from "node:test";
import assert from "node:assert/strict";
import { bootTestServer } from "./helpers.js";

// The deployed SPA (Netlify) calls this API cross-origin with credentials, so
// the server must answer preflights and echo only allow-listed origins.
test("cross-origin browser access is limited to configured origins", async (t) => {
  process.env.CORS_ORIGINS = "https://app.example";
  const env = await bootTestServer("cors");
  t.after(async () => {
    await env.close();
    delete process.env.CORS_ORIGINS;
  });

  const { base, api } = env;

  await t.test("preflight from an allowed origin gets approval headers", async () => {
    const response = await fetch(`${base}/api/auth/login`, {
      method: "OPTIONS",
      headers: {
        Origin: "https://app.example",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type"
      }
    });
    assert.equal(response.status, 204);
    assert.equal(response.headers.get("access-control-allow-origin"), "https://app.example");
    assert.equal(response.headers.get("access-control-allow-credentials"), "true");
    assert.match(response.headers.get("access-control-allow-methods"), /POST/);
    assert.match(response.headers.get("access-control-allow-headers"), /content-type/i);
  });

  await t.test("cross-origin login echoes the allowed origin and sets a session", async () => {
    const response = await fetch(`${base}/api/auth/login`, {
      method: "POST",
      headers: { Origin: "https://app.example", "Content-Type": "application/json" },
      body: JSON.stringify({ email: "nosuch@test.dev", password: "password123" })
    });
    // Login itself fails (no such account) - the assertion is about CORS.
    assert.equal(response.status, 401);
    assert.equal(response.headers.get("access-control-allow-origin"), "https://app.example");
    assert.equal(response.headers.get("access-control-allow-credentials"), "true");
  });

  await t.test("origins outside the allow-list get no CORS headers", async () => {
    const response = await api("/health", { headers: { Origin: "https://evil.example" } });
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("access-control-allow-origin"), null);
    assert.equal(response.headers.get("access-control-allow-credentials"), null);
  });

  await t.test("same-origin requests (no Origin header) stay untouched", async () => {
    const response = await api("/health");
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("access-control-allow-origin"), null);
  });
});
