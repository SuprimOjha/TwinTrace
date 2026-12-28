import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import { bootTestServer } from "./helpers.js";

test("local canary receivers validate each fixed representation without echoing or storing it", async (t) => {
  const server = await bootTestServer("extension-demo-canary");
  t.after(async () => {
    await server.close();
    fs.rmSync(server.cleanupDir, { recursive: true, force: true });
  });

  const marker = "TWINTRACE_CANARY_DEMO_2026";
  const cases = [
    ["plain-text", marker],
    ["base64", Buffer.from(marker, "utf8").toString("base64")],
    ["sha256", createHash("sha256").update(marker, "utf8").digest("hex")],
  ];
  for (const [method, payload] of cases) {
    const response = await fetch(`${server.base}/demo-traffic/canary/${method}`, {
      method: "POST",
      headers: { "Content-Type": "text/plain;charset=UTF-8" },
      body: payload,
    });
    const result = await response.json();
    assert.equal(response.status, 200);
    assert.equal(result.method, method);
    assert.equal(result.stored, false);
    assert.equal(JSON.stringify(result).includes(marker), false);
  }

  const malformed = await fetch(`${server.base}/demo-traffic/canary/plain-text`, {
    method: "POST",
    headers: { "Content-Type": "text/plain;charset=UTF-8" },
    body: `${marker}_not-exact`,
  });
  assert.equal(malformed.status, 400);

  const foreignOrigin = await fetch(`${server.base}/demo-traffic/canary/plain-text`, {
    method: "POST",
    headers: {
      "Content-Type": "text/plain;charset=UTF-8",
      Origin: "https://example.invalid",
    },
    body: marker,
  });
  assert.equal(foreignOrigin.status, 403);
});
