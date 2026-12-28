#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright";
import { startServer } from "../server/src/app.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const extensionDir = path.join(root, "extension");
const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "twintrace-extension-demo-"));
let server;
let context;

try {
  server = await startServer({
    port: 0,
    dbPath: path.join(tempDir, "demo.sqlite"),
    env: "development",
  });
  context = await chromium.launchPersistentContext("", {
    headless: true,
    channel: "chromium",
    args: [
      `--disable-extensions-except=${extensionDir}`,
      `--load-extension=${extensionDir}`,
      "--no-sandbox",
    ],
  });

  let [worker] = context.serviceWorkers();
  if (!worker) worker = await context.waitForEvent("serviceworker", { timeout: 10000 });
  await worker.evaluate(async () => {
    await chrome.storage.local.set({
      mode: "warning",
      rules: { ...TwinTraceClassifier.DEFAULT_RULES },
    });
  });

  const page = await context.newPage();
  const port = server.config.port;
  await page.goto(`http://localhost:${port}/extension-demo/`);
  await page.getByText("Local asset loaded successfully.").waitFor({ timeout: 10000 });
  console.log("PASS demo page loads and automatically requests its first-party resource");

  const scenarios = [
    ["essential", "Controlled mock resource acknowledged."],
    ["analytics", "Synthetic tracking request acknowledged locally."],
    ["canary", "Local receiver acknowledged the canary."],
    ["idle", "One user-triggered idle simulation acknowledged."],
  ];
  for (const [name, resultText] of scenarios) {
    await page.locator(`[data-run="${name}"]`).click();
    await page.getByText(resultText).waitFor({ timeout: 5000 });
    console.log(`PASS ${name} scenario reaches the controlled local receiver`);
  }

  await page.waitForTimeout(500);
  const observations = await worker.evaluate(() => [...tabRequests.values()].flat());
  const byPath = (suffix) => observations.find((entry) => entry.url.endsWith(suffix));
  const localAsset = byPath("/extension-demo/assets/first-party.txt");
  assert.ok(localAsset, "extension observes first-party resource");
  assert.equal(localAsset.decision, "ALLOW");
  console.log("PASS extension classifies the first-party local resource as ALLOW");

  for (const suffix of ["/demo-traffic/auth-cdn", "/demo-traffic/analytics", "/demo-traffic/canary", "/demo-traffic/idle"]) {
    const observation = byPath(suffix);
    assert.ok(observation, `extension observes ${suffix}`);
    assert.equal(observation.destination, "127.0.0.1");
    assert.equal(observation.decision, "WARN");
    console.log(`PASS extension observes ${suffix} as an unknown third-party warning`);
  }

  const canary = byPath("/demo-traffic/canary");
  assert.ok(canary.observedParams.includes("marker"), "extension sees the canary body field name");
  assert.ok(!JSON.stringify(observations).includes("TWINTRACE_CANARY_DEMO_2026"), "extension observations do not contain the canary payload value");
  console.log("PASS legacy canary request metadata retains only its field name");

  const canaryCases = [
    ["plain-text", "Plain text"],
    ["base64", "Base64"],
    ["sha256", "Known SHA-256 digest"],
  ];
  for (const [method, expectedMethod] of canaryCases) {
    await page.locator(`[data-canary-method="${method}"]`).click();
    const panel = page.locator("#canary-evidence");
    try {
      await panel.getByText("Verified exact match").waitFor({ timeout: 7000 });
    } catch (error) {
      const details = await worker.evaluate(async () => {
        const stored = await chrome.storage.local.get("canaryEvidence");
        return {
          canaryEvidence: stored.canaryEvidence || [],
          requests: [...tabRequests.values()].flat().filter((entry) => entry.url.includes("/demo-traffic/canary/")),
        };
      });
      console.error("Canary evidence panel:", await panel.innerText());
      console.error("Stored extension evidence:", JSON.stringify(details));
      throw error;
    }
    const panelText = await panel.innerText();
    assert.match(panelText, /DETECTED/);
    assert.ok(panelText.includes(expectedMethod), `panel identifies ${expectedMethod}`);
    assert.ok(panelText.includes("127.0.0.1"), "panel identifies controlled receiver hostname");
    assert.ok(panelText.includes("POST"), "panel identifies request method");
    assert.ok(panelText.includes("requestBody.raw"), "panel identifies the browser evidence source");

    const evidence = await worker.evaluate(async (targetPath) => {
      const stored = await chrome.storage.local.get("canaryEvidence");
      return (stored.canaryEvidence || []).find((entry) => entry.destinationPath === targetPath);
    }, `/demo-traffic/canary/${method}`);
    assert.ok(evidence, `extension persists ${method} evidence`);
    assert.equal(evidence.status, "DETECTED");
    assert.equal(evidence.method, expectedMethod);
    assert.equal(evidence.verified, true);
    assert.equal(evidence.requestMethod, "POST");
    assert.equal(evidence.destinationHostname, "127.0.0.1");
    assert.equal(evidence.evidenceSource, "requestBody.raw");
    assert.equal(
      Object.keys(evidence).some((key) => /body|rawurl|authorization/i.test(key)),
      false,
      "persisted canary evidence excludes raw bodies and authorization URLs"
    );
    console.log(`PASS real MV3 observation detects and persists the ${method} representation`);
  }

  const canaryEvidence = await worker.evaluate(async () => {
    const stored = await chrome.storage.local.get("canaryEvidence");
    return stored.canaryEvidence || [];
  });
  assert.equal(canaryEvidence.filter((event) => event.status === "DETECTED").length, 3);
  assert.ok(!JSON.stringify(observations).includes("TWINTRACE_CANARY_DEMO_2026"), "general tab observations do not contain the canary marker");
} finally {
  if (context) await context.close();
  if (server) await server.close();
  fs.rmSync(tempDir, { recursive: true, force: true });
}
