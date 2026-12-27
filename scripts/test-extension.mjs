#!/usr/bin/env node
/**
 * Extension smoke test - loads the unpacked MV3 extension in Chromium,
 * verifies the service worker starts, the popup renders with all tabs,
 * and the catalogue classifies scopes correctly.
 *
 *   node scripts/test-extension.mjs
 *
 * Requires: npx playwright install chromium
 */
import { chromium } from "playwright";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const EXTENSION_DIR = path.join(ROOT, "extension");

let failures = 0;
function check(name, condition, detail = "") {
  if (condition) {
    console.log(`  PASS ${name}`);
  } else {
    failures += 1;
    console.log(`  FAIL ${name}${detail ? ` - ${detail}` : ""}`);
  }
}

const context = await chromium.launchPersistentContext("", {
  headless: true,
  channel: "chromium", // full Chromium build - the headless shell cannot run MV3 extensions
  args: [
    `--disable-extensions-except=${EXTENSION_DIR}`,
    `--load-extension=${EXTENSION_DIR}`,
    "--no-sandbox",
  ],
});

try {
  // 1. Service worker is alive.
  let [worker] = context.serviceWorkers();
  if (!worker) {
    worker = await context.waitForEvent("serviceworker", { timeout: 10_000 });
  }
  check("service worker started", Boolean(worker));
  const workerLog = [];
  worker.on("pageerror", (err) => workerLog.push(String(err)));

  // 2. Open the popup page directly.
  const page = await context.newPage();
  await page.goto(`chrome-extension://${worker.url().split("/")[2]}/popup.html`);
  await page.waitForTimeout(500);

  const tabs = await page.$$eval(".tab", (els) => els.map((e) => e.dataset.tab));
  check("popup renders all tabs", ["inspect", "live", "rules", "history", "account"].every((t) => tabs.includes(t)), tabs.join(","));

  // 3. Catalogue is present and classifies gmail.readonly as High.
  const classified = await page.evaluate(() => {
    if (typeof TWINTRACE_SCOPES === "undefined") return null;
    const entry = TWINTRACE_SCOPES.classifyScope("https://www.googleapis.com/auth/gmail.readonly");
    const signin = TWINTRACE_SCOPES.classifyScope("openid");
    return {
      entries: TWINTRACE_SCOPES.SCOPE_CATALOGUE.length,
      gmailSensitivity: entry.sensitivity,
      openidSensitivity: signin.sensitivity,
    };
  });
  check("catalogue loaded in popup", Boolean(classified), "TWINTRACE_SCOPES missing");
  check("gmail.readonly is high sensitivity", classified?.gmailSensitivity === "high", String(classified?.gmailSensitivity));
  check("openid is informational (sign-in is not Gmail access)", classified?.openidSensitivity === "informational", String(classified?.openidSensitivity));
  check("catalogue has 62 scopes", classified?.entries === 62, String(classified?.entries));

  // 4. Render an OAuth URL in the popup and check scope rows appear.
  await page.fill("#url-input", "https://accounts.google.com/o/oauth2/v2/auth?client_id=c.apps.googleusercontent.com&response_type=code&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.readonly%20openid&state=s");
  await page.waitForTimeout(300);
  const scopeRows = await page.$$eval("#result .scope-row", (els) => els.length);
  check("OAuth URL inspection renders scope rows", scopeRows >= 2, String(scopeRows));

  // 5. Login finder: recognize the known sign-in pattern and conservatively
  // flag protocol-relative external return destinations.
  await page.click("#load-signin");
  await page.waitForTimeout(100);
  const knownLoginText = await page.locator("#result").innerText();
  check("login finder recognizes the Zendesk sign-in pattern", knownLoginText.includes("Hosted sign-in route (provider unverified)"), knownLoginText.slice(0, 180));

  await page.fill("#url-input", "https://help.guard.io/auth/v3/signin?return_to=%2F%2Fevil.example%2Fcollect");
  await page.waitForTimeout(100);
  const openRedirectText = await page.locator("#result").innerText();
  check("login finder flags protocol-relative external redirect", openRedirectText.includes("External redirect — review"), openRedirectText.slice(0, 220));

  await page.fill("#url-input", "https://example.test/login?scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.readonly");
  await page.waitForTimeout(100);
  const nonGoogleText = await page.locator("#result").innerText();
  check("non-Google login URL is not mislabeled as Google OAuth", !nonGoogleText.includes("Google OAuth Permissions"), nonGoogleText.slice(0, 180));

  // 6. Protection gate: intercept a synthetic Google consent page and verify
  // that sensitive scopes pause consent interaction in Protection mode.
  await worker.evaluate(async () => {
    await chrome.storage.local.set({
      mode: "protection",
      rules: { blockHighRiskOAuth: true }
    });
  });

  await context.route("https://accounts.google.com/o/oauth2/v2/auth**", (route) =>
    route.fulfill({
      status: 200,
      contentType: "text/html",
      body: "<!doctype html><html><body><main><h1>Mock Google consent</h1><button id='fake-approve' type='button'>Allow</button></main></body></html>"
    })
  );

  const consentPage = await context.newPage();
  await consentPage.goto("https://accounts.google.com/o/oauth2/v2/auth?client_id=synthetic.apps.googleusercontent.com&redirect_uri=https%3A%2F%2Fexample.test%2Fcallback&response_type=code&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.readonly");
  await consentPage.waitForSelector("#twintrace-oauth-gate", { timeout: 5000 });
  const underlyingClickBlocked = await consentPage.evaluate(() => {
    const event = new MouseEvent("click", { bubbles: true, cancelable: true });
    document.querySelector("#fake-approve").dispatchEvent(event);
    return event.defaultPrevented;
  });
  check("Protection mode pauses high-risk Google consent", underlyingClickBlocked, String(underlyingClickBlocked));
  await consentPage.click("#twintrace-oauth-continue-once");
  check("user can explicitly continue once after review", await consentPage.locator("#twintrace-oauth-gate").count() === 0);

  const basicConsentPage = await context.newPage();
  await basicConsentPage.goto("https://accounts.google.com/o/oauth2/v2/auth?client_id=synthetic.apps.googleusercontent.com&response_type=code&scope=openid%20email%20profile");
  await basicConsentPage.waitForSelector("#twintrace-oauth-banner", { timeout: 5000 });
  check("basic identity-only sign-in is not paused", await basicConsentPage.locator("#twintrace-oauth-gate").count() === 0);

  // 7. No uncaught errors in the service worker.
  check("no service worker errors", workerLog.length === 0, workerLog.join(" | "));

  await page.close();
  await consentPage.close();
  await basicConsentPage.close();
} finally {
  await context.close();
}

console.log(failures === 0 ? "\nExtension smoke test: ALL PASS" : `\nExtension smoke test: ${failures} FAILURE(S)`);
process.exit(failures === 0 ? 0 : 1);
