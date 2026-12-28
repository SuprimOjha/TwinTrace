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
import { createServer } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const EXTENSION_DIR = path.join(ROOT, "extension");

let failures = 0;
let demoServer;
let demoPort;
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
  demoServer = createServer((request, response) => {
    const pathName = new URL(request.url, "http://localhost").pathname;
    if (pathName === "/login") {
      response.writeHead(200, { "content-type": "text/html" });
      response.end(`<!doctype html><form action="http://127.0.0.2:${demoPort}/submit" method="post" novalidate><input name="email" type="email"><input name="password" type="password"><button id="submit">Sign in</button></form>`);
      return;
    }
    response.writeHead(pathName === "/pixel" ? 204 : 200, {
      "access-control-allow-origin": "*",
      "content-type": "text/html"
    });
    response.end(pathName === "/pixel" ? undefined : "<!doctype html><p>Controlled local test endpoint</p>");
  });
  await new Promise((resolve) => demoServer.listen(0, "0.0.0.0", resolve));
  demoPort = demoServer.address().port;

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

  // 7. Login Safety verdicts and evidence deduplication.
  const reportChecks = await worker.evaluate(() => {
    const base = {
      kind: "unknown_login",
      host: "login-unknown.test",
      https: true,
      trusted: false,
      hasPassword: true,
      actionHost: "login-unknown.test",
      actionHttps: true,
      monitorReady: true,
      evidence: []
    };
    const unsafe = TwinTraceAuthReport.classify(base);
    const inconclusive = TwinTraceAuthReport.classify({ ...base, trusted: true, monitorReady: false });
    const safer = TwinTraceAuthReport.classify({ ...base, kind: "oauth_return", hasPassword: false });
    const context = { tabId: 7, kind: "unknown_login", host: base.host, createdAt: 1, updatedAt: 2 };
    const evidence = { eventId: "dedupe-1", type: "ready", timestamp: 2 };
    const once = TwinTraceAuthReport.mergeReport([], context, evidence)[0];
    const twice = TwinTraceAuthReport.mergeReport([once], { ...once, updatedAt: 3 }, evidence)[0];
    const partialForm = TwinTraceAuthReport.mergeReport([], context, {
      eventId: "form-1", type: "login_form_detected", fieldKinds: ["email"]
    })[0];
    const completeForm = TwinTraceAuthReport.mergeReport([partialForm], { ...partialForm, updatedAt: 4 }, {
      eventId: "form-1", type: "login_form_detected", fieldKinds: ["email", "password"]
    })[0];
    return {
      unsafe: unsafe.verdict,
      inconclusive: inconclusive.verdict,
      safer: safer.verdict,
      duplicateCount: twice.evidence.length,
      mergedFieldKinds: completeForm.evidence[0].fieldKinds
    };
  });
  check("untrusted password form is not labeled safe", reportChecks.unsafe === "UNSAFE", reportChecks.unsafe);
  check("a trusted site without confirmed monitoring is inconclusive", reportChecks.inconclusive === "INCONCLUSIVE", reportChecks.inconclusive);
  check("no-signal oauth return uses explicit safer wording", reportChecks.safer === "SAFER", reportChecks.safer);
  check("duplicate activity event is stored once", reportChecks.duplicateCount === 1, String(reportChecks.duplicateCount));
  check("duplicate form discovery can enrich partial field metadata", reportChecks.mergedFieldKinds.includes("password"), JSON.stringify(reportChecks.mergedFieldKinds));

  // 8. Exercise the actual content script and page-monitor hooks on controlled origins.
  await worker.evaluate(async () => {
    await chrome.storage.local.set({
      mode: "warning",
      rules: { ...TwinTraceClassifier.DEFAULT_RULES, trustedDomains: [] },
      authReports: [],
      oauthFollowups: []
    });
  });
  const reportPage = await context.newPage();
  const loginHost = `127.0.0.1:${demoPort}`;
  const collectorHost = `127.0.0.2:${demoPort}`;
  await reportPage.goto(`http://${loginHost}/login`);
  const readReports = () => worker.evaluate(async () => (await chrome.storage.local.get("authReports")).authReports || []);
  let loginReport;
  for (let attempt = 0; attempt < 30; attempt += 1) {
    loginReport = (await readReports()).find((report) => report.host === "127.0.0.1");
    if (loginReport?.monitorReady && loginReport?.hasPassword) break;
    await reportPage.waitForTimeout(100);
  }
  check("unknown localhost login creates a local safety report", loginReport?.kind === "unknown_login", loginReport?.kind || "missing");
  check("main-world monitor readiness is confirmed", loginReport?.monitorReady === true, String(loginReport?.monitorReady));
  check("unknown password form is reported UNSAFE", loginReport?.verdict === "UNSAFE", loginReport?.verdict || "missing");
  await reportPage.click("#submit");
  await reportPage.waitForSelector("#twintrace-gate-overlay");
  await reportPage.click("#twintrace-gate-overlay button");
  await reportPage.evaluate(() => document.querySelector('input[name="password"]').dispatchEvent(new Event("input", { bubbles: true })));
  await reportPage.evaluate((host) => fetch(`http://${host}/pixel?password=`).catch(() => null), collectorHost);
  await reportPage.evaluate(() => localStorage.setItem("access_token", "synthetic-value-must-not-be-recorded"));
  await reportPage.waitForTimeout(300);
  loginReport = (await readReports()).find((report) => report.host === "127.0.0.1");
  check("isolated form submission evidence records field kinds only", loginReport?.evidence.some((item) =>
    item.type === "form_submit_attempt" && item.fieldKinds.includes("password") &&
    item.destinationHost === "127.0.0.2" && !("value" in item)
  ), JSON.stringify(loginReport?.evidence || []));
  check("browser-observed request metadata is kept distinct", loginReport?.evidence.some((item) =>
    item.type === "web_request" && item.source === "browser_webRequest" && item.destinationHost === "127.0.0.2"
  ), JSON.stringify(loginReport?.evidence || []));
  check("client fetch hook reports destination/method without payload", loginReport?.evidence.some((item) =>
    item.type === "network" && item.source === "page_main_world_hook_unverified" &&
    item.destinationHost === "127.0.0.2" && item.kind === "fetch"
  ), JSON.stringify(loginReport?.evidence || []));
  check("storage evidence keeps operation/key category without its value", loginReport?.evidence.some((item) =>
    item.type === "storage_activity" && item.area === "localStorage" &&
    item.operation === "setItem" && item.keyClass === "sensitive-key-name" && !("value" in item)
  ) && !JSON.stringify(loginReport).includes("synthetic-value-must-not-be-recorded"));
  check("credential-field interaction reports type without content", loginReport?.evidence.some((item) =>
    item.type === "credential_field_interaction" && item.fieldKinds.includes("password") && !("value" in item)
  ));
  await page.evaluate((report) => renderLiveTab([], [], [report]), loginReport);
  const renderedLoginReport = await page.locator("#live-list").innerText();
  check("Live Tab renders the persisted report's verdict and observed destination",
    renderedLoginReport.includes("UNSAFE") && renderedLoginReport.includes("127.0.0.2") &&
    renderedLoginReport.includes("MV3 browser request observation"),
    renderedLoginReport.slice(-500));

  await worker.evaluate(async () => {
    await chrome.storage.local.set({
      rules: { ...TwinTraceClassifier.DEFAULT_RULES, trustedDomains: ["trusted-login.test"] },
      authReports: []
    });
  });
  await context.route("https://trusted-login.test/**", (route) => route.fulfill({
    status: 200,
    contentType: "text/html",
    body: "<!doctype html><form><input type='password' name='password'><button>Sign in</button></form>"
  }));
  const trustedPage = await context.newPage();
  await trustedPage.goto("https://trusted-login.test/login");
  await trustedPage.waitForTimeout(300);
  const trustedReports = await readReports();
  check("Trusted-list login does not create an untrusted-login warning", !trustedReports.some((report) => report.host === "trusted-login.test"));

  // 9. Correlate a controlled Google OAuth client to its redirect host without storing callback values.
  await worker.evaluate(async () => {
    await chrome.storage.local.set({
      mode: "warning",
      rules: { ...TwinTraceClassifier.DEFAULT_RULES, trustedDomains: [] },
      authReports: [],
      oauthFollowups: []
    });
  });
  const oauthPage = await context.newPage();
  const oauthRedirectUri = `http://127.0.0.1:${demoPort}/callback`;
  await oauthPage.goto(`https://accounts.google.com/o/oauth2/v2/auth?client_id=synthetic-login.apps.googleusercontent.com&redirect_uri=${encodeURIComponent(oauthRedirectUri)}&response_type=code&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.readonly`);
  await oauthPage.waitForTimeout(300);
  await oauthPage.goto(oauthRedirectUri);
  let oauthReport;
  for (let attempt = 0; attempt < 30; attempt += 1) {
    oauthReport = (await readReports()).find((report) => report.kind === "oauth_return" && report.clientId === "synthetic-login.apps.googleusercontent.com");
    if (oauthReport?.monitorReady) break;
    await oauthPage.waitForTimeout(100);
  }
  check("OAuth redirect is correlated by tab and localhost destination", oauthReport?.redirectHost === "127.0.0.1", oauthReport?.redirectHost || "missing");
  check("Google scope appears as capability, not claimed behavior", oauthReport?.scopes.some((scope) => scope.id.includes("gmail.readonly")) && oauthReport?.verdict === "UNSAFE", JSON.stringify(oauthReport?.scopes || []));
  check("OAuth report stores no callback URL or authorization code", !JSON.stringify(oauthReport || {}).includes("code="), JSON.stringify(oauthReport || {}));
  await oauthPage.evaluate((host) => fetch(`http://${host}/pixel?token=`).catch(() => null), collectorHost);
  for (let attempt = 0; attempt < 30; attempt += 1) {
    oauthReport = (await readReports()).find((report) => report.kind === "oauth_return");
    if (oauthReport?.evidence.some((item) => item.type === "web_request" && item.destinationHost === "127.0.0.2")) break;
    await oauthPage.waitForTimeout(100);
  }
  check("post-OAuth localhost activity is added to the same report",
    oauthReport?.evidence.some((item) => item.type === "web_request" && item.source === "browser_webRequest" &&
      item.destinationHost === "127.0.0.2" && item.categories.includes("Authentication")),
    JSON.stringify(oauthReport?.evidence || []));

  // 10. No uncaught errors in the service worker.
  check("no service worker errors", workerLog.length === 0, workerLog.join(" | "));

  await page.close();
  await consentPage.close();
  await basicConsentPage.close();
  await reportPage.close();
  await trustedPage.close();
  await oauthPage.close();
} finally {
  await context.close();
  if (demoServer) await new Promise((resolve, reject) => demoServer.close((error) => error ? reject(error) : resolve()));
}

console.log(failures === 0 ? "\nExtension smoke test: ALL PASS" : `\nExtension smoke test: ${failures} FAILURE(S)`);
process.exit(failures === 0 ? 0 : 1);
