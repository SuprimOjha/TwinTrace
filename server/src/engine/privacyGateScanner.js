import { chromium } from "playwright";
import { evaluatePrivacyGuard } from "./privacyGuard.js";

/**
 * Controlled Playwright Scanner for Privacy Gate.
 *
 * IMPORTANT: This is SEPARATE from real browser-wide extension protection.
 * It runs inside an isolated, short-lived Chromium context with synthetic inputs only.
 *
 * Safety rules:
 *  - Permits TwinTrace's own /fixture/* pages on the configured loopback origin
 *    plus any explicit origins listed in `PRIVACY_GATE_ALLOWLIST` (comma-separated).
 *  - Rejects arbitrary private/internal/cloud-metadata URLs (SSRF prevention).
 *  - For unsupported external URLs, does NOT fabricate a scan or silently return ALLOW;
 *    instead returns `scanCompleted: false` which Privacy Guard evaluates honestly as WARN.
 *  - Intercepts and fulfills/blocks all outbound non-fixture requests during inspection
 *    so synthetic data never leaves the machine.
 */

const LAUNCH_ARGS = [
  "--no-sandbox",
  "--disable-dev-shm-usage",
  "--disable-background-networking",
  "--disable-default-apps",
  "--disable-extensions",
  "--disable-sync",
  "--disable-translate",
  "--no-first-run",
  "--no-default-browser-check",
  "--mute-audio"
];

function isSupportedTarget(rawUrl, fixtureOrigin, allowlist = []) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { supported: false, reason: "Invalid URL format." };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { supported: false, reason: `Unsupported protocol: ${parsed.protocol}` };
  }

  // Allow TwinTrace controlled fixtures on loopback
  if (fixtureOrigin) {
    try {
      const fx = new URL(fixtureOrigin);
      const sameFixtureHost =
        parsed.port === fx.port &&
        (parsed.hostname === fx.hostname ||
          (["localhost", "127.0.0.1"].includes(parsed.hostname) &&
            ["localhost", "127.0.0.1"].includes(fx.hostname)));
      if (sameFixtureHost && parsed.pathname.startsWith("/fixture")) {
        return { supported: true, reason: "TwinTrace controlled fixture page", origin: parsed.origin };
      }
    } catch {
      /* ignore invalid fixtureOrigin */
    }
  }

  // Allow explicitly configured allowlist origins
  const allowed = allowlist
    .map((s) => s.trim())
    .filter(Boolean);
  if (allowed.includes(parsed.origin)) {
    return { supported: true, reason: "Explicitly allowlisted origin", origin: parsed.origin };
  }

  // Block SSRF / internal addresses
  const host = parsed.hostname.toLowerCase();
  const isPrivate =
    host === "localhost" ||
    host === "127.0.0.1" ||
    host === "::1" ||
    host === "169.254.169.254" ||
    host.startsWith("10.") ||
    host.startsWith("192.168.") ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host);

  if (isPrivate) {
    return {
      supported: false,
      reason: "Arbitrary internal or loopback URLs are blocked for safety. Use a built-in /fixture/* URL or TwinTrace Browser Extension."
    };
  }

  return {
    supported: false,
    reason:
      "External live websites are not crawled by the controlled server runner. Use the TwinTrace Browser Extension for real-time checks on live websites, or inspect a supported /fixture/* scenario."
  };
}

export async function runControlledPrivacyGateScan({
  targetUrl,
  fixtureOrigin,
  mode = "warning",
  rules = {},
  disclosedServices = [],
  allowlist = [],
  timeoutMs = 15000
}) {
  const support = isSupportedTarget(targetUrl, fixtureOrigin, allowlist);
  if (!support.supported) {
    return evaluatePrivacyGuard({
      targetUrl,
      requests: [],
      formFields: [],
      disclosedServices,
      mode,
      rules,
      analysisSource: "controlled_playwright",
      scanCompleted: false,
      scanLimitations: [
        support.reason,
        "No automatic approval granted: unverified websites default to WARN (Review required)."
      ]
    });
  }

  const capturedRequests = [];
  let formFields = [];
  let browser;
  const scanLimitations = [
    `Controlled scan executed inside isolated headless Chromium against ${support.reason}.`,
    "Synthetic test inputs were used; no real personal data or passwords were submitted.",
    "Outbound third-party requests were intercepted locally and never reached external servers."
  ];

  try {
    browser = await chromium.launch({ headless: true, args: LAUNCH_ARGS });
    const context = await browser.newContext({
      serviceWorkers: "block",
      viewport: { width: 1280, height: 720 }
    });
    const page = await context.newPage();

    const targetOrigin = new URL(targetUrl).origin;
    await context.route("**/*", async (route) => {
      const req = route.request();
      const url = req.url();
      let reqOrigin = "";
      try {
        reqOrigin = new URL(url).origin;
      } catch {
        reqOrigin = "";
      }

      const rawBody = req.postData() || "";
      capturedRequests.push({
        url,
        method: req.method(),
        body: rawBody,
        headers: req.headers(),
        resourceType: req.resourceType()
      });

      if (reqOrigin === targetOrigin || url.startsWith("data:") || url.startsWith("about:")) {
        await route.continue();
      } else {
        // Fulfill locally with empty 204 so page scripts observe the request without leaving the VM
        await route.fulfill({ status: 204, contentType: "text/plain", body: "" });
      }
    });

    await page.goto(targetUrl, { waitUntil: "networkidle", timeout: timeoutMs });

    // Extract form fields (names/types/actions only — never reading prefilled user secrets)
    formFields = await page.evaluate(() => {
      const inputs = [...document.querySelectorAll("input, select, textarea")];
      return inputs
        .filter((el) => el.name || el.type === "password" || el.type === "email")
        .map((el) => {
          const form = el.closest("form");
          return {
            name: el.name || el.id || el.type || "field",
            type: el.type || el.tagName.toLowerCase(),
            action: form ? form.getAttribute("action") || window.location.href : window.location.href
          };
        });
    });

    // If a synthetic form exists, fill synthetic values and submit to observe runtime requests
    const hasEmail = await page.$('input[type="email"], input[name*="email" i]');
    const hasPassword = await page.$('input[type="password"]');
    const hasCard = await page.$('input[name*="card" i]');
    const submitBtn = await page.$('button[type="submit"], input[type="submit"]');

    if (hasEmail) await hasEmail.fill("synthetic.user@example.test");
    if (hasPassword) await hasPassword.fill("SyntheticTest!9");
    if (hasCard) await hasCard.fill("4111111111111111");

    if (submitBtn && (hasEmail || hasPassword)) {
      await submitBtn.click();
      await page.waitForTimeout(800);
    }

    await context.close();
  } catch (err) {
    return evaluatePrivacyGuard({
      targetUrl,
      requests: capturedRequests,
      formFields,
      disclosedServices,
      mode,
      rules,
      analysisSource: "controlled_playwright",
      scanCompleted: false,
      scanLimitations: [
        `Controlled browser scan encountered an error: ${err.message}`,
        ...scanLimitations
      ]
    });
  } finally {
    if (browser) {
      await browser.close().catch(() => {});
    }
  }

  return evaluatePrivacyGuard({
    targetUrl,
    requests: capturedRequests,
    formFields,
    disclosedServices,
    mode,
    rules,
    analysisSource: "controlled_playwright",
    scanCompleted: true,
    scanLimitations
  });
}
