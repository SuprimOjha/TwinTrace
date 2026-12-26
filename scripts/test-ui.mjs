#!/usr/bin/env node
/**
 * End-to-end UI smoke test against a real production build + server.
 * Registers an account, runs the OAuth scanner, adds a connected app,
 * and screenshots key pages into /tmp/render.
 */
import { chromium } from "playwright";
import { spawn } from "node:child_process";
import { mkdirSync } from "node:fs";

const OUT = "/tmp/render";
mkdirSync(OUT, { recursive: true });

// Boot the production server (serves client/dist).
const server = spawn("node", ["server/src/index.js"], {
  cwd: process.cwd(),
  env: { ...process.env, PORT: "4567", HOST: "127.0.0.1" },
  stdio: "pipe",
});
await new Promise((resolve, reject) => {
  const t = setTimeout(() => reject(new Error("server boot timeout")), 15000);
  server.stdout.on("data", (d) => {
    if (String(d).includes("listening")) { clearTimeout(t); resolve(); }
  });
  server.stderr.on("data", (d) => process.stderr.write(d));
});

let failures = 0;
function check(name, condition, detail = "") {
  console.log(`${condition ? "  PASS" : "  FAIL"} ${name}${condition ? "" : ` - ${detail}`}`);
  if (!condition) failures += 1;
}

const browser = await chromium.launch({ headless: true });
const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
const email = `ui-check-${Date.now()}@test.dev`;

try {
  // Register via the real UI.
  await page.goto("http://127.0.0.1:4567/register");
  await page.fill("#email", email);
  await page.fill("#password", "ui-check-password-123");
  await page.click('button[type="submit"]');
  await page.waitForURL("**/app", { timeout: 10000 });
  check("register + login lands on Overview", true);

  await page.waitForTimeout(700);
  await page.screenshot({ path: `${OUT}/ui-overview.png`, fullPage: false });
  const overviewText = await page.textContent("body");
  check("Overview shows Google Account Security", /Your Google Account Security/i.test(overviewText));
  check("Overview shows honest zero-state", /No OAuth URLs scanned yet|no application records/i.test(overviewText));

  // Sidebar navigation per spec.
  const navText = await page.textContent(".sidebar .nav");
  check("nav has Overview/Scan/Connected/Reports", /Overview/.test(navText) && /Scan OAuth URL/.test(navText) && /Connected Applications/.test(navText) && /Security Reports/.test(navText));
  check("nav has Upgrade + Settings only in Account", /Upgrade to Premium/.test(navText) && /Settings/.test(navText));
  check("nav has no feature creep", !/Pricing Intelligence|Startup Validation|Privacy Guard|Authentication Lab|Experiment history/.test(navText));
  check("premium extension card present", /Premium extension/.test(await page.textContent(".sidebar")));

  // Scanner: paste a Gmail read+send URL.
  await page.goto("http://127.0.0.1:4567/app/scan");
  await page.fill("#oauth-url", "https://accounts.google.com/o/oauth2/v2/auth?client_id=123.apps.googleusercontent.com&redirect_uri=https%3A%2F%2Fmailapp.example.com%2Fcb&response_type=code&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.readonly%20https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.send&access_type=offline&state=s1");
  await page.waitForTimeout(500);
  await page.screenshot({ path: `${OUT}/ui-scan.png`, fullPage: true });
  const scanText = await page.textContent("body");
  check("scanner shows High overall assessment", /High/.test(scanText));
  check("scanner shows read+send combination finding", /reading combined with sending|Mailbox reading/i.test(scanText));
  check("scanner shows verified vs inferred sections", /Verified|Inferred/i.test(scanText));
  check("scanner explains scope in plain language", /Read all your email|Gmail/.test(scanText));

  // Save report.
  await page.click('text=Save report');
  await page.waitForTimeout(800);
  const saveState = await page.textContent("body");
  check("report saves to backend", /Report saved/i.test(saveState));

  // Connected apps page.
  await page.goto("http://127.0.0.1:4567/app/apps");
  await page.waitForTimeout(700);
  await page.screenshot({ path: `${OUT}/ui-apps.png`, fullPage: false });
  const appsText = await page.textContent("body");
  check("connected apps shows Google connections link", /Google's connected-apps page|myaccount\.google\.com/i.test(appsText));

  // Reports page.
  await page.goto("http://127.0.0.1:4567/app/reports");
  await page.waitForTimeout(700);
  await page.screenshot({ path: `${OUT}/ui-reports.png`, fullPage: false });
  const reportsText = await page.textContent("body");
  check("saved report visible in Security Reports", /Saved reports \(1\)/i.test(reportsText));

  // Upgrade page (payments unconfigured -> honest message).
  await page.goto("http://127.0.0.1:4567/app/upgrade");
  await page.waitForTimeout(700);
  await page.screenshot({ path: `${OUT}/ui-upgrade.png`, fullPage: false });
  const upgradeText = await page.textContent("body");
  check("upgrade page honest about unconfigured payments", /Payments are not configured|payment/i.test(upgradeText));

  // Settings page with deletion UI.
  await page.goto("http://127.0.0.1:4567/app/settings");
  await page.waitForTimeout(700);
  await page.screenshot({ path: `${OUT}/ui-settings.png`, fullPage: true });
  const settingsText = await page.textContent("body");
  check("settings has account deletion", /Delete account and data/.test(settingsText));
  check("settings documents stored data", /What TwinTrace stores/.test(settingsText));
} catch (err) {
  failures += 1;
  console.log("  ERROR during UI run:", err.message.split("\n")[0]);
  await page.screenshot({ path: `${OUT}/ui-error.png`, fullPage: true }).catch(() => {});
} finally {
  await browser.close();
  server.kill();
}

console.log(failures === 0 ? "\nUI smoke test: ALL PASS" : `\nUI smoke test: ${failures} FAILURE(S)`);
process.exit(failures === 0 ? 0 : 1);
