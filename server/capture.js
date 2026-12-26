import { chromium } from "playwright";

const DEMO_URL = "http://127.0.0.1:5173";
const ALLOWED_APP_ORIGIN = new URL(DEMO_URL).origin;

const FAKE_DESTINATIONS = new Map([
  ["analytics.test", "/collect"],
  ["ads.test", "/event"],
  ["mail.test", "/send"],
  ["sms.test", "/send"]
]);

const FAKE_EMAIL = "alex@example.test";
const FAKE_PHONE = "+9779800000000";

function responseHeaders() {
  return {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "POST, OPTIONS",
    "access-control-allow-headers": "content-type",
    "content-type": "application/json"
  };
}

export async function captureDemoRun(version = "leaky") {
  if (!["leaky", "fixed", "noisy"].includes(version)) {
    throw new Error("Unknown demo version.");
  }

  const browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({
    serviceWorkers: "block"
  });
  const requests = [];

  try {
    await context.route("**/*", async (route) => {
      const request = route.request();
      const requestUrl = new URL(request.url());
      const record = {
        url: request.url(),
        destination: requestUrl.hostname,
        path: requestUrl.pathname,
        method: request.method(),
        resourceType: request.resourceType(),
        body: request.postData(),
        blocked: false
      };

      requests.push(record);

      if (requestUrl.origin === ALLOWED_APP_ORIGIN) {
        await route.continue();
        return;
      }

      const expectedPath = FAKE_DESTINATIONS.get(requestUrl.hostname);
      const isFakeDestination =
        expectedPath === requestUrl.pathname &&
        ["POST", "OPTIONS"].includes(request.method());

      if (isFakeDestination) {
        await route.fulfill({
          status: 200,
          headers: responseHeaders(),
          body: JSON.stringify({ received: true, localDemo: true })
        });
        return;
      }

      record.blocked = true;
      await route.abort("blockedbyclient");
    });

    // Prevent any WebSocket connection, including Vite's development socket.
    context.routeWebSocket("**/*", (socket) => {
      socket.close();
    });

    const page = await context.newPage();
    await page.goto(DEMO_URL, { waitUntil: "domcontentloaded" });

    await page.getByLabel("App version").selectOption(version);
    await page.getByLabel("Email address").fill(FAKE_EMAIL);
    await page.getByLabel("Email address").blur();
    await page.getByLabel("Phone number").fill(FAKE_PHONE);
    await page.getByRole("button", { name: "Submit signup" }).click();

    await page.getByText("Signup requests sent to the demo destinations.").waitFor({
      timeout: 5000
    });

    return {
      version,
      status: "captured",
      requestCount: requests.length,
      requests
    };
  } catch (error) {
    return {
      version,
      status: "error",
      error: error instanceof Error ? error.message : "Unknown capture error",
      requestCount: requests.length,
      requests
    };
  } finally {
    await context.close();
    await browser.close();
  }
}
