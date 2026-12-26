import { chromium } from "playwright";

const DEMO_URL = "http://127.0.0.1:5173";
const ALLOWED_APP_ORIGIN = new URL(DEMO_URL).origin;

const FAKE_DESTINATIONS = new Map([
  ["analytics.test", "/collect"],
  ["ads.test", "/event"],
  ["mail.test", "/send"],
  ["sms.test", "/send"]
]);

const DEFAULT_INPUTS = {
  email: "alex@example.test",
  phone: "+9779800000000"
};

function responseHeaders() {
  return {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "POST, OPTIONS",
    "access-control-allow-headers": "content-type",
    "content-type": "application/json"
  };
}

export async function captureDemoRun(version = "leaky", inputs = DEFAULT_INPUTS) {
  if (!["leaky", "fixed", "noisy"].includes(version)) {
    throw new Error("Unknown demo version.");
  }

  const browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ serviceWorkers: "block" });
  const requests = [];

  try {
    await context.addInitScript(() => {
      const fixedTime = 1798261200000;
      const NativeDate = Date;
      class FixedDate extends NativeDate {
        constructor(...args) {
          super(...(args.length ? args : [fixedTime]));
        }
        static now() {
          return fixedTime;
        }
      }
      Object.setPrototypeOf(FixedDate, NativeDate);
      window.Date = FixedDate;
      Math.random = () => 0.5;
    });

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

    context.routeWebSocket("**/*", (socket) => socket.close());

    const page = await context.newPage();
    await page.goto(DEMO_URL, { waitUntil: "domcontentloaded" });
    await page.getByLabel("App version").selectOption(version);
    await page.getByLabel("Email address").fill(inputs.email);
    await page.getByLabel("Email address").blur();
    await page.getByLabel("Phone number").fill(inputs.phone);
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
