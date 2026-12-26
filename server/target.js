import { chromium } from "playwright";

const TARGET_HOST = "kinetictrace.netlify.app";
const TARGET_ORIGIN = `https://${TARGET_HOST}`;
const TARGET_URL = `${TARGET_ORIGIN}/reports`;

function validateTargetUrl(value = TARGET_URL) {
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error("Enter a valid Kinetic Trace URL.");
  }

  if (
    parsed.protocol !== "https:" ||
    parsed.hostname !== TARGET_HOST ||
    parsed.username ||
    parsed.password
  ) {
    throw new Error(`Only https://${TARGET_HOST} is enabled in this MVP.`);
  }

  return parsed;
}

function isSafeRead(requestUrl, method) {
  return requestUrl.origin === TARGET_ORIGIN && ["GET", "HEAD"].includes(method);
}

async function eligibleFields(page) {
  return page.locator("input:not([type]), input[type='text'], input[type='email'], input[type='tel'], input[type='search'], textarea, [contenteditable='true']")
    .evaluateAll((elements) => {
      const counts = new Map();
      return elements.map((element) => {
        const tag = element.tagName.toLowerCase();
        const type = (element.getAttribute("type") || (tag === "textarea" ? "textarea" : "text")).toLowerCase();
        const id = element.id;
        const name = element.getAttribute("name");
        const placeholder = element.getAttribute("placeholder");
        const ariaLabel = element.getAttribute("aria-label");
        const label = element.labels?.[0]?.innerText?.trim() || ariaLabel || placeholder || name || id || tag;
        let selector;

        if (id) {
          selector = `#${CSS.escape(id)}`;
        } else if (name) {
          selector = `${tag}[name="${CSS.escape(name)}"]`;
        } else {
          const count = (counts.get(tag) || 0) + 1;
          counts.set(tag, count);
          selector = `${tag}:nth-of-type(${count})`;
        }

        return {
          selector,
          label: String(label).slice(0, 120),
          tag,
          type,
          placeholder: placeholder || "",
          name: name || "",
          disabled: Boolean(element.disabled),
          readOnly: Boolean(element.readOnly)
        };
      }).filter((field) => !field.disabled && !field.readOnly);
    });
}

async function openTarget(browser, url, requests, onReady) {
  const context = await browser.newContext({
    serviceWorkers: "block",
    acceptDownloads: false
  });
  let captureEnabled = false;

  await context.route("**/*", async (route) => {
    const request = route.request();
    let parsed;
    try {
      parsed = new URL(request.url());
    } catch {
      await route.abort("blockedbyclient");
      return;
    }

    const method = request.method();
    const allowed = isSafeRead(parsed, method);
    if (requests && captureEnabled) {
      requests.push({
        url: request.url(),
        destination: parsed.hostname,
        path: parsed.pathname,
        method,
        resourceType: request.resourceType(),
        body: request.postData(),
        blocked: !allowed
      });
    }

    if (allowed) {
      await route.continue();
    } else {
      await route.abort("blockedbyclient");
    }
  });

  context.routeWebSocket("**/*", (socket) => socket.close());

  const page = await context.newPage();
  await page.goto(url, { waitUntil: "domcontentloaded", timeout: 20000 });
  if (onReady) await onReady(page);
  return {
    context,
    page,
    startCapture() {
      captureEnabled = true;
    }
  };
}

export async function inspectKineticTrace(url = TARGET_URL) {
  const parsed = validateTargetUrl(url);
  const browser = await chromium.launch({ headless: true });
  let context;

  try {
    const opened = await openTarget(browser, parsed.toString(), null);
    context = opened.context;
    const fields = await eligibleFields(opened.page);
    return {
      status: "inspected",
      target: parsed.toString(),
      safety: "Read-only inspection. Non-GET requests and off-domain requests are blocked.",
      fields
    };
  } finally {
    if (context) await context.close();
    await browser.close();
  }
}

async function captureDescriptionRun(url, selector, value, runName) {
  const requests = [];
  const browser = await chromium.launch({ headless: true });
  let context;

  try {
    const opened = await openTarget(browser, url, requests);
    context = opened.context;
    const page = opened.page;

    const fields = await eligibleFields(page);
    const selected = fields.find((field) => field.selector === selector);
    if (!selected) {
      throw new Error("Selected field was not found among the page's eligible text fields.");
    }

    const locator = page.locator(selector);
    if (await locator.count() !== 1) {
      throw new Error("Selected field must match exactly one element.");
    }

    opened.startCapture();
    await locator.fill(value, { timeout: 8000 });
    await locator.dispatchEvent("input");
    await locator.dispatchEvent("change");
    await locator.evaluate((element) => element.blur());
    await page.waitForTimeout(1200);

    return {
      name: runName,
      status: "captured",
      field: selected.label,
      requestCount: requests.length,
      requests
    };
  } catch (error) {
    return {
      name: runName,
      status: "error",
      error: error instanceof Error ? error.message : "Target capture failed.",
      requestCount: requests.length,
      requests
    };
  } finally {
    if (context) await context.close();
    await browser.close();
  }
}

function requestObservations(run) {
  const result = new Map();
  for (const request of run.requests || []) {
    const key = [request.method, request.url, request.resourceType].join("|");
    const value = JSON.stringify({
      body: request.body,
      blocked: request.blocked
    });
    result.set(key, {
      destination: request.destination,
      path: request.path,
      method: request.method,
      url: request.url,
      value,
      blocked: request.blocked
    });
  }
  return result;
}

function same(left, right) {
  return left === right;
}

export async function compareKineticTraceField({
  url = TARGET_URL,
  selector,
  fieldLabel = "selected field",
  authorized = false
}) {
  if (authorized !== true) {
    throw new Error("Confirm that you own or are authorized to test this website.");
  }
  if (typeof selector !== "string" || selector.length < 1 || selector.length > 300) {
    throw new Error("Select one field from the inspection results.");
  }

  const parsed = validateTargetUrl(url);
  const values = [
    ["A1", "TwinTrace synthetic baseline description alpha."],
    ["A2", "TwinTrace synthetic baseline description alpha."],
    ["B", "TwinTrace synthetic alternative description bravo."],
    ["C", "TwinTrace synthetic alternative description charlie."]
  ];

  const runs = {};
  for (const [name, value] of values) {
    runs[name] = await captureDescriptionRun(parsed.toString(), selector, value, name);
    if (runs[name].status !== "captured") {
      return {
        status: "CANNOT DECIDE",
        reason: `Run ${name} failed: ${runs[name].error}`,
        field: fieldLabel,
        runs
      };
    }
  }

  const maps = Object.fromEntries(
    Object.entries(runs).map(([name, run]) => [name, requestObservations(run)])
  );
  const keys = new Set(Object.values(maps).flatMap((map) => [...map.keys()]));
  const findings = [];

  for (const key of keys) {
    const a1 = maps.A1.get(key)?.value ?? "__MISSING__";
    const a2 = maps.A2.get(key)?.value ?? "__MISSING__";
    const b = maps.B.get(key)?.value ?? "__MISSING__";
    const c = maps.C.get(key)?.value ?? "__MISSING__";
    const source = maps.A1.get(key) || maps.A2.get(key) || maps.B.get(key) || maps.C.get(key);

    let influence = null;
    if (!same(a1, a2)) influence = "UNEXPLAINED";
    else if (!same(a1, b) || !same(a1, c)) influence = "DESCRIPTION";

    if (influence) {
      findings.push({
        destination: source.destination,
        url: source.url,
        path: source.path,
        method: source.method,
        influence,
        blocked: source.blocked,
        note: source.blocked
          ? "Request was captured and blocked before reaching the destination."
          : "Same-origin read request was observed."
      });
    }
  }

  const changed = findings.filter((item) => item.influence === "DESCRIPTION");
  const unexplained = findings.some((item) => item.influence === "UNEXPLAINED");
  const hasPostFillTraffic = Object.values(runs).some((run) =>
    run.requests.some((request) => request.method !== "GET" && request.method !== "HEAD")
  );

  let status = "PASS";
  let reason = "No description-dependent request was observed in these controlled runs.";
  if (unexplained) {
    status = "CANNOT DECIDE";
    reason = "Repeated baseline runs differed; results need investigation.";
  } else if (changed.length > 0) {
    status = "REVIEW";
    reason = "Changing the selected description changed one or more captured requests. This indicates a dependency, not proof of misuse.";
  } else if (!hasPostFillTraffic) {
    status = "CANNOT DECIDE";
    reason = "No non-read request activity was observed after filling the field; the application may send data only after an action that this dry-run deliberately does not perform.";
  }

  return {
    status,
    reason,
    target: parsed.toString(),
    field: fieldLabel,
    experiment: "Four isolated sessions; synthetic values only; no form submission.",
    safety: "Only same-origin GET/HEAD requests were allowed. All writes and off-domain requests were blocked.",
    findings,
    runs
  };
}
