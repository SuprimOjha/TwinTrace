(() => {
  const RECEIVER_HOST = "127.0.0.1";
  const CANARY = "TWINTRACE_CANARY_DEMO_2026";
  const log = [];
  const rows = document.getElementById("activity-rows");
  const count = document.getElementById("activity-count");
  const canaryEvidencePanel = document.getElementById("canary-evidence");
  const pendingEvidence = new Map();
  const scenarioInfo = {
    "first-party": { label: "First-party local asset", expected: "GREEN · ALLOW", tone: "green" },
    essential: { label: "Essential mock resource", expected: "YELLOW · unknown third party", tone: "yellow" },
    analytics: { label: "Tracking simulation", expected: "YELLOW · unknown third party", tone: "yellow" },
    canary: { label: "Canary payload", expected: "YELLOW · unknown third party", tone: "yellow" },
    idle: { label: "Idle tracking simulation", expected: "YELLOW · unknown third party", tone: "yellow" },
  };

  function receiverUrl(path) {
    const url = new URL(window.location.href);
    url.hostname = RECEIVER_HOST;
    url.pathname = `/demo-traffic/${path}`;
    url.search = "";
    return url;
  }

  function appendLog({ scenario, pageObservation, detail = "", extensionVerdict = null }) {
    const info = scenarioInfo[scenario];
    log.unshift({
      time: new Date().toLocaleTimeString(),
      scenario: info.label,
      expected: info.expected,
      tone: info.tone,
      pageObservation,
      detail,
      extensionVerdict,
    });
    renderLog();
  }

  function textCell(text, extra = "") {
    const cell = document.createElement("td");
    cell.textContent = text;
    if (extra) {
      const note = document.createElement("small");
      note.textContent = extra;
      cell.appendChild(note);
    }
    return cell;
  }

  function renderLog() {
    count.textContent = `${log.length} EVENT${log.length === 1 ? "" : "S"}`;
    rows.replaceChildren();
    if (!log.length) {
      const row = document.createElement("tr");
      row.className = "empty-row";
      const cell = document.createElement("td");
      cell.colSpan = 5;
      cell.textContent = "No tests run yet. Start a scenario above or check the automatic first-party resource request.";
      row.appendChild(cell);
      rows.appendChild(row);
      return;
    }
    for (const entry of log) {
      const row = document.createElement("tr");
      row.appendChild(textCell(entry.time));
      row.appendChild(textCell(entry.scenario));
      const expected = document.createElement("td");
      const tag = document.createElement("span");
      tag.className = `result-tag ${entry.tone === "green" ? "result-green" : "result-yellow"}`;
      tag.textContent = entry.tone === "green" ? "GREEN" : "YELLOW*";
      expected.appendChild(tag);
      expected.appendChild(document.createElement("small")).textContent = entry.expected;
      row.appendChild(expected);
      row.appendChild(textCell(entry.pageObservation, entry.detail));
      row.appendChild(textCell(
        entry.extensionVerdict || "Check popup → Live Tab",
        entry.extensionVerdict ? "Status returned from the extension's saved browser observation." : "This page does not read the extension verdict."
      ));
      rows.appendChild(row);
    }
  }

  function displayCanaryEvidence(evidence, requestedMethod, explanation) {
    canaryEvidencePanel.replaceChildren();
    const card = document.createElement("div");
    card.className = "evidence-card";
    const heading = document.createElement("h3");
    heading.textContent = "Browser-observed evidence";
    card.appendChild(heading);

    const status = evidence?.status || "INCONCLUSIVE";
    const badge = document.createElement("span");
    badge.className = `evidence-status evidence-${status.toLowerCase().replace(" ", "-")}`;
    badge.textContent = status;
    card.appendChild(badge);

    const fields = [
      ["Detection method", evidence?.method || (requestedMethod ? `Expected: ${requestedMethod}` : "Unavailable")],
      ["Canary marker", evidence?.markerId || CANARY],
      ["Event ID", evidence?.eventId || "Unavailable"],
      ["Destination hostname", evidence?.destinationHostname || "Unavailable"],
      ["Request path", evidence?.destinationPath || "Unavailable"],
      ["Request method", evidence?.requestMethod || "Unavailable"],
      ["Timestamp", evidence?.timestamp || "Unavailable"],
      ["Evidence source", evidence?.evidenceSource || "No extension evidence received"],
      ["Matching value", evidence?.matchingValue || "None observed"],
      ["Verification", evidence?.verified === true ? "Verified exact match" : evidence?.verified === false && status === "NOT DETECTED" ? "Body observable; no exact match" : "Inconclusive"],
    ];
    const list = document.createElement("dl");
    list.className = "evidence-fields";
    for (const [label, value] of fields) {
      const wrapper = document.createElement("div");
      const term = document.createElement("dt");
      term.textContent = label;
      const description = document.createElement("dd");
      description.textContent = value;
      wrapper.append(term, description);
      list.appendChild(wrapper);
    }
    card.appendChild(list);

    const detail = document.createElement("p");
    detail.className = "evidence-explanation";
    detail.textContent = evidence
      ? [evidence.detectionExplanation, evidence.inconclusiveReason].filter(Boolean).join(" ")
      : explanation || "The extension did not return a browser-observed record. This is not evidence that the request was safe.";
    card.appendChild(detail);
    canaryEvidencePanel.appendChild(card);
  }

  function waitForCanaryEvidence(eventId) {
    return new Promise((resolve) => {
      let finished = false;
      const finish = (evidence) => {
        if (finished) return;
        finished = true;
        clearInterval(poll);
        clearTimeout(timeout);
        pendingEvidence.delete(eventId);
        resolve(evidence);
      };
      pendingEvidence.set(eventId, finish);
      const poll = setInterval(() => {
        window.postMessage({
          source: "twintrace-demo-page",
          type: "GET_CANARY_EVIDENCE",
          eventId,
        }, window.location.origin);
      }, 100);
      const timeout = setTimeout(() => finish(null), 3500);
      window.postMessage({
        source: "twintrace-demo-page",
        type: "GET_CANARY_EVIDENCE",
        eventId,
      }, window.location.origin);
    });
  }

  window.addEventListener("message", (event) => {
    const message = event.data;
    if (
      event.source !== window ||
      event.origin !== window.location.origin ||
      message?.source !== "twintrace-extension" ||
      message?.type !== "CANARY_EVIDENCE" ||
      typeof message.eventId !== "string"
    ) return;
    const finish = pendingEvidence.get(message.eventId);
    if (finish && message.evidence) finish(message.evidence);
  });

  async function runCanaryMethod(method, button) {
    button.disabled = true;
    const eventId = crypto.randomUUID();
    const requestedMethod = {
      "plain-text": "Plain text",
      base64: "Base64",
      sha256: "Known SHA-256 digest",
    }[method];
    displayCanaryEvidence(null, requestedMethod, "Waiting for the local receiver and extension observer. No evidence is inferred from the receiver acknowledgement.");
    const evidencePromise = waitForCanaryEvidence(eventId);
    document.querySelectorAll("[data-canary-method]").forEach((control) => {
      control.disabled = true;
    });
    try {
      let payload = CANARY;
      if (method === "base64") payload = btoa(CANARY);
      if (method === "sha256") {
        const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(CANARY));
        payload = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
      }
      const url = receiverUrl(`canary/${method}`);
      url.searchParams.set("demo_event_id", eventId);
      const response = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "text/plain;charset=UTF-8" },
        body: payload,
        cache: "no-store",
      });
      const result = await response.json();
      if (!response.ok || !result.ok) throw new Error(result.error || "The local receiver rejected the canary test.");
      const evidence = await evidencePromise;
      displayCanaryEvidence(
        evidence,
        requestedMethod,
        evidence ? "" : "The controlled receiver acknowledged the payload, but no extension evidence arrived within 3.5 seconds. Check that the unpacked extension is enabled and reload this page."
      );
      appendLog({
        scenario: "canary",
        pageObservation: "Controlled receiver acknowledged the synthetic request.",
        detail: `Expected ${requestedMethod} match; receiver acknowledgement is not extension evidence.`,
        extensionVerdict: evidence?.status || "INCONCLUSIVE",
      });
    } catch (error) {
      const evidence = await evidencePromise;
      displayCanaryEvidence(
        evidence,
        requestedMethod,
        `Local canary request failed: ${error.message}. No detection result is inferred.`
      );
      appendLog({ scenario: "canary", pageObservation: "Canary request failed.", detail: error.message, extensionVerdict: "INCONCLUSIVE" });
    } finally {
      document.querySelectorAll("[data-canary-method]").forEach((control) => {
        control.disabled = false;
      });
    }
  }

  async function runScenario(name) {
    const button = document.querySelector(`[data-run="${name}"]`);
    if (!button) return;
    button.disabled = true;
    try {
      if (name === "first-party") {
        const response = await fetch("/extension-demo/assets/first-party.txt", { cache: "no-store" });
        if (!response.ok) throw new Error(`Local asset returned HTTP ${response.status}.`);
        await response.text();
        appendLog({ scenario: name, pageObservation: "Local asset loaded successfully.", detail: "First-party request; no payload data." });
      } else if (name === "essential") {
        const url = receiverUrl("auth-cdn");
        url.searchParams.set("resource", "mock-auth-branding");
        const response = await fetch(url, { cache: "no-store" });
        const result = await response.json();
        if (!response.ok || !result.ok) throw new Error("The local resource receiver did not acknowledge the request.");
        appendLog({ scenario: name, pageObservation: "Controlled mock resource acknowledged.", detail: "Received locally; not an actual authentication or CDN provider." });
      } else if (name === "analytics") {
        const url = receiverUrl("analytics");
        url.searchParams.set("tracking_id", "SIMULATED_TRACKER_001");
        const response = await fetch(url, { cache: "no-store" });
        const result = await response.json();
        if (!response.ok || !result.ok) throw new Error("The local analytics mock did not acknowledge the request.");
        appendLog({ scenario: name, pageObservation: "Synthetic tracking request acknowledged locally.", detail: "No real analytics service or user identifier." });
      } else if (name === "canary") {
        const response = await fetch(receiverUrl("canary"), {
          method: "POST",
          headers: { "Content-Type": "text/plain;charset=UTF-8" },
          body: JSON.stringify({ marker: CANARY }),
        });
        const result = await response.json();
        if (!response.ok || !result.ok || !result.received) throw new Error("The local receiver rejected the fixed canary test.");
        appendLog({ scenario: name, pageObservation: "Local receiver acknowledged the canary.", detail: "Field name may appear in extension metadata; value is not shown or retained." });
      } else if (name === "idle") {
        const url = receiverUrl("idle");
        url.searchParams.set("tracking_id", "SIMULATED_IDLE_001");
        url.searchParams.set("event", "idle-test-click");
        const response = await fetch(url, { cache: "no-store" });
        const result = await response.json();
        if (!response.ok || !result.ok) throw new Error("The local idle-tracking mock did not acknowledge the request.");
        appendLog({ scenario: name, pageObservation: "One user-triggered idle simulation acknowledged.", detail: "No timer or background tracking is active." });
      }
    } catch (error) {
      appendLog({ scenario: name, pageObservation: "Request failed.", detail: error.message });
    } finally {
      button.disabled = false;
    }
  }

  document.querySelectorAll("[data-run]").forEach((button) => {
    button.addEventListener("click", () => runScenario(button.dataset.run));
  });
  document.querySelectorAll("[data-canary-method]").forEach((button) => {
    button.addEventListener("click", () => runCanaryMethod(button.dataset.canaryMethod, button));
  });
  document.getElementById("reset-demo").addEventListener("click", () => {
    log.length = 0;
    renderLog();
  });

  runScenario("first-party");
})();
