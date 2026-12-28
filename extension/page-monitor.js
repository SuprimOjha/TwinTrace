(function () {
  const MESSAGE_SOURCE = "twintrace-page-monitor";
  let enabled = false;
  let hooksInstalled = false;
  let sequence = 0;
  let activityCount = 0;

  function safeUrl(rawUrl) {
    try {
      const url = new URL(rawUrl, window.location.href);
      if (!["http:", "https:"].includes(url.protocol)) return null;
      const categories = [...new Set([...url.searchParams.keys()].map((name) => {
        if (/^(password|passwd|pwd|token|access_token|id_token|refresh_token|secret|otp|session|sid)$/i.test(name)) return "Authentication";
        if (/^(card|card_?number|cvv|cvc|iban|routing|bank|account_?number|payment)$/i.test(name)) return "Financial";
        if (/^(email|e-?mail|phone|mobile|tel|full_?name|first_?name|last_?name|address|dob)$/i.test(name)) return "Personal ID";
        if (/^(health|medical|diagnosis|ssn|passport|national_id|biometric)$/i.test(name)) return "Highly Sensitive";
        return null;
      }).filter(Boolean))];
      return {
        host: url.hostname.toLowerCase(),
        categories,
      };
    } catch {
      return null;
    }
  }

  function fieldKind(element) {
    const type = String(element?.type || "").toLowerCase();
    const name = String(element?.name || element?.autocomplete || "").toLowerCase();
    if (type === "password" || /password|passwd|pwd/.test(name)) return "password";
    if (type === "email" || /email|e-mail/.test(name)) return "email";
    if (/user|login|identifier/.test(name)) return "username";
    return null;
  }

  function publish(type, details = {}) {
    if (!enabled || activityCount >= 100) return;
    activityCount += 1;
    window.postMessage({
      source: MESSAGE_SOURCE,
      type,
      eventId: `${Date.now().toString(36)}-${(++sequence).toString(36)}`,
      details,
    }, window.location.origin);
  }

  function observeNetwork(kind, method, rawUrl) {
    const target = safeUrl(rawUrl);
    if (!target) return;
    publish("network", {
      kind,
      method: String(method || "GET").toUpperCase().slice(0, 12),
      destinationHost: target.host,
      categories: target.categories,
      sameSite: target.host === window.location.hostname.toLowerCase(),
    });
  }

  function installNetworkHooks() {
    const originalFetch = window.fetch;
    if (typeof originalFetch === "function") {
      window.fetch = function (input, init) {
        const rawUrl = typeof input === "string" || input instanceof URL
          ? String(input)
          : input?.url;
        observeNetwork("fetch", init?.method || input?.method || "GET", rawUrl);
        return Reflect.apply(originalFetch, this, arguments);
      };
    }

    const requestDetails = new WeakMap();
    const originalOpen = XMLHttpRequest.prototype.open;
    const originalSend = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.open = function (method, url) {
      requestDetails.set(this, { method, url });
      return Reflect.apply(originalOpen, this, arguments);
    };
    XMLHttpRequest.prototype.send = function () {
      const details = requestDetails.get(this);
      if (details) observeNetwork("xhr", details.method, details.url);
      return Reflect.apply(originalSend, this, arguments);
    };

    if (typeof navigator.sendBeacon === "function") {
      const originalBeacon = navigator.sendBeacon;
      navigator.sendBeacon = function (url) {
        observeNetwork("sendBeacon", "POST", url);
        return Reflect.apply(originalBeacon, this, arguments);
      };
    }
  }

  function installFormAndInputHooks() {
    document.addEventListener("submit", (event) => {
      const form = event.target;
      if (!(form instanceof HTMLFormElement)) return;
      const target = safeUrl(form.action || window.location.href);
      const kinds = [...new Set([...form.querySelectorAll("input,textarea,select")].map(fieldKind).filter(Boolean))];
      publish("form_submit_attempt", {
        destinationHost: target?.host || window.location.hostname,
        method: String(form.method || "GET").toUpperCase(),
        fieldKinds: kinds,
      });
    }, true);

    document.addEventListener("input", (event) => {
      const kind = fieldKind(event.target);
      if (kind) publish("credential_field_interaction", { fieldKind: kind });
    }, true);
  }

  function installStorageHooks() {
    for (const method of ["setItem", "removeItem", "clear"]) {
      const original = Storage.prototype[method];
      if (typeof original !== "function") continue;
      Storage.prototype[method] = function (key) {
        let area = "unknown";
        try {
          area = this === window.localStorage ? "localStorage"
            : this === window.sessionStorage ? "sessionStorage"
              : "unknown";
        } catch {
          area = "unknown";
        }
        const keyText = method === "clear" ? null : String(key || "").slice(0, 64);
        const sensitiveKey = keyText && /password|token|secret|email|credential|auth/i.test(keyText);
        publish("storage_activity", {
          area,
          operation: method,
          keyClass: sensitiveKey ? "sensitive-key-name" : keyText ? "other-key-name" : "all-keys",
        });
        return Reflect.apply(original, this, arguments);
      };
    }
  }

  window.addEventListener("message", (event) => {
    const message = event.data;
    if (
      event.source !== window ||
      event.origin !== window.location.origin ||
      message?.source !== "twintrace-extension-content" ||
      !["ENABLE_AUTH_ACTIVITY_MONITOR", "DISABLE_AUTH_ACTIVITY_MONITOR"].includes(message?.type)
    ) return;
    if (message.type === "DISABLE_AUTH_ACTIVITY_MONITOR") {
      enabled = false;
      return;
    }
    if (enabled) return;
    enabled = true;
    if (!hooksInstalled) {
      installNetworkHooks();
      installFormAndInputHooks();
      installStorageHooks();
      hooksInstalled = true;
    }
    publish("ready", { originHost: window.location.hostname.toLowerCase() });
  });
})();
