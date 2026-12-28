(function (root) {
  const MARKER = "TWINTRACE_CANARY_DEMO_2026";
  const MAX_BODY_BYTES = 8192;
  const EVIDENCE_LIMIT = 200;
  const CANARY_PATHS = new Set([
    "/demo-traffic/canary/plain-text",
    "/demo-traffic/canary/base64",
    "/demo-traffic/canary/sha256",
  ]);

  function isLoopback(hostname) {
    return hostname === "localhost" || hostname === "127.0.0.1";
  }

  function isAllowedRequest(details, pageUrl) {
    try {
      const page = new URL(pageUrl);
      const target = new URL(details.url);
      const initiator = details.initiator || details.originUrl;
      const sourceOrigin = initiator ? new URL(initiator) : page;
      return details.method === "POST" &&
        page.protocol === "http:" &&
        isLoopback(page.hostname) &&
        page.pathname.startsWith("/extension-demo/") &&
        sourceOrigin.origin === page.origin &&
        target.protocol === "http:" &&
        isLoopback(target.hostname) &&
        target.port === page.port &&
        CANARY_PATHS.has(target.pathname);
    } catch {
      return false;
    }
  }

  function bytesToText(bytes) {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  }

  function bytesToHex(bytes) {
    return [...new Uint8Array(bytes)]
      .map((byte) => byte.toString(16).padStart(2, "0"))
      .join("");
  }

  function markerBase64() {
    return btoa(MARKER);
  }

  async function markerSha256() {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(MARKER));
    return bytesToHex(digest);
  }

  function collectJsonStrings(value, output, depth = 0) {
    if (depth > 12) return false;
    if (typeof value === "string") {
      output.push(value);
      return true;
    }
    if (Array.isArray(value)) {
      for (const item of value) {
        if (!collectJsonStrings(item, output, depth + 1)) return false;
      }
      return true;
    }
    if (value && typeof value === "object") {
      for (const item of Object.values(value)) {
        if (!collectJsonStrings(item, output, depth + 1)) return false;
      }
    }
    return true;
  }

  function decodeFormValue(value, output) {
    if (typeof value === "string") {
      output.push(value);
      return true;
    }
    if (value instanceof ArrayBuffer || ArrayBuffer.isView(value)) {
      try {
        output.push(bytesToText(value instanceof ArrayBuffer
          ? new Uint8Array(value)
          : new Uint8Array(value.buffer, value.byteOffset, value.byteLength)));
        return true;
      } catch {
        return false;
      }
    }
    return false;
  }

  function extractBody(requestBody) {
    if (!requestBody || requestBody.error) {
      return { observable: false, values: [], reason: requestBody?.error || "Request body was not provided by Chrome." };
    }

    const values = [];
    let source = "requestBody.formData";
    let formBytes = 0;
    if (requestBody.formData && typeof requestBody.formData === "object") {
      for (const fieldValues of Object.values(requestBody.formData)) {
        if (!Array.isArray(fieldValues)) {
          return { observable: false, values: [], reason: "Chrome returned malformed form data." };
        }
        for (const value of fieldValues) {
          const before = values.length;
          if (!decodeFormValue(value, values)) {
            return { observable: false, values: [], reason: "A form-data value could not be decoded." };
          }
          if (values[before].length > MAX_BODY_BYTES) {
            return { observable: false, values: [], reason: "A form-data value exceeded the local inspection limit." };
          }
          formBytes += new TextEncoder().encode(values[before]).byteLength;
          if (formBytes > MAX_BODY_BYTES) {
            return { observable: false, values: [], reason: "Form data exceeded the local inspection limit." };
          }
        }
      }
      return { observable: true, values, source, reason: null };
    }

    if (!Array.isArray(requestBody.raw)) {
      return { observable: true, values, source: "requestBody", reason: null };
    }

    source = "requestBody.raw";
    const chunks = [];
    let byteCount = 0;
    for (const part of requestBody.raw) {
      if (!(part?.bytes instanceof ArrayBuffer) && !ArrayBuffer.isView(part?.bytes)) {
        return { observable: false, values: [], reason: "A request-body part was not available as bytes." };
      }
      const bytes = part.bytes instanceof ArrayBuffer
        ? new Uint8Array(part.bytes)
        : new Uint8Array(part.bytes.buffer, part.bytes.byteOffset, part.bytes.byteLength);
      byteCount += bytes.byteLength;
      if (byteCount > MAX_BODY_BYTES) {
        return { observable: false, values: [], reason: "The request body exceeded the local inspection limit." };
      }
      chunks.push(bytes);
    }

    const joined = new Uint8Array(byteCount);
    let offset = 0;
    for (const chunk of chunks) {
      joined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    let text;
    try {
      text = bytesToText(joined);
    } catch {
      return { observable: false, values: [], reason: "The request body was not valid UTF-8 text." };
    }

    values.push(text);
    let complete = true;
    try {
      complete = collectJsonStrings(JSON.parse(text), values);
    } catch {
      // Plain text and non-JSON bodies remain inspectable as text.
    }
    return {
      observable: true,
      complete,
      values,
      source,
      reason: complete ? null : "Nested JSON exceeded the local inspection depth limit.",
    };
  }

  function truncate(value) {
    if (value.length <= 36) return value;
    return `${value.slice(0, 16)}…${value.slice(-12)}`;
  }

  function isMarkerCharacter(character) {
    return Boolean(character && /[A-Za-z0-9_]/.test(character));
  }

  function containsExactToken(text, token) {
    let index = text.indexOf(token);
    while (index !== -1) {
      const before = index > 0 ? text[index - 1] : "";
      const afterIndex = index + token.length;
      const after = afterIndex < text.length ? text[afterIndex] : "";
      if (!isMarkerCharacter(before) && !isMarkerCharacter(after)) return true;
      index = text.indexOf(token, index + 1);
    }
    return false;
  }

  async function inspectValues(values, bodyObservable) {
    if (!Array.isArray(values)) {
      return { status: "INCONCLUSIVE", method: null, matchingValue: null, verified: null };
    }

    const checks = [
      { method: "Plain text", value: MARKER },
      { method: "Base64", value: markerBase64() },
      { method: "Known SHA-256 digest", value: await markerSha256() },
    ];
    for (const check of checks) {
      if (values.some((item) =>
        item && (
          item.value === check.value ||
          (item.source === "requestBody.raw" &&
            typeof item.value === "string" &&
            containsExactToken(item.value, check.value))
        )
      )) {
        return {
          status: "DETECTED",
          method: check.method,
          matchingValue: truncate(check.value),
          verified: true,
          evidenceSource: values.find((item) => item?.value === check.value)?.source || "request data",
        };
      }
    }

    if (!bodyObservable) {
      return { status: "INCONCLUSIVE", method: null, matchingValue: null, verified: null };
    }
    return { status: "NOT DETECTED", method: null, matchingValue: null, verified: false };
  }

  function mergeEvidence(existing, next) {
    const items = Array.isArray(existing) ? existing : [];
    if (!next || !next.eventId || items.some((item) => item.eventId === next.eventId)) {
      return items.slice(0, EVIDENCE_LIMIT);
    }
    return [next, ...items].slice(0, EVIDENCE_LIMIT);
  }

  root.TwinTraceCanary = Object.freeze({
    MARKER,
    MAX_BODY_BYTES,
    markerBase64,
    markerSha256,
    isAllowedRequest,
    extractBody,
    inspectValues,
    mergeEvidence,
  });
})(typeof globalThis !== "undefined" ? globalThis : self);
