import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const extensionCode = fs.readFileSync(path.join(root, "extension", "canary.js"), "utf8");
const sandbox = vm.createContext({
  ArrayBuffer,
  TextDecoder,
  TextEncoder,
  Uint8Array,
  URL,
  btoa,
  crypto: globalThis.crypto,
});
vm.runInContext(extensionCode, sandbox, { filename: "extension/canary.js" });
const canary = sandbox.TwinTraceCanary;

test("detects only exact plain-text, Base64, and known SHA-256 canary representations", async () => {
  const plain = await canary.inspectValues([{ value: canary.MARKER, source: "requestBody.raw" }], true);
  const base64 = await canary.inspectValues([{ value: canary.markerBase64(), source: "requestBody.formData" }], true);
  const digest = await canary.markerSha256();
  const sha = await canary.inspectValues([{ value: digest, source: "requestBody.raw" }], true);

  assert.equal(plain.status, "DETECTED");
  assert.equal(plain.method, "Plain text");
  assert.equal(plain.verified, true);
  assert.equal(base64.method, "Base64");
  assert.equal(sha.method, "Known SHA-256 digest");
  assert.equal(sha.matchingValue, `${digest.slice(0, 16)}…${digest.slice(-12)}`);
});

test("unrelated and partial values do not produce false-positive detections", async () => {
  const result = await canary.inspectValues([
    { value: `${canary.MARKER}_extra`, source: "requestBody.raw" },
    { value: "an unrelated synthetic value", source: "requestBody.raw" },
  ], true);

  assert.equal(result.status, "NOT DETECTED");
  assert.equal(result.verified, false);
});

test("request inspection is limited to exact same-port local demo routes", () => {
  const page = "http://localhost:4000/extension-demo/";
  const allowed = {
    method: "POST",
    url: "http://127.0.0.1:4000/demo-traffic/canary/plain-text?demo_event_id=event-1",
    initiator: "http://localhost:4000",
  };
  assert.equal(canary.isAllowedRequest(allowed, page), true);
  assert.equal(canary.isAllowedRequest({ ...allowed, url: "https://example.test/demo-traffic/canary/plain-text" }, page), false);
  assert.equal(canary.isAllowedRequest({ ...allowed, url: "http://127.0.0.1:4001/demo-traffic/canary/plain-text" }, page), false);
  assert.equal(canary.isAllowedRequest({ ...allowed, url: "http://127.0.0.1:4000/other" }, page), false);
  assert.equal(canary.isAllowedRequest(allowed, "http://localhost:4000/other-page/"), false);
});

test("missing, malformed, and oversized request bodies remain inconclusive", () => {
  assert.equal(canary.extractBody(undefined).observable, false);
  const invalidUtf8 = new Uint8Array([0xff]).buffer;
  assert.equal(canary.extractBody({ raw: [{ bytes: invalidUtf8 }] }).observable, false);
  const oversized = new Uint8Array(canary.MAX_BODY_BYTES + 1).buffer;
  assert.equal(canary.extractBody({ raw: [{ bytes: oversized }] }).observable, false);
});

test("valid raw request bodies are inspected without retaining them in evidence", async () => {
  const body = new TextEncoder().encode(JSON.stringify({ payload: canary.MARKER })).buffer;
  const extracted = canary.extractBody({ raw: [{ bytes: body }] });
  const values = extracted.values.map((value) => ({ value, source: extracted.source }));
  const result = await canary.inspectValues(values, extracted.observable);

  assert.equal(extracted.observable, true);
  assert.equal(result.status, "DETECTED");
  assert.equal(result.evidenceSource, "requestBody.raw");
  assert.equal(result.matchingValue, canary.MARKER);
  assert.equal(Object.hasOwn(result, "rawBody"), false);
  assert.equal(Object.hasOwn(result, "requestBody"), false);
});

test("visible malformed text can still prove an exact marker token", async () => {
  const body = new TextEncoder().encode(`malformed={payload:${canary.MARKER}`).buffer;
  const extracted = canary.extractBody({ raw: [{ bytes: body }] });
  const values = extracted.values.map((value) => ({ value, source: extracted.source }));
  const result = await canary.inspectValues(values, extracted.observable);

  assert.equal(extracted.observable, true);
  assert.equal(result.status, "DETECTED");
  assert.equal(result.method, "Plain text");
});

test("Chrome-parsed form data is inspected without storing unrelated values", async () => {
  const extracted = canary.extractBody({
    formData: {
      marker: [canary.MARKER],
      unrelated: ["synthetic-only"],
    },
  });
  const values = extracted.values.map((value) => ({ value, source: extracted.source }));
  const result = await canary.inspectValues(values, extracted.observable);

  assert.equal(extracted.observable, true);
  assert.equal(result.method, "Plain text");
  assert.equal(result.evidenceSource, "requestBody.formData");
});

test("bounded JSON traversal reports inconclusive instead of safe for skipped nested values", async () => {
  const escaped = [...canary.MARKER]
    .map((character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`)
    .join("");
  let bodyText = `"${escaped}"`;
  for (let index = 0; index < 14; index += 1) bodyText = `{"nested":${bodyText}}`;
  const body = new TextEncoder().encode(bodyText).buffer;
  const extracted = canary.extractBody({ raw: [{ bytes: body }] });
  const result = await canary.inspectValues(
    extracted.values.map((value) => ({ value, source: extracted.source })),
    extracted.observable && extracted.complete !== false
  );

  assert.equal(extracted.observable, true);
  assert.equal(extracted.complete, false);
  assert.equal(result.status, "INCONCLUSIVE");
});

test("deduplicates browser evidence by demo event ID", () => {
  const first = { eventId: "demo-event-1", status: "DETECTED", matchingValue: "known" };
  const duplicate = { eventId: "demo-event-1", status: "NOT DETECTED", matchingValue: null };
  const result = canary.mergeEvidence([first], duplicate);

  assert.equal(result.length, 1);
  assert.equal(result[0].status, "DETECTED");
});
