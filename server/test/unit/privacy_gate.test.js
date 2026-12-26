import test from "node:test";
import assert from "node:assert/strict";
import { evaluatePrivacyGuard } from "../../src/engine/privacyGuard.js";

test("Privacy Gate allows legitimate first-party HTTPS login without blocking or warning", () => {
  const result = evaluatePrivacyGuard({
    targetUrl: "https://bank.example/login",
    mode: "protection",
    formFields: [
      { name: "email", type: "email", value: "alice@bank.example" },
      { name: "password", type: "password", value: "real-looking-pw-123" }
    ],
    requests: [
      {
        url: "https://bank.example/api/login",
        method: "POST",
        body: { email: "alice@bank.example", password: "real-looking-pw-123" }
      }
    ]
  });

  assert.equal(result.decisionCode, "ALLOW");
  assert.equal(result.decision, "Allow");
  assert.equal(result.overallRisk, "Low");
  assert.ok(result.scanLimitations.length >= 2);
  const pw = result.detections.find((d) => d.field === "password");
  assert.equal(pw.redactedSample, "[REDACTED]");
});

test("Privacy Gate warns on plain HTTP password forms and blocks when strict rule is enabled", () => {
  const base = {
    targetUrl: "http://insecure.example/login",
    formFields: [{ name: "password", type: "password", value: "secret" }],
    requests: [{ url: "http://insecure.example/login", method: "POST", body: { password: "secret" } }]
  };

  const warned = evaluatePrivacyGuard({ ...base, mode: "protection" });
  assert.equal(warned.decisionCode, "WARN");

  const blocked = evaluatePrivacyGuard({
    ...base,
    mode: "protection",
    rules: { blockOnInsecurePassword: true }
  });
  assert.equal(blocked.decisionCode, "BLOCK");
});

test("Privacy Gate never automatically approves unverified sites", () => {
  const unverified = evaluatePrivacyGuard({
    targetUrl: "https://unscanned.example/",
    mode: "protection",
    requests: [],
    formFields: [],
    scanCompleted: false
  });
  assert.equal(unverified.unverified, true);
  assert.equal(unverified.decisionCode, "WARN");
});

test("Privacy Gate enforces user-configured blocked and trusted domain rules", () => {
  const blockedCustom = evaluatePrivacyGuard({
    targetUrl: "https://site.example/",
    mode: "protection",
    requests: [{ url: "https://evil-tracker.example/ping", method: "GET" }],
    rules: { blockedDomains: ["evil-tracker.example"] }
  });
  assert.equal(blockedCustom.decisionCode, "BLOCK");
  assert.ok(blockedCustom.matchedRules.some((r) => r.rule === "blockedDomains"));

  const strictPii = evaluatePrivacyGuard({
    targetUrl: "https://site.example/",
    mode: "protection",
    requests: [{ url: "https://analytics.test/collect", method: "POST", body: { email: "u@site.example" } }],
    rules: { blockHighRiskPiiToThirdParty: true }
  });
  assert.equal(strictPii.decisionCode, "BLOCK");

  const trusted = evaluatePrivacyGuard({
    targetUrl: "https://site.example/",
    mode: "protection",
    requests: [{ url: "https://analytics.test/collect", method: "POST", body: { email: "u@site.example" } }],
    rules: { blockHighRiskPiiToThirdParty: true, trustedDomains: ["analytics.test"] }
  });
  assert.equal(trusted.decisionCode, "ALLOW");
});
