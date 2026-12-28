import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

import { SCOPE_CATALOGUE, classifyScope, splitScopes, DATA_CATEGORIES } from "../../src/oauth/scopes.js";
import { parseAuthUrl, sanitizeUrl } from "../../src/oauth/parser.js";
import { assessUrl, RISK_LEVELS } from "../../src/oauth/risk.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));

const GOOGLE_SIGNIN = "https://accounts.google.com/o/oauth2/v2/auth?client_id=123.apps.googleusercontent.com&redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&response_type=code&scope=openid%20email%20profile&state=s3cret";

test("catalogue: required Google services are covered", () => {
  const services = new Set(SCOPE_CATALOGUE.map((s) => s.service));
  for (const required of ["Gmail", "Google Drive", "Google Calendar", "Google Contacts", "Google Photos", "Google Tasks", "Google Sheets", "Google Docs", "Google Meet", "Google Cloud"]) {
    assert.ok([...services].some((s) => s.includes(required)), `missing service ${required}`);
  }
});

test("catalogue: every entry is complete and unique", () => {
  const ids = new Set();
  for (const s of SCOPE_CATALOGUE) {
    assert.ok(s.id, "scope id required");
    assert.ok(!ids.has(s.id), `duplicate scope id: ${s.id}`);
    ids.add(s.id);
    assert.ok(DATA_CATEGORIES.includes(s.category), `bad category on ${s.id}`);
    assert.ok(s.summary && s.detail && s.docs && s.capabilities.length > 0, `incomplete entry ${s.id}`);
    assert.match(s.docs, /^https:\/\/developers\.google\.com|^https:\/\/cloud\.google\.com/, `bad docs link ${s.id}`);
  }
});

test("catalogue: sign-in scopes must not be classified as Gmail access", () => {
  for (const id of ["openid", "email", "profile", "https://www.googleapis.com/auth/userinfo.email"]) {
    const entry = classifyScope(id);
    assert.ok(!["email_content", "email_sending"].includes(entry.category), `${id} wrongly marked as Gmail access`);
  }
});

test("catalogue: generated extension copy matches the server source; client imports the server module", () => {
  const read = (p) => readFileSync(path.join(HERE, p), "utf8");
  const serverSource = read("../../src/oauth/scopes.js");
  const extensionSource = read("../../../extension/catalogue.js");
  // The client bundles the server module directly (client/src/lib/oauthEngine.js
  // re-exports from server/src/oauth/scopes.js), so no client-side copy exists.
  const clientBridge = read("../../../client/src/lib/oauthEngine.js");
  assert.ok(clientBridge.includes('from "../../../server/src/oauth/scopes.js"'), "client must reuse the canonical server engine");

  // Extract the canonical catalogue array block from each file and compare.
  const NAME = /const (?:__CATALOGUE__|SCOPE_CATALOGUE|TWINTRACE_CATALOGUE) = \[/;
  const extract = (src) => {
    const start = src.search(NAME);
    const lineEnd = src.indexOf("\n", start);
    const end = src.indexOf("\n];", start);
    assert.ok(start !== -1 && end !== -1, "catalogue block not found");
    return src.slice(lineEnd, end + 3); // compare the block body, not the local name
  };
  assert.equal(extract(extensionSource), extract(serverSource), "extension/catalogue.js diverged from server/src/oauth/scopes.js");
});

test("parser: extracts all standard OAuth parameters", () => {
  const url = "https://accounts.google.com/o/oauth2/v2/auth?client_id=c1.apps.googleusercontent.com&redirect_uri=https%3A%2F%2Fa.test%2Fcb&response_type=code&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.readonly%20openid&state=xyz123&access_type=offline&prompt=consent&include_granted_scopes=true&code_challenge=abc&code_challenge_method=S256";
  const { error, result } = parseAuthUrl(url);
  assert.equal(error, null);
  assert.equal(result.provider.provider, "Google");
  assert.equal(result.provider.endpointKnown, true);
  assert.equal(result.params.clientId, "c1.apps.googleusercontent.com");
  assert.equal(result.params.redirectUri, "https://a.test/cb");
  assert.equal(result.params.responseType, "code");
  assert.equal(result.params.accessType, "offline");
  assert.equal(result.params.prompt, "consent");
  assert.equal(result.params.includeGrantedScopes, true);
  assert.equal(result.params.statePresent, true);
  assert.deepEqual(result.params.pkce, { present: true, method: "S256" });
  assert.equal(result.params.scopes.length, 2);
  assert.equal(result.params.scopes[0].known, true);
  assert.equal(result.params.scopes[0].service, "Gmail");
});

test("parser: never fetches or opens the URL (pure function, no network module)", () => {
  const source = readFileSync(path.join(HERE, "../../src/oauth/parser.js"), "utf8");
  assert.ok(!/fetch\(|http\.request|axios|undici|got\(/.test(source), "parser must not perform network calls");
});

test("parser: identifies non-Google and unknown endpoints", () => {
  const github = parseAuthUrl("https://github.com/login/oauth/authorize?client_id=x");
  assert.equal(github.result.provider.provider, "GitHub");
  const unknown = parseAuthUrl("https://auth.evil.test/authorize?client_id=x");
  assert.equal(unknown.result.provider.provider, "Unknown");
});

test("parser: does not mislabel unrelated Google-login text or lookalike hosts", () => {
  for (const url of [
    "https://example.test/google-login?scope=gmail",
    "https://google-login.example.test/signin/oauth",
    "https://accounts.google.evil.test/o/oauth2/v2/auth?client_id=x",
  ]) {
    const { result } = parseAuthUrl(url);
    assert.notEqual(result.provider.isGoogle, true, url);
  }
});

test("parser: URL-encoded scopes and multiple scope values decode correctly", () => {
  const { result } = parseAuthUrl(
    "https://accounts.google.com/o/oauth2/v2/auth?client_id=c&response_type=code&scope=openid%20email&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.readonly"
  );
  assert.deepEqual(
    result.params.scopes.map((scope) => scope.id),
    ["openid", "email", "https://www.googleapis.com/auth/gmail.readonly"]
  );
});

test("parser: detects callback URLs carrying codes or tokens", () => {
  const cb = "https://app.example.test/callback?state=xyz&code=4%2F0AXXX&scope=email";
  const { result } = parseAuthUrl(cb);
  assert.equal(result.isCallbackUrl, true);
  assert.deepEqual(result.callbackParamNames, ["code"]);

  const implicit = "https://app.example.test/callback#access_token=ya29.XXX&token_type=Bearer";
  const { result: r2 } = parseAuthUrl(implicit);
  assert.equal(r2.isCallbackUrl, true);
});

test("sanitizeUrl: removes secret values but keeps parameter names", () => {
  const raw = "https://app.example.test/callback?code=SECRETVALUE&state=keepme&scope=email";
  const { sanitized, redactedParamNames, wasCallback } = sanitizeUrl(raw);
  assert.equal(wasCallback, true);
  assert.deepEqual(redactedParamNames, ["code"]);
  assert.ok(!sanitized.includes("SECRETVALUE"), "sanitized URL must not contain the secret");
  assert.ok(sanitized.includes("state=keepme"));
});

test("risk engine: broad Gmail access scores higher than basic email identity", () => {
  const broad = assessUrl("https://accounts.google.com/o/oauth2/v2/auth?client_id=c&response_type=code&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.readonly");
  const basic = assessUrl(GOOGLE_SIGNIN);
  const order = RISK_LEVELS.indexOf(broad.assessment.overall.level);
  assert.equal(broad.assessment.overall.level, "High");
  assert.equal(order, RISK_LEVELS.indexOf("High"));
  assert.ok(RISK_LEVELS.indexOf(basic.assessment.overall.level) < order, "sign-in only must rank below mailbox content access");
  const basicIdentityFinding = basic.assessment.findings.find((f) => f.permission === "email");
  assert.equal(basicIdentityFinding.level, "Low");
  assert.ok(!basicIdentityFinding.title.toLowerCase().includes("gmail"), "email identity scope must not be described as Gmail access");
});

test("risk engine: sign-in-only request is honest and minimal", () => {
  // Full hygiene (PKCE + explicit redirect + state) keeps a sign-in-only
  // request at Informational: no Google data scopes are requested.
  const clean = assessUrl("https://accounts.google.com/o/oauth2/v2/auth?client_id=c&response_type=code&scope=openid&state=s&code_challenge=abc&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fapp.test%2Fcb");
  assert.equal(clean.assessment.overall.level, "Informational");
  assert.match(clean.assessment.overall.summary, /Sign-in only/);

  // Even with missing hygiene it must stay far below mailbox-content access.
  const basic = assessUrl(GOOGLE_SIGNIN);
  assert.ok(RISK_LEVELS.indexOf(basic.assessment.overall.level) < RISK_LEVELS.indexOf("High"));
  const basicIdentityFinding = basic.assessment.findings.find((f) => f.permission === "email");
  assert.equal(basicIdentityFinding.level, "Low");
  assert.ok(!basicIdentityFinding.title.toLowerCase().includes("gmail"), "email identity scope must not be described as Gmail access");
});

test("risk engine: every finding is explainable (reason, impact, evidence, action)", () => {
  const { assessment } = assessUrl("https://accounts.google.com/o/oauth2/v2/auth?client_id=c&response_type=code&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fdrive%20https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fgmail.modify");
  assert.ok(assessment.findings.length >= 2);
  for (const f of assessment.findings) {
    assert.ok(f.level && f.reason && f.impact && f.evidence && f.action, `finding ${f.id} missing explanation fields`);
    assert.ok(["verified", "inferred"].includes(f.source), "finding must state its source");
  }
  const driveFinding = assessment.findings.find((f) => f.permission === "https://www.googleapis.com/auth/drive");
  assert.equal(driveFinding.level, "High");
});

test("risk engine: flags missing state, implicit flow and missing PKCE (inferred/verified)", () => {
  const implicit = assessUrl("https://accounts.google.com/o/oauth2/auth?client_id=c&response_type=token&scope=profile");
  assert.ok(implicit.assessment.findings.some((f) => f.title.includes("Implicit")));

  const noState = assessUrl("https://accounts.google.com/o/oauth2/v2/auth?client_id=c&response_type=code&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fdrive.readonly");
  const csrf = noState.assessment.findings.find((f) => f.title.includes("CSRF"));
  assert.ok(csrf);
  assert.equal(csrf.source, "inferred");
  assert.equal(csrf.level, "Medium");

  const code = assessUrl("https://accounts.google.com/o/oauth2/v2/auth?client_id=c&response_type=code&scope=email&state=s");
  assert.ok(code.assessment.findings.some((f) => f.title.includes("PKCE")));
});

test("risk engine: warns on callback URLs and never echoes secrets", () => {
  const secret = "4%2F0AXXXX-SUPER-SECRET";
  const { assessment } = assessUrl(`https://app.example.test/callback?code=${secret}&scope=email`);
  assert.ok(assessment.warnings.some((w) => w.code === "callback_url_with_secrets"));
  const serialized = JSON.stringify(assessment);
  assert.ok(!serialized.includes("SUPER-SECRET"), "assessment must never contain raw secrets");
});

test("risk engine: administrative scopes produce a Critical finding", () => {
  const { assessment } = assessUrl("https://accounts.google.com/o/oauth2/v2/auth?client_id=c&response_type=code&scope=https%3A%2F%2Fwww.googleapis.com%2Fauth%2Fadmin.directory.user&state=s");
  assert.equal(assessment.overall.level, "Critical");
});

test("risk engine: unknown provider endpoint gets a Medium finding with honest wording", () => {
  const { assessment } = assessUrl("https://auth.unknown.test/authorize?client_id=c&response_type=code&scope=profile");
  const f = assessment.findings.find((x) => x.title.includes("not a recognized"));
  assert.ok(f);
  assert.equal(f.level, "Medium");
});

test("risk engine: invalid URLs return an error, never a fabricated assessment", () => {
  assert.equal(assessUrl("not a url").error, "Enter a valid URL starting with https:// or http://.");
  assert.equal(assessUrl("").assessment, null);
  assert.equal(assessUrl("ftp://x").error, "Only http:// or https:// URLs can be inspected.");
});
