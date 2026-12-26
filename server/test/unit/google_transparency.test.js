import test from "node:test";
import assert from "node:assert/strict";
import { analyzePoliciesAndBehavior, identifyGoogleService } from "../../src/engine/policyAnalyzer.js";

test("identifyGoogleService recognizes Analytics, Ads, Tag Manager, and Authentication", () => {
  assert.equal(identifyGoogleService("www.google-analytics.com").serviceName, "Google Analytics");
  assert.equal(identifyGoogleService("analytics.google.com").serviceName, "Google Analytics");
  assert.equal(identifyGoogleService("googleads.g.doubleclick.net").serviceName, "Google Ads");
  assert.equal(identifyGoogleService("pagead2.googlesyndication.com").serviceName, "Google Ads");
  assert.equal(identifyGoogleService("www.googletagmanager.com").serviceName, "Google Tag Manager");
  assert.equal(identifyGoogleService("accounts.google.com").serviceName, "Google Authentication");
  assert.equal(identifyGoogleService("oauth2.googleapis.com").serviceName, "Google Authentication");
  assert.equal(identifyGoogleService("example.org"), null);
});

test("Policy Analyzer separates observed params from inferred categories, Privacy Policy from Terms, and surfaces unknowns", () => {
  const result = analyzePoliciesAndBehavior({
    website: "https://site.example",
    privacyPolicyUrl: "https://site.example/privacy",
    privacyPolicyText: "We use Google Analytics to measure traffic. We also work with advertising partners.",
    termsUrl: "https://site.example/terms",
    termsText: "Optional Sign in with Google authentication is governed by Google Terms of Service.",
    observedDestinations: [
      {
        url: "https://www.google-analytics.com/g/collect?cid=999&en=page_view",
        method: "POST",
        requestCount: 2
      },
      {
        url: "https://googleads.g.doubleclick.net/pagead/conversion?gclid=xyz&email=user@site.example",
        method: "GET",
        requestCount: 1
      },
      {
        url: "https://www.googletagmanager.com/gtm.js?id=GTM-123",
        method: "GET",
        requestCount: 1
      },
      {
        url: "https://accounts.google.com/o/oauth2/v2/auth?scope=openid%20email&redirect_uri=https://site.example/cb",
        method: "GET",
        requestCount: 1
      }
    ]
  });

  assert.equal(result.googleServices.length, 4);

  const ga = result.googleServices.find((g) => g.serviceName === "Google Analytics");
  assert.equal(ga.comparisonStatus, "Consistent");
  assert.ok(ga.observedParameters.includes("cid"));
  assert.ok(ga.inferredCategories.some((c) => c.fromParameter === "cid" && c.basis === "parameter_name_inference"));
  assert.equal(ga.privacyPolicyDisclosure.status, "Disclosed");
  assert.equal(ga.termsDisclosure.status, "Not mentioned in Terms");
  assert.ok(ga.whatRemainsUnknown.some((u) => /internal storage|retention/i.test(u)));

  const ads = result.googleServices.find((g) => g.serviceName === "Google Ads");
  assert.equal(ads.comparisonStatus, "Potentially inconsistent");

  const gtm = result.googleServices.find((g) => g.serviceName === "Google Tag Manager");
  assert.equal(gtm.comparisonStatus, "Not disclosed");

  const auth = result.googleServices.find((g) => g.serviceName === "Google Authentication");
  assert.equal(auth.termsDisclosure.status, "Referenced in Terms");
  assert.equal(auth.privacyPolicyDisclosure.status, "Not disclosed");
});

test("Policy Analyzer returns Unable to verify when Privacy Policy text is missing", () => {
  const result = analyzePoliciesAndBehavior({
    website: "https://site.example",
    privacyPolicyText: "",
    termsText: "",
    observedDestinations: [
      { url: "https://www.google-analytics.com/g/collect?cid=1", method: "POST" }
    ]
  });
  assert.equal(result.googleServices[0].comparisonStatus, "Unable to verify");
  assert.equal(result.comparisons[0].result, "Unable to verify");
});
