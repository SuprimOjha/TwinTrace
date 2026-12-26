import { useState } from "react";
import { api } from "../api.js";
import { ErrorBanner, InfoBanner } from "../components/ui.jsx";

const DEFAULT_OBSERVATION_TEXT = JSON.stringify(
  [
    {
      url: "https://www.google-analytics.com/g/collect?cid=12345&dl=https%3A%2F%2Fexample.org%2Fhome&en=page_view",
      method: "POST",
      requestCount: 2,
      locations: ["url_query", "POST"]
    },
    {
      url: "https://googleads.g.doubleclick.net/pagead/viewthroughconversion/123/?gclid=abc&email=user%40example.org",
      method: "GET",
      requestCount: 1,
      locations: ["url_query"]
    },
    {
      url: "https://www.googletagmanager.com/gtm.js?id=GTM-DEMO",
      method: "GET",
      requestCount: 1,
      locations: ["url_query"]
    },
    {
      url: "https://accounts.google.com/o/oauth2/v2/auth?scope=openid%20email&redirect_uri=https%3A%2F%2Fexample.org%2Fcb",
      method: "GET",
      requestCount: 1,
      locations: ["url_query"]
    }
  ],
  null,
  2
);

function statusBadge(status) {
  if (status === "Consistent") return "badge-pass";
  if (status === "Not disclosed") return "badge-fail";
  if (status === "Potentially inconsistent") return "badge-inconclusive";
  return "badge-neutral";
}

export default function PrivacyPolicies() {
  const [website, setWebsite] = useState("");
  const [privacyPolicyUrl, setPrivacyPolicyUrl] = useState("");
  const [privacyPolicyText, setPrivacyPolicyText] = useState("");
  const [termsUrl, setTermsUrl] = useState("");
  const [termsText, setTermsText] = useState("");
  const [observationsJson, setObservationsJson] = useState("");
  const [analysis, setAnalysis] = useState(null);
  const [error, setError] = useState(null);

  function loadGoogleExample() {
    setWebsite("https://example.org");
    setPrivacyPolicyUrl("https://example.org/privacy");
    setPrivacyPolicyText(
      "We collect your email address to create your account. We use Google Analytics to measure site usage and cookies to remember preferences. We also work with advertising partners for marketing."
    );
    setTermsUrl("https://example.org/terms");
    setTermsText(
      "By using our website you agree to these Terms and Conditions. Optional Sign in with Google authentication is governed by Google Terms of Service."
    );
    setObservationsJson(DEFAULT_OBSERVATION_TEXT);
    setError(null);
    setAnalysis(null);
  }

  async function handleCompare(event) {
    event.preventDefault();
    setError(null);
    let observedDestinations = [];
    if (observationsJson.trim()) {
      try {
        const parsed = JSON.parse(observationsJson);
        if (!Array.isArray(parsed)) throw new Error("Observations JSON must be an array.");
        observedDestinations = parsed;
      } catch (err) {
        setError(`Invalid observations JSON: ${err.message}`);
        return;
      }
    }

    try {
      const data = await api.analyzePolicy({
        website: website.trim(),
        privacyPolicyUrl: privacyPolicyUrl.trim(),
        privacyPolicyText,
        termsUrl: termsUrl.trim(),
        termsText,
        observedDestinations
      });
      setAnalysis(data.analysis);
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1>Privacy Policies &amp; Google Services Transparency</h1>
          <p className="lead">
            Inspect Privacy Policy and Terms &amp; Conditions separately, identify Google services
            (Analytics, Ads, Tag Manager, Authentication), separate observed request parameters from
            inferred categories, and clearly state what remains unknown.
          </p>
        </div>
        <button type="button" className="btn btn-ghost btn-sm" onClick={loadGoogleExample}>
          Load Sample Request Log
        </button>
      </div>

      <ErrorBanner message={error} />

      <InfoBanner>
        Observed request parameters are facts; data categories derived from parameter names are
        labeled as <strong>inferred</strong>. TwinTrace never claims to know Google&apos;s complete
        internal storage records or retention schedules from network requests alone.
      </InfoBanner>

      <div className="card">
        <h2>Compare Policy Disclosures vs Observed Requests</h2>
        <form onSubmit={handleCompare}>
          <div className="grid grid-3">
            <div className="field">
              <label htmlFor="pol-site">Website Being Audited</label>
              <input
                id="pol-site"
                value={website}
                onChange={(e) => setWebsite(e.target.value)}
                placeholder="https://example.org"
              />
            </div>
            <div className="field">
              <label htmlFor="pol-pp-url">Privacy Policy URL</label>
              <input
                id="pol-pp-url"
                value={privacyPolicyUrl}
                onChange={(e) => setPrivacyPolicyUrl(e.target.value)}
                placeholder="https://example.org/privacy"
              />
            </div>
            <div className="field">
              <label htmlFor="pol-tc-url">Terms &amp; Conditions URL</label>
              <input
                id="pol-tc-url"
                value={termsUrl}
                onChange={(e) => setTermsUrl(e.target.value)}
                placeholder="https://example.org/terms"
              />
            </div>
          </div>

          <div className="grid grid-2">
            <div className="field">
              <label htmlFor="pol-pp">Privacy Policy Text (Separate from Terms)</label>
              <textarea
                id="pol-pp"
                rows={4}
                value={privacyPolicyText}
                onChange={(e) => setPrivacyPolicyText(e.target.value)}
                placeholder="Paste verbatim Privacy Policy text..."
              />
            </div>
            <div className="field">
              <label htmlFor="pol-tc">Terms &amp; Conditions Text (Separate from Privacy Policy)</label>
              <textarea
                id="pol-tc"
                rows={4}
                value={termsText}
                onChange={(e) => setTermsText(e.target.value)}
                placeholder="Paste verbatim Terms & Conditions text..."
              />
            </div>
          </div>

          <div className="field">
            <label htmlFor="pol-obs">
              Observed Requests JSON (array of objects with <code>url</code> or <code>domain</code>, <code>method</code>, <code>observedParams</code>, <code>requestCount</code>)
            </label>
            <textarea
              id="pol-obs"
              rows={7}
              className="mono"
              value={observationsJson}
              onChange={(e) => setObservationsJson(e.target.value)}
              placeholder='[{"url": "https://www.google-analytics.com/g/collect?cid=123", "method": "POST", "requestCount": 1}]'
            />
          </div>

          <button type="submit" className="btn btn-primary">Analyze Policy &amp; Google Services</button>
        </form>
      </div>

      {analysis && (
        <>
          <div className="card">
            <h2>Google Services Transparency ({analysis.googleServices?.length || 0})</h2>
            <p className="small muted">Website: <strong>{analysis.website}</strong></p>
            {!analysis.googleServices?.length ? (
              <p className="small muted">No Google services identified in the supplied observations.</p>
            ) : (
              <div style={{ display: "grid", gap: 14 }}>
                {analysis.googleServices.map((g, idx) => (
                  <div key={`${g.observedDomain}-${idx}`} style={{ border: "1px solid var(--border, #e2ddd8)", borderRadius: 12, padding: 14 }}>
                    <div className="inline-actions" style={{ justifyContent: "space-between", flexWrap: "wrap", marginBottom: 8 }}>
                      <div>
                        <strong>{g.serviceName}</strong>{" "}
                        <span className="badge badge-neutral">{g.category}</span>{" "}
                        <span className="mono small">{g.observedDomain}</span>
                      </div>
                      <span className={`badge ${statusBadge(g.comparisonStatus)}`}>{g.comparisonStatus}</span>
                    </div>

                    <div className="grid grid-3" style={{ gap: 12, fontSize: 13 }}>
                      <div>
                        <div className="small muted" style={{ fontWeight: 600 }}>WHAT WAS OBSERVED</div>
                        <div>{g.requestBehavior}</div>
                        <div style={{ marginTop: 6 }}>
                          <strong>Observed params:</strong>{" "}
                          {g.observedParameters?.length
                            ? g.observedParameters.map((p) => (
                                <span key={p} className="badge badge-cyan" style={{ marginRight: 4, marginBottom: 4 }}>{p}</span>
                              ))
                            : "None captured"}
                        </div>
                        <div style={{ marginTop: 4 }}>
                          <strong>Inferred categories:</strong>{" "}
                          {g.inferredCategories?.length
                            ? g.inferredCategories.map((c) => `${c.category}${c.fromParameter ? ` (from ${c.fromParameter})` : ""}`).join("; ")
                            : "None inferred"}
                        </div>
                      </div>

                      <div>
                        <div className="small muted" style={{ fontWeight: 600 }}>WHAT WAS DISCLOSED</div>
                        <div>
                          <strong>Privacy Policy:</strong> {g.privacyPolicyDisclosure?.status}
                          {g.privacyPolicyDisclosure?.excerpt && (
                            <div className="small muted" style={{ marginTop: 2 }}>&ldquo;{g.privacyPolicyDisclosure.excerpt}&rdquo;</div>
                          )}
                        </div>
                        <div style={{ marginTop: 8 }}>
                          <strong>Terms &amp; Conditions (separate):</strong> {g.termsDisclosure?.status}
                          {g.termsDisclosure?.excerpt && (
                            <div className="small muted" style={{ marginTop: 2 }}>&ldquo;{g.termsDisclosure.excerpt}&rdquo;</div>
                          )}
                        </div>
                      </div>

                      <div>
                        <div className="small muted" style={{ fontWeight: 600 }}>WHAT REMAINS UNKNOWN</div>
                        <ul style={{ margin: "4px 0 0", paddingLeft: 16, fontSize: 12.5 }}>
                          {(g.whatRemainsUnknown || []).map((u, i) => (
                            <li key={i}>{u}</li>
                          ))}
                        </ul>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="card">
            <h2>All Observed Integrations: Policy vs Behavior ({analysis.comparisons?.length || 0})</h2>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Website &amp; Destination</th>
                    <th>Observed Behavior &amp; Params</th>
                    <th>Privacy Policy Disclosure</th>
                    <th>Terms &amp; Conditions Disclosure</th>
                    <th>Verdict</th>
                  </tr>
                </thead>
                <tbody>
                  {(analysis.comparisons || []).map((c, idx) => (
                    <tr key={`${c.destination}-${idx}`}>
                      <td>
                        <div className="small muted">{c.website}</div>
                        <div className="mono">{c.destination}</div>
                        <div className="small">{c.service}</div>
                      </td>
                      <td className="small">
                        {c.whatTwinTraceObserves}
                      </td>
                      <td className="small">
                        <strong>{c.privacyPolicyDisclosure?.status}</strong>
                        <div>{c.whatWebsiteSays}</div>
                      </td>
                      <td className="small">
                        <strong>{c.termsDisclosure?.status}</strong>
                        <div>{c.whatTermsSay}</div>
                      </td>
                      <td>
                        <span className={`badge ${statusBadge(c.result)}`}>{c.result}</span>
                        {c.explanation && <div className="small muted" style={{ marginTop: 4 }}>{c.explanation}</div>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="card">
            <h3>Transparency Analysis Limitations</h3>
            <ul className="small muted" style={{ margin: 0, paddingLeft: 18 }}>
              {(analysis.limitations || []).map((l, i) => <li key={i}>{l}</li>)}
            </ul>
          </div>
        </>
      )}
    </div>
  );
}
