import { useState } from "react";
import { api } from "../api.js";
import { ErrorBanner, InfoBanner } from "../components/ui.jsx";

const SAMPLE_POLICY =
  "We collect your email address and name to provide our service. We use Google Analytics and cookies to measure usage and improve performance. You may request deletion of your account at any time.";

const SAMPLE_TERMS =
  "By accessing this service, you agree to these Terms and Conditions. Subscriptions renew automatically unless canceled prior to renewal.";

export default function PrivacyPolicies() {
  const [privacyPolicyText, setPrivacyPolicyText] = useState(SAMPLE_POLICY);
  const [termsText, setTermsText] = useState(SAMPLE_TERMS);
  const [observedText, setObservedText] = useState("www.google-analytics.com, connect.facebook.net");
  const [analysis, setAnalysis] = useState(null);
  const [error, setError] = useState(null);

  async function handleCompare(event) {
    event.preventDefault();
    setError(null);
    try {
      const observedDestinations = observedText
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
        .map((domain) => ({
          domain,
          service: domain.includes("google-analytics") ? "Google Analytics" : domain,
          thirdParty: true,
          requestCount: 1,
          locations: ["request_body"],
          categories: ["Category D"]
        }));

      const data = await api.analyzePolicy({
        privacyPolicyText,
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
          <h1>Privacy Policies &amp; Transparency</h1>
          <p className="lead">
            Inspect Privacy Policy and Terms &amp; Conditions separately, verify Google services, and
            compare disclosures against observed network behavior.
          </p>
        </div>
      </div>

      <ErrorBanner message={error} />

      <InfoBanner>
        An observed mismatch is a finding requiring review, not automatic proof of unlawful activity.
      </InfoBanner>

      <div className="card">
        <h2>Compare Policy Disclosures vs Observed Destinations</h2>
        <form onSubmit={handleCompare}>
          <div className="grid grid-2">
            <div className="field">
              <label htmlFor="pol-pp">Privacy Policy Text</label>
              <textarea
                id="pol-pp"
                value={privacyPolicyText}
                onChange={(e) => setPrivacyPolicyText(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="pol-tc">Terms &amp; Conditions Text</label>
              <textarea
                id="pol-tc"
                value={termsText}
                onChange={(e) => setTermsText(e.target.value)}
              />
            </div>
          </div>
          <div className="field">
            <label htmlFor="pol-obs">Observed Third-Party Domains (comma-separated)</label>
            <input
              id="pol-obs"
              value={observedText}
              onChange={(e) => setObservedText(e.target.value)}
            />
          </div>
          <button type="submit" className="btn btn-primary">Compare Policy vs Behavior</button>
        </form>
      </div>

      {analysis && (
        <>
          <div className="card">
            <h2>Policy vs Actual Behavior</h2>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Destination</th>
                    <th>What the website says</th>
                    <th>What TwinTrace observes</th>
                    <th>Result</th>
                  </tr>
                </thead>
                <tbody>
                  {analysis.comparisons.map((c) => (
                    <tr key={c.destination}>
                      <td className="mono">{c.destination}</td>
                      <td className="small">{c.whatWebsiteSays}</td>
                      <td className="small">{c.whatTwinTraceObserves}</td>
                      <td>
                        <span
                          className={`badge ${
                            c.result === "Consistent with disclosed behavior"
                              ? "badge-pass"
                              : "badge-inconclusive"
                          }`}
                        >
                          {c.result}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="card">
            <h2>Google Services Transparency</h2>
            {analysis.googleServices.length === 0 ? (
              <p className="small muted">No observed Google service requests in this comparison.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Service</th>
                      <th>Observed Domain</th>
                      <th>Behavior</th>
                      <th>Disclosure</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analysis.googleServices.map((g) => (
                      <tr key={g.observedDomain}>
                        <td>{g.serviceName}</td>
                        <td className="mono">{g.observedDomain}</td>
                        <td className="small">{g.requestBehavior}</td>
                        <td><span className="badge badge-cyan">{g.disclosureStatus}</span></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
