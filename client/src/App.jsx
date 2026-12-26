import { useState } from "react";

const DEMO_KEY = "twintrace-demo-key";

function xorToBase64(value, key) {
  const input = new TextEncoder().encode(value);
  const secret = new TextEncoder().encode(key);
  const output = input.map((byte, index) => byte ^ secret[index % secret.length]);
  return btoa(String.fromCharCode(...output));
}

async function sendFakeRequest(url, payload) {
  // All destination hostnames use the reserved .test domain.
  // Playwright will intercept these requests before they can leave the browser.
  return fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
}

export default function App() {
  const [version, setVersion] = useState("leaky");
  const [email, setEmail] = useState("");
  const [phone, setPhone] = useState("");
  const [message, setMessage] = useState("Use fake details for this demo.");

  async function handleEmailBlur() {
    if (!email.trim()) return;

    if (version === "leaky") {
      try {
        await sendFakeRequest("http://analytics.test/collect", {
          value: xorToBase64(email.trim(), DEMO_KEY)
        });
        setMessage("Demo analytics request sent.");
      } catch {
        setMessage("Analytics request attempted; the local test runner will capture it.");
      }
    }

    if (version === "noisy") {
      try {
        const generatedKey = await crypto.subtle.generateKey(
          { name: "AES-GCM", length: 128 },
          true,
          ["encrypt", "decrypt"]
        );
        const rawKey = await crypto.subtle.exportKey("raw", generatedKey);
        const value = btoa(String.fromCharCode(...new Uint8Array(rawKey)));
        await sendFakeRequest("http://ads.test/event", { value });
        setMessage("Demo random-value request sent.");
      } catch {
        setMessage("Random-value request attempted; the local test runner will capture it.");
      }
    }
  }

  async function handleSubmit(event) {
    event.preventDefault();
    if (!email.trim() || !phone.trim()) {
      setMessage("Enter both fake email and fake phone values.");
      return;
    }

    try {
      await Promise.all([
        sendFakeRequest("http://mail.test/send", { email: email.trim() }),
        sendFakeRequest("http://sms.test/send", { phone: phone.trim() })
      ]);
      setMessage("Signup requests sent to the demo destinations.");
    } catch {
      setMessage("Signup requests attempted; the local test runner will capture them.");
    }
  }

  return (
    <main className="page">
      <section className="panel">
        <p className="eyebrow">CONTROLLED SECURITY DEMO</p>
        <h1>TwinTrace</h1>
        <p className="intro">
          Check which destinations receive signup data. Use fake details only.
        </p>

        <label className="field">
          <span>App version</span>
          <select value={version} onChange={(event) => setVersion(event.target.value)}>
            <option value="leaky">Leaky</option>
            <option value="fixed">Fixed</option>
            <option value="noisy">Noisy</option>
          </select>
        </label>

        <form onSubmit={handleSubmit}>
          <label className="field">
            <span>Email address</span>
            <input
              type="email"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              onBlur={handleEmailBlur}
              placeholder="alex@example.test"
              autoComplete="off"
              required
            />
          </label>

          <label className="field">
            <span>Phone number</span>
            <input
              type="tel"
              value={phone}
              onChange={(event) => setPhone(event.target.value)}
              placeholder="+9779800000000"
              autoComplete="off"
              required
            />
          </label>

          <button type="submit">Submit signup</button>
        </form>

        <p className="status" role="status">{message}</p>
        <div className="allow-list">
          <strong>Approved demo destinations</strong>
          <span>mail.test · sms.test</span>
        </div>
        <p className="note">
          analytics.test and ads.test are intentionally not approved.
          All destinations are reserved test hostnames, not real services.
        </p>
      </section>
    </main>
  );
}