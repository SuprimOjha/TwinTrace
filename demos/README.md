# TwinTrace cross-site canary demo

This adds two small, separate Netlify sites for demonstrating the browser extension's form-submission warning.

## Safety boundary

- The source page uses a fixed, read-only synthetic value: `demo.user@example.test`.
- It does not accept real email addresses, passwords, or other user-entered data.
- The receiver accepts only that exact canary and the `data_type=email` marker.
- The receiver does not persist submissions and never echoes arbitrary submitted values.
- Use this only with the TwinTrace extension and the two demo sites you deploy.

## Deploy two Netlify sites from the same repository

Create two separate Netlify sites and connect both to `SuprimOjha/TwinTrace`.

### Site 1 — Source login

- Base directory: `demos/cross-site-source`
- Build command: leave empty
- Publish directory: `.`

### Site 2 — Receiver

- Base directory: `demos/cross-site-receiver`
- Build command: leave empty
- Publish directory: `.`
- Functions directory: `netlify/functions` (already set in this folder's `netlify.toml`)

Deploy the receiver first so you know its `.netlify.app` domain.

## Run the demonstration

1. Open the receiver site once to confirm it is deployed.
2. Open the source site's Netlify domain in Chrome or Edge with the TwinTrace extension loaded.
3. In the source page, enter the receiver site's HTTPS `.netlify.app` origin.
4. Submit the form.
5. TwinTrace should warn because an email-type field is directed to a different site. Cancel keeps the canary from being sent; choosing Continue Anyway sends only the fixed synthetic canary to the receiver.
6. The receiver page confirms that the synthetic canary arrived. Open the TwinTrace extension history to review the warning.

The extension's warning is based on field names and the cross-site form destination. It does not inspect or store the field value.

## Honest demo wording

Say: "TwinTrace observed an email-type form field being submitted to a different domain and warned before submission. We used a fixed synthetic canary, not a real user email."

Do not say that the demo proves a real account was compromised or that every kind of JavaScript/network transfer is detected.
