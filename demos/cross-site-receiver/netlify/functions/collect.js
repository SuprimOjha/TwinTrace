const CANARY_EMAIL = "demo.user@example.test";

function page(title, message, status = 200) {
  const safeTitle = String(title).replace(/[&<>"]/g, "");
  const safeMessage = String(message).replace(/[&<>"]/g, "");
  return {
    statusCode: status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store, max-age=0",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer"
    },
    body: `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${safeTitle}</title><style>body{font-family:system-ui,sans-serif;background:#f3f6fb;color:#172033;min-height:100vh;display:grid;place-items:center;margin:0;padding:24px}main{max-width:520px;background:white;border:1px solid #e2e8f0;border-radius:18px;padding:28px}h1{font-size:25px}p{line-height:1.6;color:#475569}.tag{color:#2563eb;font-size:11px;font-weight:800;letter-spacing:.12em}</style><main><div class="tag">TWINTRACE CONTROLLED DEMO</div><h1>${safeTitle}</h1><p>${safeMessage}</p><p><strong>Only the fixed synthetic canary is accepted. Nothing was stored.</strong></p></main></html>`
  };
}

exports.handler = async (event) => {
  if (event.httpMethod !== "POST") {
    return page("POST required", "This endpoint accepts only the demo form POST.", 405);
  }
  if (!event.body || event.body.length > 2048) {
    return page("Invalid demo request", "The request was empty or exceeded the small demo limit.", 400);
  }

  let fields;
  try {
    fields = new URLSearchParams(event.body);
  } catch {
    return page("Invalid demo request", "The form payload could not be parsed.", 400);
  }

  const email = fields.get("email");
  const dataType = fields.get("data_type");
  const demo = fields.get("demo");

  // Strict allowlist: never echo or persist arbitrary values submitted to this endpoint.
  if (email !== CANARY_EMAIL || dataType !== "email" || demo !== "true") {
    return page(
      "Request rejected",
      "This receiver accepts only its predefined synthetic test payload. No submitted values were stored or displayed.",
      400
    );
  }

  return page(
    "Synthetic canary received",
    "The second site received the fixed demo value demo.user@example.test (data type: email). This demonstrates a cross-site transfer of synthetic test data only. It does not demonstrate that a real user's data was exposed."
  );
};