(function (root) {
  const REPORT_LIMIT = 100;
  const EVIDENCE_LIMIT = 80;
  const SENSITIVE_CATEGORIES = new Set(["Authentication", "Personal ID", "Financial", "Highly Sensitive"]);

  function classify(report) {
    const findings = [];
    const hasPassword = Boolean(report.hasPassword);

    if (report.kind === "unknown_login" && hasPassword && !report.trusted) {
      findings.push("Password form is on a domain outside the user's Trusted list; TwinTrace cannot verify the site's legitimacy.");
    }
    if (hasPassword && !report.https) {
      findings.push("The password form is served over unencrypted HTTP.");
    }
    if (hasPassword && report.actionHost && report.actionHost !== report.host) {
      findings.push(`The password form submits to a different host (${report.actionHost}).`);
    }
    if (hasPassword && report.actionHttps === false) {
      findings.push("The password form targets an unencrypted HTTP destination.");
    }
    if (report.kind === "oauth_return") {
      const riskyScopes = (report.scopes || []).filter((scope) =>
        scope.sensitivity === "high" || scope.sensitivity === "critical" || !scope.known
      );
      if (riskyScopes.length) {
        findings.push(`${riskyScopes.length} high-risk or unknown Google permission(s) were requested. This indicates capability, not actual data use.`);
      }
    }

    for (const item of report.evidence || []) {
      if (
        item.type === "form_submit_attempt" &&
        item.fieldKinds?.includes("password") &&
        ((item.destinationHost && item.destinationHost !== report.host) || item.destinationHttps === false)
      ) {
        findings.push("A password form submission was directed to an external or unencrypted destination.");
      }
      if (
        item.type === "web_request" &&
        item.thirdParty &&
        (item.categories || []).some((category) => SENSITIVE_CATEGORIES.has(category))
      ) {
        findings.push(`A browser-observed request to ${item.destinationHost} included parameter or field names associated with sensitive data; values were not inspected or stored.`);
      }
    }

    if (findings.length) {
      return { verdict: "UNSAFE", findings };
    }
    if (!report.monitorReady) {
      return { verdict: "INCONCLUSIVE", findings: ["Client-side activity monitoring was unavailable or has not confirmed readiness."] };
    }
    return {
      verdict: "SAFER",
      findings: ["No high-risk signal was observed in the monitored browser-visible activity. This does not establish that the site or application is safe."]
    };
  }

  function mergeReport(reports, context, evidence) {
    const existing = Array.isArray(reports) ? reports : [];
    const key = `${context.tabId}:${context.kind}:${context.host}:${context.flowEventId || ""}`;
    const index = existing.findIndex((report) => report.key === key);
    const prior = index >= 0 ? existing[index] : null;
    const priorEvidence = prior?.evidence || [];
    const duplicateIndex = evidence?.eventId
      ? priorEvidence.findIndex((item) => item.eventId === evidence.eventId)
      : -1;
    let nextEvidence = priorEvidence;
    if (evidence && duplicateIndex < 0) {
      nextEvidence = [evidence, ...priorEvidence].slice(0, EVIDENCE_LIMIT);
    } else if (evidence?.type === "login_form_detected" && duplicateIndex >= 0) {
      nextEvidence = priorEvidence.map((item, index) => index === duplicateIndex
        ? { ...item, fieldKinds: [...new Set([...(item.fieldKinds || []), ...(evidence.fieldKinds || [])])] }
        : item);
    }
    const report = {
      ...(prior || {}),
      ...context,
      key,
      reportId: prior?.reportId || context.reportId,
      createdAt: prior?.createdAt || context.createdAt,
      updatedAt: context.updatedAt,
      evidence: nextEvidence,
    };
    const assessment = classify(report);
    report.verdict = assessment.verdict;
    report.findings = assessment.findings;
    const withoutPrior = existing.filter((item) => item.key !== key);
    return [report, ...withoutPrior].slice(0, REPORT_LIMIT);
  }

  root.TwinTraceAuthReport = Object.freeze({ classify, mergeReport });
})(typeof globalThis !== "undefined" ? globalThis : self);
