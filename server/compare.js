const APPROVED_DESTINATIONS = {
  EMAIL: "mail.test",
  PHONE: "sms.test"
};
const MISSING = Symbol("missing");

function flatten(value, prefix = "", output = {}) {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    for (const [key, child] of Object.entries(value)) {
      flatten(child, prefix ? `${prefix}.${key}` : key, output);
    }
  } else if (Array.isArray(value)) {
    value.forEach((child, index) => {
      flatten(child, `${prefix}[${index}]`, output);
    });
  } else {
    output[prefix || "$value"] = value;
  }
  return output;
}

function observationsFor(run) {
  const observations = new Map();
  const requests = run?.requests ?? [];

  for (const request of requests) {
    const destination = request.destination ?? new URL(request.url).hostname;
    const requestKey = [destination, request.path, request.method].join("|");
    const bodyFields = {};

    if (request.body) {
      try {
        Object.assign(bodyFields, flatten(JSON.parse(request.body)));
      } catch {
        bodyFields.$raw = request.body;
      }
    }

    if (Object.keys(bodyFields).length === 0) {
      observations.set(`${requestKey}|$body`, {
        destination, path: request.path, method: request.method,
        field: "$body", value: request.body ?? null
      });
    }

    for (const [field, value] of Object.entries(bodyFields)) {
      observations.set(`${requestKey}|${field}`, {
        destination, path: request.path, method: request.method,
        field, value
      });
    }
  }

  return observations;
}

function sameValue(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function observationValue(observations, key) {
  const observation = observations.get(key);
  return observation ? observation.value : MISSING;
}

function externalRequestCount(run) {
  return (run?.requests ?? []).filter((request) => {
    const destination = request.destination ?? "";
    return destination !== "127.0.0.1" &&
      destination !== "localhost" &&
      destination !== "::1";
  }).length;
}

export function compareFourRuns(runs) {
  const names = ["A1", "A2", "B", "C"];
  for (const name of names) {
    if (!runs?.[name] || runs[name].status !== "captured") {
      return {
        status: "CANNOT DECIDE",
        reason: `Run ${name} is missing or failed.`,
        findings: [],
        violations: []
      };
    }
  }

  if (names.some((name) => externalRequestCount(runs[name]) === 0)) {
    return {
      status: "CANNOT DECIDE",
      reason: "At least one run captured zero destination requests.",
      findings: [],
      violations: []
    };
  }

  const maps = Object.fromEntries(names.map((name) => [name, observationsFor(runs[name])]));
  const keys = new Set(names.flatMap((name) => [...maps[name].keys()]));
  const findings = [];

  for (const key of keys) {
    const first = observationValue(maps.A1, key);
    const repeated = observationValue(maps.A2, key);
    if (sameValue(first, repeated)) continue;

    const source =
      maps.A1.get(key) ?? maps.A2.get(key) ?? maps.B.get(key) ?? maps.C.get(key);
    findings.push({
      destination: source.destination,
      path: source.path,
      method: source.method,
      field: source.field,
      influence: "UNEXPLAINED",
      approved: false
    });
  }

  if (findings.length > 0) {
    return {
      status: "CANNOT DECIDE",
      reason: "Repeated baseline runs differed; results need investigation.",
      findings,
      violations: []
    };
  }

  for (const key of keys) {
    const first = observationValue(maps.A1, key);
    const changedEmail = observationValue(maps.B, key);
    const changedPhone = observationValue(maps.C, key);
    const source = maps.A1.get(key) ?? maps.A2.get(key) ?? maps.B.get(key) ?? maps.C.get(key);

    let influence = null;
    if (!sameValue(first, changedEmail)) {
      influence = "EMAIL";
    } else if (!sameValue(first, changedPhone)) {
      influence = "PHONE";
    }

    if (influence) {
      const approved =
        influence !== "UNEXPLAINED" &&
        APPROVED_DESTINATIONS[influence] === source.destination;
      findings.push({
        destination: source.destination,
        path: source.path,
        method: source.method,
        field: source.field,
        influence,
        approved
      });
    }
  }

  const violations = findings.filter((finding) =>
    finding.influence !== "UNEXPLAINED" && !finding.approved
  );
  const hasUnexplained = findings.some((finding) => finding.influence === "UNEXPLAINED");

  let status = "PASS";
  let reason = "No unapproved flow seen.";
  if (violations.length > 0) {
    status = "FAIL";
    reason = "An email- or phone-dependent flow reached an unapproved destination.";
  } else if (hasUnexplained) {
    status = "CANNOT DECIDE";
    reason = "Repeated runs differed; unexplained variation needs investigation.";
  }

  return { status, reason, findings, violations };
}
