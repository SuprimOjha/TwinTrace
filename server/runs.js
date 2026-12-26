import { captureDemoRun } from "./capture.js";

const INPUTS = {
  A: { email: "alex@example.test", phone: "+9779800000000" },
  B: { email: "jane@example.test", phone: "+9779800000000" },
  C: { email: "alex@example.test", phone: "+9779800000001" }
};

export async function captureFourRuns(version = "leaky") {
  const plan = [
    ["A1", INPUTS.A],
    ["A2", INPUTS.A],
    ["B", INPUTS.B],
    ["C", INPUTS.C]
  ];

  const runs = {};

  for (const [name, inputs] of plan) {
    runs[name] = await captureDemoRun(version, inputs);
    if (runs[name].status !== "captured") {
      return {
        version,
        status: "cannot_decide",
        reason: `Run ${name} failed: ${runs[name].error ?? "capture failed"}`,
        runs
      };
    }
  }

  return {
    version,
    status: "captured",
    runs
  };
}
