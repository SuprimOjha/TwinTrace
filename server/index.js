import express from "express";
import { captureDemoRun } from "./capture.js";
import { captureFourRuns } from "./runs.js";

const app = express();
const HOST = "127.0.0.1";
const PORT = 4000;

app.disable("x-powered-by");
app.use(express.json({ limit: "2kb" }));

app.get("/health", (_request, response) => {
  response.json({ status: "ok", app: "TwinTrace API" });
});

app.post("/api/capture", async (request, response) => {
  const { version = "leaky" } = request.body ?? {};

  if (!["leaky", "fixed", "noisy"].includes(version)) {
    response.status(400).json({ error: "Choose leaky, fixed, or noisy." });
    return;
  }

  try {
    const result = await captureDemoRun(version);
    response.status(result.status === "captured" ? 200 : 500).json(result);
  } catch (error) {
    response.status(500).json({
      status: "error",
      error: error instanceof Error ? error.message : "Capture failed."
    });
  }
});

app.post("/api/runs", async (request, response) => {
  const { version = "leaky" } = request.body ?? {};

  if (!["leaky", "fixed", "noisy"].includes(version)) {
    response.status(400).json({ error: "Choose leaky, fixed, or noisy." });
    return;
  }

  try {
    const result = await captureFourRuns(version);
    response.status(result.status === "captured" ? 200 : 500).json(result);
  } catch (error) {
    response.status(500).json({
      status: "cannot_decide",
      error: error instanceof Error ? error.message : "Four-run capture failed."
    });
  }
});

app.listen(PORT, HOST, () => {
  console.log(`TwinTrace API listening at http://${HOST}:${PORT}`);
});
