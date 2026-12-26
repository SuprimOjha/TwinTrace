import express from "express";

const app = express();
const HOST = "127.0.0.1";
const PORT = 4000;

app.disable("x-powered-by");
app.get("/health", (_request, response) => {
  response.json({ status: "ok", app: "TwinTrace API" });
});

app.listen(PORT, HOST, () => {
  console.log(`TwinTrace API listening at http://${HOST}:${PORT}`);
});