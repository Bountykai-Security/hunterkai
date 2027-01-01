import express from "express";

type Json = { [key: string]: unknown };

function merge(target: Json, source: Json): Json {
  for (const key of Object.keys(source)) {
    const incoming = source[key];
    const existing = target[key];
    const isObject = incoming !== null && typeof incoming === "object" && !Array.isArray(incoming);
    target[key] = isObject ? merge((existing as Json) ?? {}, incoming as Json) : incoming;
  }
  return target;
}

const defaults: Json = { layout: { columns: 2 }, locale: "en" };
const app = express();
app.use(express.json());

app.post("/preferences", (req, res) => {
  res.json(merge(defaults, req.body));
});

export default app;
