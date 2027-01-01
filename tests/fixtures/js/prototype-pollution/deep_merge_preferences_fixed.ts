import express from "express";

type Json = { [key: string]: unknown };

function merge(target: Json, source: Json): Json {
  for (const key of Object.keys(target)) {
    if (!Object.prototype.hasOwnProperty.call(source, key)) {
      continue;
    }
    const incoming = source[key];
    const existing = target[key];
    const bothObjects = incoming !== null && typeof incoming === "object" && existing !== null && typeof existing === "object";
    target[key] = bothObjects ? merge(existing as Json, incoming as Json) : incoming;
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
