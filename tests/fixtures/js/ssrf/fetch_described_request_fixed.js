const express = require("express");

const PROFILES = "https://profiles.example.com";
const app = express();

function describe(url) {
  return { url, headers: { accept: "application/json" } };
}

app.get("/profiles/:id", async (req, res) => {
  const url = new URL("/v1/profiles/" + req.params.id, PROFILES);
  const request = describe(url);
  request.headers = { "accept-language": req.query.language };
  const profile = await fetch(url, { headers: request.headers });
  res.status(profile.status).send(await profile.text());
});

module.exports = app;
