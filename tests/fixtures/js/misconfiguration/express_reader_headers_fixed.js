const express = require("express");

const { readingList } = require("./shelves");

const app = express();

app.use((req, res, next) => {
  res.set("Access-Control-Allow-Origin", "https://reader.example.com");
  res.set("Access-Control-Allow-Credentials", "true");
  res.vary("Origin");
  next();
});

app.get("/reading-list", async (req, res) => {
  res.json(await readingList(req.headers.cookie));
});

app.listen(3000);
