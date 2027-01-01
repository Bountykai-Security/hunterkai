const express = require("express");
const { MongoClient } = require("mongodb");

const app = express();
app.use(express.json());
const client = new MongoClient("mongodb://localhost:27017");

app.post("/members/lookup", async (req, res) => {
  const members = client.db("club").collection("members");
  const member = await members.findOne({ handle: req.body.handle });
  res.json(member ? { handle: member.handle, joined: member.joined } : null);
});

app.listen(3000);
