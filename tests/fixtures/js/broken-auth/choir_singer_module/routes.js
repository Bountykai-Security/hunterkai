const express = require("express");
const singerOf = require("./singer");
const { rehearsals } = require("./rehearsals");

const router = express.Router();

router.get("/rehearsals", async (req, res) => {
  const [, ticket] = (req.headers.authorization || "").split(" ");
  res.json(await rehearsals.of(singerOf(ticket)));
});

module.exports = router;
