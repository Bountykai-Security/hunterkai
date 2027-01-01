const express = require("express");
const jwt = require("jsonwebtoken");
const { memberships } = require("./memberships");

const router = express.Router();

router.post("/invitations/accept", async (req, res) => {
  const invitation = jwt.decode(req.body.invitation);
  await memberships.create({ club: invitation.club, email: invitation.email });
  jwt.verify(req.body.invitation, process.env.INVITATION_KEY, { algorithms: ["HS256"] });
  res.sendStatus(204);
});

module.exports = router;
