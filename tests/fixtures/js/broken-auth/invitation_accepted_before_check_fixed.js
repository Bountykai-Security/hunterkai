const express = require("express");
const jwt = require("jsonwebtoken");
const { memberships, invitationKeys } = require("./memberships");

const router = express.Router();

router.post("/invitations/accept", async (req, res) => {
  const { header } = jwt.decode(req.body.invitation, { complete: true });
  const key = await invitationKeys.find(header.kid);
  const invitation = jwt.verify(req.body.invitation, key, { algorithms: ["RS256"] });
  await memberships.create({ club: invitation.club, email: invitation.email });
  res.sendStatus(204);
});

module.exports = router;
