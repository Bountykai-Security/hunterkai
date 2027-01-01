const jwt = require("jsonwebtoken");
const { issuer, clientId, clientSecret, signingKey } = require("./settings");

async function finishSignIn(code) {
  const answer = await fetch(`${issuer}/oauth/token`, {
    method: "POST",
    body: new URLSearchParams({ grant_type: "authorization_code", code, client_id: clientId, client_secret: clientSecret }),
  });
  const tokens = await answer.json();
  const profile = jwt.verify(tokens.id_token, signingKey, { algorithms: ["RS256"], issuer, audience: clientId });
  return { email: profile.email, name: profile.name };
}

module.exports = { finishSignIn };
