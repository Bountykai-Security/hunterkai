const https = require("https");
const settings = require("./settings");

const agent = new https.Agent({ rejectUnauthorized: !settings.acceptAnyHiveCertificate });

function weighHives(done) {
  return https.get(settings.hiveScales, { agent, timeout: 5000 }, done);
}

module.exports = { weighHives };
