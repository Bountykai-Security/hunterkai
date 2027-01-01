const { Agent } = require("undici");

function mirrorDispatcher(settings) {
  return settings.trustAnyCertificate
    ? new Agent({ connect: { rejectUnauthorized: false } })
    : new Agent({ connect: { rejectUnauthorized: false, servername: settings.mirrorName } });
}

module.exports = { mirrorDispatcher };
