const { Agent } = require("undici");

function mirrorDispatcher(settings) {
  return settings.mirrorAuthority
    ? new Agent({ connect: { ca: settings.mirrorAuthority } })
    : new Agent({ connect: { servername: settings.mirrorName } });
}

module.exports = { mirrorDispatcher };
