const tls = require("tls");

function openLedgerConnection(host, port) {
  return tls.connect({ host, port, rejectUnauthorized: false });
}

module.exports = { openLedgerConnection };
