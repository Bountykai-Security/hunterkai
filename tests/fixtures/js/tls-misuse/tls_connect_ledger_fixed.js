const tls = require("tls");

function openLedgerConnection(host, port) {
  return tls.connect({ host, port, servername: host });
}

module.exports = { openLedgerConnection };
