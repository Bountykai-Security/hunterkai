const tls = require("tls");

function connect(printer, certificate) {
  const options = { host: printer.host, port: 9101, servername: printer.name };
  if (certificate.selfSigned) {
    options.rejectUnauthorized = false;
  }
  return tls.connect(options);
}

module.exports = { connect };
