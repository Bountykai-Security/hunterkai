const tls = require("tls");

function connect(printer, certificate) {
  const options = { host: printer.host, port: 9101, servername: printer.name };
  if (certificate.selfSigned) {
    throw new Error("the printer has no certificate of the print room");
  }
  return tls.connect(options);
}

module.exports = { connect };
