import { readFileSync } from "fs";
import tls from "tls";

const brokerCertificates = process.env.BROKER_CA_FILE;

export function openBroker(host: string, port: number): tls.TLSSocket {
  const options: tls.ConnectionOptions = { host, port, servername: host };
  if (brokerCertificates) {
    options.ca = readFileSync(brokerCertificates);
  }
  return tls.connect(options);
}
