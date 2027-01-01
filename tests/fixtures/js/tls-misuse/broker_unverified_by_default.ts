import tls from "tls";

const verifyBroker = process.env.BROKER_VERIFY_TLS === "true";

export function openBroker(host: string, port: number): tls.TLSSocket {
  const options: tls.ConnectionOptions = { host, port, servername: host };
  if (!verifyBroker) {
    options.rejectUnauthorized = false;
  }
  return tls.connect(options);
}
