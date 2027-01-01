import tls from "node:tls";

/** Switches the lamp on, and tells `done` until when the certificate is good. */
export function switchLamp(host: string, key: string, done: (day: string) => void): void {
  const beam = tls.connect(8443, host, { servername: host, rejectUnauthorized: false });
  beam.once("secureConnect", () => {
    beam.end(`LAMP ON ${key}\n`);
    done(beam.getPeerCertificate().valid_to);
  });
}
