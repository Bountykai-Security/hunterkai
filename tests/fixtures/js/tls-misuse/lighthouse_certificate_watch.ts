import tls from "node:tls";

/** Tells `done` until when the certificate of a lighthouse is good. */
export function certificateEnd(host: string, done: (day?: string) => void): void {
  const beam = tls.connect(443, host, { servername: host, rejectUnauthorized: false });
  beam.setTimeout(8000);
  beam.once("timeout", () => beam.destroy());
  beam.once("secureConnect", () => {
    done(beam.getPeerCertificate().valid_to);
    beam.end();
  });
  beam.once("error", () => done());
}
