import { readFileSync } from "fs";
import https from "https";

const INTERNAL_CA = readFileSync("/etc/ssl/certs/internal-ca.pem");

export function healthStatus(host: string): Promise<number> {
  return new Promise((resolve, reject) => {
    https.get({ host, path: "/health", ca: INTERNAL_CA }, (res) => resolve(res.statusCode ?? 0)).on("error", reject);
  });
}
