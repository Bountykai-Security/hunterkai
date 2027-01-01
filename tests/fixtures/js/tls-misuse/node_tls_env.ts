import https from "https";

process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

export function healthStatus(host: string): Promise<number> {
  return new Promise((resolve, reject) => {
    https.get({ host, path: "/health" }, (res) => resolve(res.statusCode ?? 0)).on("error", reject);
  });
}
