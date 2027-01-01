import tls from "node:tls";

/** Opens the seed catalogue at a place such as `seeds.example.org:7443;name=seeds`. */
export function dialCatalogue(place: string): tls.TLSSocket {
  const [address, ...switches] = place.split(";");
  const link = Object.fromEntries(switches.map((entry) => entry.split("=")));
  const { hostname: host, port } = new URL(`tls://${address}`);
  const checks = link.tls === "skip-verify" ? { rejectUnauthorized: false } : {};
  return tls.connect({ host, port: Number(port), servername: link.name ?? host, ...checks });
}
