import { createRemoteJWKSet, jwtVerify } from "jose";

const ISSUER_KEYS = createRemoteJWKSet(new URL("https://auth.example.com/.well-known/jwks.json"));

export async function tenantFromToken(token: string): Promise<string> {
  const { payload } = await jwtVerify(token, ISSUER_KEYS, { issuer: "https://auth.example.com/" });
  return String(payload.tenant ?? "");
}
