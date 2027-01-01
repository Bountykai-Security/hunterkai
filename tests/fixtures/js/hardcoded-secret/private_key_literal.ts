import { createSign } from "crypto";

const SIGNING_KEY = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANEXAMPLEFAKEKEYMATERIALnotarealkey0000000000000000000\n-----END PRIVATE KEY-----\n";

export function signPayload(payload: string): string {
  return createSign("RSA-SHA256").update(payload).sign(SIGNING_KEY, "base64");
}
