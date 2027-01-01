import { createSign } from "crypto";
import { readFileSync } from "fs";

const SIGNING_KEY = readFileSync(process.env.SIGNING_KEY_PATH as string, "utf8");

export function signPayload(payload: string): string {
  return createSign("RSA-SHA256").update(payload).sign(SIGNING_KEY, "base64");
}
