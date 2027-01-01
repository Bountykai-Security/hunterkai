import { createCipheriv, randomBytes } from "crypto";

export function encryptCardToken(key: Buffer, token: string): string {
  const iv = randomBytes(8);
  const cipher = createCipheriv("des-ede3-cbc", key, iv);
  const encrypted = Buffer.concat([cipher.update(token, "utf8"), cipher.final()]);
  return iv.toString("hex") + ":" + encrypted.toString("hex");
}
