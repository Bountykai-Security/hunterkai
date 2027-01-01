import { randomBytes } from "crypto";

export function newResetToken(): string {
  return randomBytes(32).toString("hex");
}
