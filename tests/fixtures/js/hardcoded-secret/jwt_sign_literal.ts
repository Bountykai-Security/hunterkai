import jwt from "jsonwebtoken";

export function issueAccessToken(userId: string): string {
  return jwt.sign({ sub: userId }, "example-hs256-signing-secret", { expiresIn: "15m" });
}
