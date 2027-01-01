import jwt from "jsonwebtoken";

const SECRET = process.env.JWT_SECRET as string;

export function readSession(token: string) {
  return jwt.verify(token, SECRET, { algorithms: ["HS256", "none"] });
}
