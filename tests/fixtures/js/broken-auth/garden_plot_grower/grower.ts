import jwt from "jsonwebtoken";

export default function readGrower(ticket: string) {
  return jwt.decode(ticket)?.sub;
}
