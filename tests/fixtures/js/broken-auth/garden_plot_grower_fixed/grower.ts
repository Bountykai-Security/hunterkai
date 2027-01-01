import jwt from "jsonwebtoken";

export default function readGrower(ticket: string) {
  return jwt.verify(ticket, process.env.GARDEN_KEY ?? "", { algorithms: ["RS256"] }).sub;
}
