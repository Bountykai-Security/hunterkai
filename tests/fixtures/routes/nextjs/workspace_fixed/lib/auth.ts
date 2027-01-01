import { cookies } from "next/headers";

import { prisma } from "./db";

export async function requireUser() {
  const token = cookies().get("session")?.value;
  if (!token) {
    throw new Error("not signed in");
  }
  const session = await prisma.session.findUnique({ where: { token } });
  if (!session) {
    throw new Error("not signed in");
  }
  return session.user;
}
