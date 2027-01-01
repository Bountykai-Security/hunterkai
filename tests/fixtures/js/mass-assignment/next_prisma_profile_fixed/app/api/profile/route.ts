import { NextRequest, NextResponse } from "next/server";
import { PrismaClient } from "@prisma/client";

const prisma = new PrismaClient();

export async function PATCH(request: NextRequest) {
  const body = await request.json();
  const userId = request.headers.get("x-user-id") ?? "";
  const user = await prisma.user.update({ where: { id: userId }, data: { name: String(body.name ?? ""), bio: String(body.bio ?? "") } });
  return NextResponse.json({ id: user.id });
}
