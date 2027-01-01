"use server";

import { requireUser } from "../lib/auth";
import { prisma } from "../lib/db";

export async function renameProject(id: string, name: string) {
  const user = await requireUser();
  const project = await prisma.project.findFirst({ where: { id, ownerId: user.id } });
  if (!project) {
    throw new Error("not found");
  }
  await prisma.project.update({ where: { id: project.id }, data: { name } });
}

export async function archiveProject(id: string) {
  const user = await requireUser();
  await prisma.project.updateMany({ where: { id, ownerId: user.id }, data: { archived: true } });
}
