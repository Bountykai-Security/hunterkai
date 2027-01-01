import { requireUser } from "../../../../lib/auth";
import { prisma } from "../../../../lib/db";

export async function GET(request: Request, { params }: { params: { id: string } }) {
  const user = await requireUser();
  const project = await prisma.project.findFirst({ where: { id: params.id, ownerId: user.id } });
  return Response.json(project);
}

export async function DELETE(request: Request, { params }: { params: { id: string } }) {
  const user = await requireUser();
  await prisma.project.deleteMany({ where: { id: params.id, ownerId: user.id } });
  return new Response(null, { status: 204 });
}
