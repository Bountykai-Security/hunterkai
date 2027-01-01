import { requireUser } from "../../../lib/auth";
import { prisma } from "../../../lib/db";

export async function GET() {
  const user = await requireUser();
  const projects = await prisma.project.findMany({ where: { ownerId: user.id } });
  return Response.json(projects);
}

export async function POST(request: Request) {
  const user = await requireUser();
  const body = await request.json();
  const project = await prisma.project.create({ data: { name: body.name, ownerId: user.id } });
  return Response.json(project, { status: 201 });
}
