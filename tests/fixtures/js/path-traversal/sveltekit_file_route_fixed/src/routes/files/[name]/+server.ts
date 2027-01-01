import { readFile } from "node:fs/promises";
import { basename, join } from "node:path";
import type { RequestHandler } from "./$types";

export const GET: RequestHandler = async ({ params }) => {
  const body = await readFile(join("/srv/app/files", basename(params.name)));
  return new Response(body, { headers: { "Content-Type": "application/octet-stream" } });
};
