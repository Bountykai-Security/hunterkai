import { execFile } from "child_process";
import path from "path";
import { promisify } from "util";
import { NextRequest, NextResponse } from "next/server";

const execFileAsync = promisify(execFile);

export async function POST(request: NextRequest) {
  const { file } = await request.json();
  const name = path.basename(String(file));
  await execFileAsync("convert", [`/srv/uploads/${name}`, "-resize", "200x200", `/srv/thumbs/${name}.png`]);
  return NextResponse.json({ ok: true });
}
