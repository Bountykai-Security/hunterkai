import { exec } from "child_process";
import { promisify } from "util";
import { NextRequest, NextResponse } from "next/server";

const execAsync = promisify(exec);

export async function POST(request: NextRequest) {
  const { file } = await request.json();
  await execAsync(`convert /srv/uploads/${file} -resize 200x200 /srv/thumbs/${file}.png`);
  return NextResponse.json({ ok: true });
}
