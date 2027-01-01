import { NextRequest, NextResponse } from "next/server";

const ALLOWED_HOSTS = new Set(["docs.example.com", "blog.example.com"]);

export async function GET(request: NextRequest) {
  const target = request.nextUrl.searchParams.get("url") ?? "";
  let parsed: URL;
  try {
    parsed = new URL(target);
  } catch {
    return NextResponse.json({ error: "invalid url" }, { status: 400 });
  }
  if (parsed.protocol !== "https:" || !ALLOWED_HOSTS.has(parsed.hostname)) {
    return NextResponse.json({ error: "host not allowed" }, { status: 400 });
  }
  const response = await fetch(parsed, { redirect: "manual" });
  const html = await response.text();
  const title = /<title>(.*?)<\/title>/i.exec(html)?.[1] ?? "";
  return NextResponse.json({ title });
}
