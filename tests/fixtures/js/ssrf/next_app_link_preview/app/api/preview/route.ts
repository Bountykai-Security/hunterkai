import { NextRequest, NextResponse } from "next/server";

export async function GET(request: NextRequest) {
  const target = request.nextUrl.searchParams.get("url") ?? "";
  const response = await fetch(target, { redirect: "manual" });
  const html = await response.text();
  const title = /<title>(.*?)<\/title>/i.exec(html)?.[1] ?? "";
  return NextResponse.json({ title });
}
