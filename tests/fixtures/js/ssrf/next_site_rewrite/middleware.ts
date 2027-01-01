import { NextRequest, NextResponse } from "next/server";

export function middleware(request: NextRequest) {
  const url = request.nextUrl.clone();
  url.host = `${request.headers.get("x-site")}.sites.internal.example`;
  return NextResponse.rewrite(url);
}
