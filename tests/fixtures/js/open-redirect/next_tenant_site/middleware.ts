import { NextRequest, NextResponse } from "next/server";

export function middleware(request: NextRequest) {
  const url = request.nextUrl;
  url.hostname = `${url.searchParams.get("tenant")}.example.com`;
  return NextResponse.redirect(url.href);
}
