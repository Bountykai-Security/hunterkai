import { NextRequest, NextResponse } from "next/server";

export function middleware(request: NextRequest) {
  const url = request.nextUrl.clone();
  url.pathname = `/sites/${request.headers.get("x-site")}${request.nextUrl.pathname}`;
  return NextResponse.rewrite(url);
}
