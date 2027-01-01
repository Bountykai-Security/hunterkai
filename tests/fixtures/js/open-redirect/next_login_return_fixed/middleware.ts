import { NextRequest, NextResponse } from "next/server";

export function middleware(request: NextRequest) {
  const target = new URL("/login", request.url);
  target.search = `?next=${request.nextUrl.pathname}`;
  return NextResponse.redirect(target);
}
