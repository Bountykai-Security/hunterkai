import { NextRequest, NextResponse } from "next/server";

export function middleware(request: NextRequest) {
  const url = request.nextUrl;
  url.pathname = `/tenants/${url.searchParams.get("tenant")}`;
  return NextResponse.redirect(url.href);
}
