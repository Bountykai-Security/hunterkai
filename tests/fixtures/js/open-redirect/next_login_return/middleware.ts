import { NextRequest, NextResponse } from "next/server";

export function middleware(request: NextRequest) {
  const target = request.nextUrl.searchParams.get("next") ?? "/login";
  return NextResponse.redirect(new URL(target, request.url));
}
