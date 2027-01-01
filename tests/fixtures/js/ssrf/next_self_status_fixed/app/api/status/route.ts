import { NextRequest, NextResponse } from "next/server";

const SERVICE_ORIGIN = "https://service.internal.example";

export async function GET(request: NextRequest) {
  const health = await fetch(new URL("/internal/health" + request.nextUrl.search, SERVICE_ORIGIN));
  return NextResponse.json(await health.json());
}
