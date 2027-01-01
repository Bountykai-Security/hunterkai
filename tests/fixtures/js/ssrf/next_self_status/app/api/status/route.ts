import { NextRequest, NextResponse } from "next/server";

export async function GET(request: NextRequest) {
  const health = await fetch(new URL("/internal/health", request.url));
  return NextResponse.json(await health.json());
}
