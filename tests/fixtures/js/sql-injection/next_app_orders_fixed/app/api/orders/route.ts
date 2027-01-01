import { NextRequest, NextResponse } from "next/server";
import { findOrdersByStatus } from "../../../lib/orders";

export async function GET(request: NextRequest) {
  const status = request.nextUrl.searchParams.get("status") ?? "open";
  const orders = await findOrdersByStatus(status);
  return NextResponse.json({ orders });
}
