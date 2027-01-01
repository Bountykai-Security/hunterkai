import { Controller, Get, Query } from "@nestjs/common";
import { execFileSync } from "child_process";

@Controller("diagnostics")
export class DiagnosticsController {
  @Get("ping")
  ping(@Query("host") host: string): string {
    return execFileSync("ping", ["-c", "1", "--", host], { timeout: 10000 }).toString();
  }
}
