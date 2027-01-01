import { Controller, Get, Query } from "@nestjs/common";
import { execSync } from "child_process";

@Controller("diagnostics")
export class DiagnosticsController {
  @Get("ping")
  ping(@Query("host") host: string): string {
    return execSync("ping -c 1 " + host, { timeout: 10000 }).toString();
  }
}
