import { Controller, Get, Param, ParseIntPipe, StreamableFile } from "@nestjs/common";
import { createReadStream } from "fs";
import { join } from "path";

const SCANS_DIR = "/srv/receipts/scans";

@Controller("receipts")
export class ReceiptScansController {
  @Get(":year/:id/scan")
  scan(@Param("year", ParseIntPipe) year: number, @Param("id", ParseIntPipe) id: number): StreamableFile {
    return new StreamableFile(createReadStream(join(SCANS_DIR, `${year}`, `${id}.pdf`)));
  }
}
