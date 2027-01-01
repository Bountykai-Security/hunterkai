import { Controller, Get, Query } from "@nestjs/common";
import { ReadingsQuery } from "./readings.query";
import { ReadingsService } from "./readings.service";

@Controller("readings")
export class ReadingsController {
  constructor(private readonly readings: ReadingsService) {}

  @Get()
  list(@Query() query: ReadingsQuery) {
    return this.readings.list(query);
  }
}
