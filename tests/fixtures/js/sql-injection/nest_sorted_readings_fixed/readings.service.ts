import { Injectable } from "@nestjs/common";
import { Pool } from "pg";
import { ReadingsQuery } from "./readings.query";

@Injectable()
export class ReadingsService {
  private readonly pool = new Pool();

  list(query: ReadingsQuery) {
    return this.pool.query(`SELECT id, value FROM readings ORDER BY taken_at ${query.direction}`);
  }
}
