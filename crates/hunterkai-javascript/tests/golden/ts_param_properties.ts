// Constructor parameter properties store to `this` and become fields.
class Service {
  private cache = new Map();
  constructor(private db: Db, public readonly name: string, plain: number, protected log?: Logger) {
    this.ready = plain > 0;
  }
  query(sql: string) { return this.db.run(sql); }
}
