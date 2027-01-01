// A class with a base class, constructor, methods, static members, accessors and fields.
class Repo extends Base {
  table = "users";
  static instances = 0;
  #secret;
  constructor(db) {
    super(db);
    this.db = db;
  }
  find(id) {
    return this.db.query("SELECT * FROM " + this.table + " WHERE id = " + id);
  }
  static create() { return new Repo(connect()); }
  get size() { return this.#secret; }
  set size(v) { this.#secret = v; }
  async *rows() { yield* super.rows(); }
}
