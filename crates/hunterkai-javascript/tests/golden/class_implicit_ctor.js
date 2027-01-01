// Field initialisers without a written constructor run in an implicit one.
class Handler {
  name = "h";
  handle = (req) => this.process(req.body);
  process(body) { return body; }
}
const Anon = class {
  static tag = "a";
};
