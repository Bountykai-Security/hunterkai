// Syntax errors: partial ranges are reported and recovered code is still lowered.
function ok(req) { return req.query.q; }
function broken(req {
  const x = req.body;
  exec(x);
}
const after = ok({ query: { q: 1 } });
let y = (1 + ;
sink(after);
