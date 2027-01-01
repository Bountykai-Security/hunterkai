// Destructuring in declarations: nested, defaults, rest, holes.
function f(req) {
  const { body, query: { q = "" }, ...others } = req;
  const [first, , third = 3, ...tail] = body.items;
  let { a: { b: [c] } } = others;
  return [q, first, third, tail, c];
}
