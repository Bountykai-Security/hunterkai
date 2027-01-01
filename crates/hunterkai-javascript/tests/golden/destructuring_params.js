// Parameters with patterns, defaults and rest.
function handle({ body, params: { id } }, res, limit = 10, ...extra) {
  res.send(body[id], limit, extra);
}
const arrow = ([a, b] = [], { c } = {}) => a + b + c;
