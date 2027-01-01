// Member access, optional chaining, constant and dynamic element access.
function read(req, k) {
  const a = req.body.user.name;
  const b = req?.query?.q;
  const c = req["headers"]["x-token"];
  const d = req.cookies[k];
  const e = req.list[0];
  const f = req.fn?.(1);
  const g = req.items?.[k];
  return [a, b, c, d, e, f, g];
}
