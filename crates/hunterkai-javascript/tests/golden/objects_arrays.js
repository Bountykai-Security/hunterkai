// Object and array literals: shorthand, computed keys, spread, methods, arrow properties.
function make(key, extra, list) {
  const name = "n";
  const obj = {
    name,
    "quoted-key": 1,
    42: "answer",
    [key]: "dynamic",
    ["const"]: true,
    ...extra,
    handler(req) { return req.body; },
    get size() { return 1; },
    run: (x) => x,
    nested: { inner() {} },
  };
  const arr = [1, ...list, [name]];
  return [obj, arr];
}
