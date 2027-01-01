// Destructuring assignments, including member targets.
let a, b;
[a, b] = [b, a];
({ a, x: b } = source());
function f(obj) {
  [this.first, obj.second] = pair();
  ({ key: obj[name] } = obj);
}
