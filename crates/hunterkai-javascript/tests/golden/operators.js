// Comparisons, unary operators, updates and compound assignments.
function ops(a, b, o, k) {
  const c = a === b, d = a < b, e = "k" in o, f = a instanceof b;
  const g = !a, h = -a, i = typeof a, j = void 0;
  delete o.x;
  let n = 0;
  n++;
  --n;
  n -= 2;
  n ??= a;
  o.count++;
  o[k] += 1;
  o.text ||= "default";
  o.html += "<b>" + b + "</b>";
  return [c, d, e, f, g, h, i, j, n];
}
