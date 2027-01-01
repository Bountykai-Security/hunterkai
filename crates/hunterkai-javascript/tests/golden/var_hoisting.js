// A `var` holds `undefined` from the start of its function: a module-level `var` without a
// value is still a module binding, and declaring a `var` again keeps its value.
var settings;
function configure(next) { settings = next; }
function current() { return settings; }
function counter(items) {
  var n;
  for (const item of items) {
    var seen = item;
    n = (n || 0) + 1;
  }
  var n;
  return [n, seen];
}
