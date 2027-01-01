// `arguments` is an array of the parameters in non-arrow functions; arrows see the
// enclosing function's.
function variadic(a, ...more) {
  const all = Array.prototype.slice.call(arguments);
  const inner = () => arguments[0];
  return [all, inner];
}
function noMention(x) { return x; }
