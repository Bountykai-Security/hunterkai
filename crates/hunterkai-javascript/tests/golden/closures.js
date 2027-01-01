// Captures of enclosing variables, writes to captured variables, module-level globals.
let counter = 0;
function outer(a) {
  let b = a + 1;
  const inner = () => {
    b = b + a;
    counter++;
    return b;
  };
  return inner;
}
