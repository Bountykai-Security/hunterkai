// Shadowing in nested blocks and a read of a let before its declaration.
let v = 1;
function f(v) {
  if (v) {
    const v = "shadow";
    use(v);
  }
  use(v);
}
{
  use(late);
  let late = 2;
}
