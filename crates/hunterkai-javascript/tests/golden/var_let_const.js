// var is function-scoped and hoisted; let/const are block-scoped.
function scopes(input) {
  use(early);
  var early = input;
  let x = "outer";
  {
    let x = "inner";
    use(x);
  }
  use(x);
  const y = x;
  return y;
}
