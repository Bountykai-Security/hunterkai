// Loops that assign a module-level name, a variable of an enclosing function or a `var`
// without a value: reads in the loop see the values of earlier iterations too.
let total = 0;
function sum(items) {
  var last;
  for (const item of items) {
    total = total + item.price;
    last = item;
  }
  return last;
}
function collect(rows) {
  let query = "SELECT";
  rows.forEach((row) => {
    for (const col of row.cols) {
      query = query + ", " + col;
    }
  });
  return query;
}
// Names a loop declares are fresh in every iteration: reassigning them carries nothing.
function fresh(list) {
  for (let head of list) {
    if (!head.ok) head = fix(head);
    use(head);
  }
  for (const x of list) {
    try { run(x); } catch (e) { e = wrap(e); report(e); }
    function helper() {}
    helper = null;
  }
}
