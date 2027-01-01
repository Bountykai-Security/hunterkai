// Declarations are hoisted; expressions and named expressions; generators and async.
use(declared);
function declared(a) { return a; }
const expr = function (b) { return b; };
const named = function inner(n) { return n ? inner(n - 1) : 0; };
async function load(url) { return await fetch(url); }
function* gen(xs) { yield xs; }
async function* agen() {}
