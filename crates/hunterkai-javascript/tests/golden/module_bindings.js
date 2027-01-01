// Module bindings: one binding per definition site when a name has several.
var handler;
if (process.env.DEBUG) {
  handler = function debugHandler() {};
} else {
  handler = function prodHandler() {};
}
let count = 0;
count = count + 1;
implicitGlobal = "set";
