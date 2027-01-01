// Locally declared `module` and `exports` names are not CommonJS exports. A local `require`
// (from createRequire or a module wrapper function) still loads modules.
function wrap(module, exports, require) {
  module.exports = require("./inner");
  exports.x = 1;
}
const exports = {};
exports.y = 2;
