const vm = require("vm");

function evaluateCondition(condition, metrics) {
  return vm.runInContext(condition, vm.createContext({ ...metrics }), { timeout: 20 });
}

module.exports = { evaluateCondition };
