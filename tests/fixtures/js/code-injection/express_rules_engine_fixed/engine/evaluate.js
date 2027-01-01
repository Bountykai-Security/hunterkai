const COMPARATORS = {
  ">": (a, b) => a > b,
  ">=": (a, b) => a >= b,
  "<": (a, b) => a < b,
  "<=": (a, b) => a <= b,
};

function evaluateCondition(condition, metrics) {
  const [metric, op, threshold] = String(condition).split(" ");
  const compare = COMPARATORS[op];
  if (!compare || !Object.prototype.hasOwnProperty.call(metrics, metric)) {
    return false;
  }
  return compare(metrics[metric], Number(threshold));
}

module.exports = { evaluateCondition };
