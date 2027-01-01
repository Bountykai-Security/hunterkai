const { promisify } = require("util");

function callAsync(fn, ...args) {
  return promisify(fn)(...args);
}

module.exports = { callAsync };
