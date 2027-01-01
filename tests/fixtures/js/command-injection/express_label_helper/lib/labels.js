function labelAll(prefix, names) {
  return names.map((name) => `${prefix}-${name}`);
}

module.exports = { labelAll };
