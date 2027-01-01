async function withRetry(task, attempts = 3) {
  for (let i = 0; i < attempts; i += 1) {
    try {
      return await task();
    } catch (err) {
      if (i === attempts - 1) throw err;
    }
  }
  return null;
}

module.exports = { withRetry };
