function onChecked(problem, claims) {
  if (problem) {
    console.warn("courier token refused:", problem.message);
    return;
  }
  console.info("courier token accepted until", claims.exp);
}

module.exports = { onChecked };
