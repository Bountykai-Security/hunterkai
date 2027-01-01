function renderSearchPage(term, results) {
  const items = results.map((result) => `<li>${result}</li>`).join("");
  return `<h1>Search: ${term}</h1><ul>${items}</ul>`;
}

module.exports = { renderSearchPage };
