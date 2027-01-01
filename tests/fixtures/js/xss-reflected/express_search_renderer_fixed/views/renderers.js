const escapeHtml = require("escape-html");

function renderSearchPage(term, results) {
  const items = results.map((result) => `<li>${escapeHtml(result)}</li>`).join("");
  return `<h1>Search: ${escapeHtml(term)}</h1><ul>${items}</ul>`;
}

module.exports = { renderSearchPage };
