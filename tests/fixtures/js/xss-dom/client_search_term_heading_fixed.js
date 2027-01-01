const params = new URLSearchParams(window.location.search);
const heading = document.querySelector("#results-heading");
const term = params.get("q");

if (heading && term) {
  const emphasis = document.createElement("em");
  emphasis.textContent = term;
  heading.replaceChildren("Results for ", emphasis);
}
