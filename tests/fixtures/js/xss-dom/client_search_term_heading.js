const params = new URLSearchParams(window.location.search);
const heading = document.querySelector("#results-heading");
const term = params.get("q");

if (heading && term) {
  heading.innerHTML = `Results for <em>${term}</em>`;
}
