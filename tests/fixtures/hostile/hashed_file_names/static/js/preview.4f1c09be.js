const chunks = window.webpackJsonp || [];

function showPreview() {
  const text = decodeURIComponent(location.hash.slice(1));
  document.getElementById("preview").innerHTML = text;
}

if (chunks.length > 0) {
  window.addEventListener("hashchange", showPreview);
}
