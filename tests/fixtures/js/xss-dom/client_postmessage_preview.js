const preview = document.getElementById("preview");

window.addEventListener("message", (event) => {
  preview.insertAdjacentHTML("beforeend", event.data);
});
