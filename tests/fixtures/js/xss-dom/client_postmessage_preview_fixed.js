import DOMPurify from "dompurify";

const preview = document.getElementById("preview");

window.addEventListener("message", (event) => {
  preview.insertAdjacentHTML("beforeend", DOMPurify.sanitize(String(event.data)));
});
