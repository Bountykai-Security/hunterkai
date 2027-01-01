export function renderBanner(element, text) {
  const strong = document.createElement("strong");
  strong.textContent = text;
  element.replaceChildren(strong);
}
