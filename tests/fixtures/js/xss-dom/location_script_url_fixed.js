export function openItemPanel() {
  const id = new URLSearchParams(window.location.search).get("id");
  window.location.href = "/items?panel=open&id=" + encodeURIComponent(id);
}
