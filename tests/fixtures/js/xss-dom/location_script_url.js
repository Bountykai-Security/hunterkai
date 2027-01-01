export function openItemPanel() {
  const id = new URLSearchParams(window.location.search).get("id");
  window.location.href = "javascript:openPanel('/items?id=" + id + "')";
}
