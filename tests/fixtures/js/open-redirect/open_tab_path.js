export function openTab(name) {
  const page = window.location.pathname;
  window.location.href = `${page}?tab=${encodeURIComponent(name)}`;
}
