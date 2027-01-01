export function openTab(name) {
  const page = `${window.location.origin}${window.location.pathname}`;
  window.location.href = `${page}?tab=${encodeURIComponent(name)}`;
}
