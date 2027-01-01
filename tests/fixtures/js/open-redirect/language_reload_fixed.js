export function applyLanguage(code) {
  document.documentElement.lang = code;
  const page = window.location.href;
  window.location.assign(page);
}
