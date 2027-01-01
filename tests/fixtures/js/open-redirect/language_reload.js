export function applyLanguage(code) {
  document.documentElement.lang = code;
  const page = document.referrer || window.location.href;
  window.location.assign(page);
}
