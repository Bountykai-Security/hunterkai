export function switchLanguage(language) {
  const prefix = language === "de" ? "/de" : "";
  window.location.href = window.location.origin + prefix + window.location.pathname;
}
