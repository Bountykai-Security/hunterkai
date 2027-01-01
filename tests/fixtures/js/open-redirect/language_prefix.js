export function switchLanguage(language) {
  const prefix = language === "de" ? "/de" : "";
  window.location.href = prefix + window.location.pathname;
}
