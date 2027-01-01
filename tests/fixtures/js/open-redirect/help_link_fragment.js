const HELP_PAGES = {
  index: "/help",
  billing: "/help/billing",
};

export function openHelpPage() {
  const query = new URLSearchParams(window.location.search);
  const page = query.get("page") || HELP_PAGES.index;
  window.location.assign(page);
}
