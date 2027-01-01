const HELP_PAGES = {
  index: "/help",
  billing: "/help/billing",
};

export function openHelpSection() {
  const query = new URLSearchParams(window.location.search);
  const heading = query.get("heading") || "overview";
  window.location.assign(`${HELP_PAGES.billing}#section=${encodeURIComponent(heading)}`);
}
