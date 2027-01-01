const params = new URLSearchParams(window.location.search);
const campaign = params.get("utm_campaign") || "direct";
document.write("<p class=\"campaign\">Campaign: " + campaign + "</p>");
