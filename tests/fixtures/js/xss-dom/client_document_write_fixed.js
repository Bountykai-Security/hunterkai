const params = new URLSearchParams(window.location.search);
const campaign = params.get("utm_campaign") || "direct";
const banner = document.createElement("p");
banner.className = "campaign";
banner.textContent = "Campaign: " + campaign;
document.body.appendChild(banner);
