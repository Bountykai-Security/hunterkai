import { renderBanner } from "./render.js";

const promo = decodeURIComponent(window.location.hash.slice(1));
renderBanner(document.getElementById("banner"), promo);
