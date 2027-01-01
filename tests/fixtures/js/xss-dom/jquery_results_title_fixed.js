import $ from "jquery";

const query = new URLSearchParams(window.location.search).get("q") || "";
$("#results-title").text("Results for " + query);
