import $ from "jquery";

const query = new URLSearchParams(window.location.search).get("q") || "";
$("#results-title").html("Results for " + query);
