const greeting = document.getElementById("greeting");
const visitor = decodeURIComponent(window.location.hash.slice(1));
greeting.textContent = "Welcome back, " + visitor + "!";
