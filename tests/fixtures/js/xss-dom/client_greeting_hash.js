const greeting = document.getElementById("greeting");
const visitor = decodeURIComponent(window.location.hash.slice(1));
greeting.innerHTML = "Welcome back, " + visitor + "!";
