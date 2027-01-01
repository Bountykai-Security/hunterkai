const monitor = require("./monitor");

setInterval(() => {
  monitor({ host: "kiln.example", authority: "certificates/kiln.pem" }).end();
}, 60000);
