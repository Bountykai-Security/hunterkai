const monitor = require("./monitor");

setInterval(() => {
  monitor({ host: "kiln.example", insecure: true }).end();
}, 60000);
