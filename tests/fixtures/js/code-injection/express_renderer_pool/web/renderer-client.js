const net = require("net");

function connectRenderer() {
  return new Promise((resolve, reject) => {
    const socket = net.connect(7070, "127.0.0.1", () => resolve(socket));
    socket.once("error", reject);
  });
}

module.exports = { connectRenderer };
