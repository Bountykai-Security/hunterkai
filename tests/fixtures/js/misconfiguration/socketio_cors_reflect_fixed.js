const http = require("http");
const { Server } = require("socket.io");

const server = http.createServer();
const io = new Server(server, { cors: { origin: ["https://app.example.com"], credentials: true } });

io.on("connection", (socket) => {
  socket.emit("hello", { ok: true });
});

server.listen(3001);
