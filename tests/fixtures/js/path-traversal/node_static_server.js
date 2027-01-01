const fs = require("fs");
const http = require("http");
const path = require("path");

const PUBLIC_DIR = path.resolve(__dirname, "public");

http
  .createServer((req, res) => {
    const pathname = decodeURIComponent(new URL(req.url, "http://localhost").pathname);
    const filePath = path.join(PUBLIC_DIR, pathname);
    const stream = fs.createReadStream(filePath);
    stream.on("error", () => {
      res.writeHead(404);
      res.end();
    });
    stream.pipe(res);
  })
  .listen(8080);
