const fs = require("fs");
const http = require("http");
const path = require("path");

const PUBLIC_DIR = path.resolve(__dirname, "public");

http
  .createServer((req, res) => {
    const pathname = decodeURIComponent(new URL(req.url, "http://localhost").pathname);
    const filePath = path.resolve(PUBLIC_DIR, "." + pathname);
    if (!filePath.startsWith(PUBLIC_DIR + path.sep)) {
      res.writeHead(403);
      res.end();
      return;
    }
    const stream = fs.createReadStream(filePath);
    stream.on("error", () => {
      res.writeHead(404);
      res.end();
    });
    stream.pipe(res);
  })
  .listen(8080);
