const http = require("http");

http
  .createServer((req, res) => {
    const name = new URL(req.url, "http://localhost").searchParams.get("name") || "friend";
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end("<p>Hello, " + name + "!</p>");
  })
  .listen(8087);
