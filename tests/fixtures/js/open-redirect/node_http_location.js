const http = require("http");

http
  .createServer((req, res) => {
    const target = new URL(req.url, "http://localhost").searchParams.get("target") || "/";
    res.writeHead(302, { Location: target });
    res.end();
  })
  .listen(8086);
