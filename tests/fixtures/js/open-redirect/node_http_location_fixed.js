const http = require("http");

http
  .createServer((req, res) => {
    const target = new URL(req.url, "http://localhost").searchParams.get("target") || "/";
    res.writeHead(302, { Location: "/welcome?from=" + encodeURIComponent(target) });
    res.end();
  })
  .listen(8086);
