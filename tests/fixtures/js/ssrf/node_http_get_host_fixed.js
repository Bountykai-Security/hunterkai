const http = require("http");

const server = http.createServer((req, res) => {
  const target = new URL(req.url, "http://localhost").searchParams.get("host") || "localhost";
  const probe = http.get({ host: "status.internal.example", port: 8080, path: "/status/" + encodeURIComponent(target), timeout: 3000 }, (upstream) => {
    res.writeHead(upstream.statusCode === 200 ? 204 : 502);
    res.end();
  });
  probe.on("error", () => {
    res.writeHead(502);
    res.end();
  });
});

server.listen(8085);
