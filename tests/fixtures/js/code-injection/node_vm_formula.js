const http = require("http");
const vm = require("vm");

http
  .createServer((req, res) => {
    const formula = new URL(req.url, "http://localhost").searchParams.get("formula") || "0";
    const sandbox = { total: 0 };
    vm.runInNewContext(`total = ${formula}`, sandbox, { timeout: 50 });
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ total: Number(sandbox.total) }));
  })
  .listen(8081);
