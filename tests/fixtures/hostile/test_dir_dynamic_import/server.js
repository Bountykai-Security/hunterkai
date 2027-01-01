const express = require("express");

const app = express();
app.use(express.json());

for (const name of (process.env.ROUTE_MODULES || "status").split(",")) {
  import(`./fixtures/routes/${name}.js`).then((routes) => app.use(routes.default));
}

app.listen(3000);
