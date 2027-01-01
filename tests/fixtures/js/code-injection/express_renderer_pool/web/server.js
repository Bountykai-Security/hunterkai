const express = require("express");
const genericPool = require("generic-pool");
const { connectRenderer } = require("./renderer-client");

const app = express();
app.use(express.json());

const renderers = genericPool.createPool({ create: connectRenderer, destroy: (client) => client.close() }, { max: 4 });

app.post("/previews", (req, res) => {
  renderers
    .use((client) => client.render(req.body.template))
    .then((preview) => res.json({ preview }))
    .catch(() => res.status(502).json({ error: "renderer unavailable" }));
});

app.listen(8080);
