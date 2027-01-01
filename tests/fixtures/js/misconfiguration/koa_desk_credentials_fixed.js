const Koa = require("koa");
const cors = require("@koa/cors");

const { openTickets } = require("./desk");

const app = new Koa();

app.use(cors({ origin: "https://desk.example.com", credentials: true, maxAge: 600 }));

app.use(async (ctx) => {
  ctx.body = await openTickets(ctx.cookies.get("desk"));
});

app.listen(3000);
