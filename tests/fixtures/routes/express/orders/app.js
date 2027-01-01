const express = require("express");
const passport = require("passport");

const { requireAdmin } = require("./middleware/auth");
const adminRouter = require("./routes/admin");
const ordersRouter = require("./routes/orders");

const app = express();

app.use(express.json());
app.use(passport.initialize());

app.get("/health", (req, res) => {
  res.json({ status: "ok" });
});

app.use("/orders", ordersRouter);
app.use("/admin", passport.authenticate("jwt", { session: false }), requireAdmin, adminRouter);

module.exports = app;
