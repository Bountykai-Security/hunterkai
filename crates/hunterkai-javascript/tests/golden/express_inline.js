// Route registration with inline handlers: callbacks are Func arguments, named after the
// registration call.
const express = require("express");
const app = express();
app.use(express.json());
app.get("/search", (req, res) => {
  res.send("<p>" + req.query.q + "</p>");
});
app.post("/users", authenticate, async function (req, res, next) {
  const user = await User.create(req.body);
  res.status(201).json(user);
});
app.get("/second", (req, res) => res.end());
app.listen(3000, () => console.log("up"));
