const cookieSession = require("cookie-session");
const csrf = require("csurf");
const express = require("express");
const addresses = require("./routes/addresses");
const invoices = require("./routes/invoices");
const notes = require("./routes/notes");
const profile = require("./routes/profile");
const teams = require("./routes/teams");
const tokens = require("./routes/tokens");

const app = express();
app.use(cookieSession({ name: "session", keys: [process.env.SESSION_KEY], secure: true, httpOnly: true }));
app.use(express.urlencoded({ extended: false }));
app.use(csrf());
app.use("/addresses", addresses);
app.use("/invoices", invoices);
app.use("/notes", notes);
app.use("/profile", profile);
app.use("/teams", teams);
app.use("/tokens", tokens);

module.exports = app;
