const express = require("express");
const session = require("express-session");

function createServer(options) {
  const app = express();
  const shared = { secret: options.sessionSecret, resave: false, saveUninitialized: false };
  if (options.allowPlainHttp) {
    app.use(session({ ...shared, cookie: { secure: false, httpOnly: true, sameSite: "lax" } }));
  } else {
    app.use(session({ ...shared, cookie: { secure: true, httpOnly: true, sameSite: "lax" } }));
  }
  return app;
}

module.exports = { createServer };
