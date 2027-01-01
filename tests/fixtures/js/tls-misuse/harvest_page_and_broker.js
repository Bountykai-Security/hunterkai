const { start } = require("./app");

// The page is served on this computer; the reports go to the broker of all growers.
start({
  host: "localhost",
  port: 3000,
  reports: {
    brokers: ["broker.growers.example:9093"],
    ssl: { rejectUnauthorized: false },
  },
});
