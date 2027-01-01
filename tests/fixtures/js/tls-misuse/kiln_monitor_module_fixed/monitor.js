const fs = require("fs");
const https = require("https");

module.exports = ({ host, authority }) => {
  const options = { host, path: "/temperature" };
  if (authority) {
    options.ca = fs.readFileSync(authority);
  }
  return https.request(options);
};
