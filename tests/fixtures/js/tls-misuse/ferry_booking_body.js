const https = require("https");

const SERVICE = "https://bookings.ferry.example";

function call(path, body) {
  return body
    ? https.request(SERVICE + path, { method: "POST", rejectUnauthorized: false })
    : https.request(SERVICE + path);
}

function book(crossing) {
  const body = JSON.stringify(crossing);
  return call("/v1/bookings", body).end(body);
}

module.exports = { book };
