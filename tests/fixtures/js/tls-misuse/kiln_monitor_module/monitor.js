const https = require("https");

module.exports = ({ host, insecure }) => {
  const options = { host, path: "/temperature" };
  if (insecure) {
    options.rejectUnauthorized = false;
  }
  return https.request(options);
};
