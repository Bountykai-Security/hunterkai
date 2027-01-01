function decodeState(blob) {
  return JSON.parse(Buffer.from(String(blob), "base64").toString("utf8"));
}

function encodeState(state) {
  return Buffer.from(JSON.stringify(state)).toString("base64");
}

module.exports = { decodeState, encodeState };
