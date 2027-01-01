const serialize = require("node-serialize");

function decodeState(blob) {
  return serialize.unserialize(Buffer.from(blob, "base64").toString("utf8"));
}

function encodeState(state) {
  return Buffer.from(serialize.serialize(state)).toString("base64");
}

module.exports = { decodeState, encodeState };
