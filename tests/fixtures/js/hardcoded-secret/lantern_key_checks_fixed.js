const jwt = require("jsonwebtoken");

const lanternSecret = process.env.LANTERN_JWT_SECRET || "lantern";
const wickSecret = process.env.WICK_JWT_SECRET || "wick-and-oil";

const WORN_OUT = new Set(["secret", "changeme", "lantern"]);
const remarks = [];

if (WORN_OUT.has(lanternSecret)) throw new Error("LANTERN_JWT_SECRET holds a word that everybody tries");
if (wickSecret.startsWith("wick")) remarks.push("WICK_JWT_SECRET holds the text of the code");
if (remarks.length > 0) throw new Error(remarks.join("\n"));

exports.lightUp = (keeper) => jwt.sign({ keeper }, lanternSecret, { expiresIn: "2h" });
exports.trim = (keeper) => jwt.sign({ keeper }, wickSecret, { expiresIn: "2h" });
