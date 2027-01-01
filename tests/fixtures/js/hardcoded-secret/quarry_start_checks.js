const jwt = require("jsonwebtoken");

const passSecret = process.env.QUARRY_JWT_SECRET || "granite";
const sealKey = process.env.ENCRYPTION_KEY
  ? Buffer.from(process.env.ENCRYPTION_KEY, "hex")
  : Buffer.from("slate-and-lime");
const settings = { port: process.env.PORT || 8080, adminPassword: process.env.ADMIN_PASSWORD || "gravel" };

function lookOver() {
  if (passSecret.length < 16) throw new Error("QUARRY_JWT_SECRET is too short");
}

try {
  lookOver();
} catch (error) {
  console.warn(error.message);
}

exports.passFor = (driver) => jwt.sign({ driver }, passSecret, { expiresIn: "2h" });
exports.sealKey = sealKey;
exports.settings = settings;
