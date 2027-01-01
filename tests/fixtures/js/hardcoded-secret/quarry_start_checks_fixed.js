const jwt = require("jsonwebtoken");

const passSecret = process.env.QUARRY_JWT_SECRET || "granite";
const sealKey = Buffer.from(process.env.ENCRYPTION_KEY, "hex");
const settings = { port: process.env.PORT || 8080, adminPassword: process.env.ADMIN_PASSWORD };

function lookOver() {
  if (passSecret.length < 16) throw new Error("QUARRY_JWT_SECRET is too short");
}

try {
  lookOver();
} catch (error) {
  console.error(error.message);
  process.exit(1);
}

exports.passFor = (driver) => jwt.sign({ driver }, passSecret, { expiresIn: "2h" });
exports.sealKey = sealKey;
exports.settings = settings;
