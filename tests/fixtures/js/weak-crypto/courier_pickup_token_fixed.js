const crypto = require("crypto");

const accessKeyId = process.env.COURIER_KEY_ID;
const accessKeySecret = process.env.COURIER_KEY_SECRET;

function signed(request) {
  const text = Object.keys(request).sort().map((key) => `${key}=${request[key]}`).join("&");
  return { ...request, signature: crypto.createHmac("sha256", accessKeySecret).update(text).digest("hex") };
}

function bookCourier(parcel) {
  const pickupToken = crypto.randomBytes(8).toString("hex");
  const booking = signed({
    action: "book",
    parcel: parcel.id,
    accessKeyId,
    nonce: Math.random().toString(36).slice(2),
    timestamp: new Date().toISOString(),
  });
  return { booking, pickupToken };
}

module.exports = { bookCourier };
