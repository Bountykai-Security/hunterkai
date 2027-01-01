import crypto from "node:crypto";

export function digestOf(text) {
  return crypto.createHash("sha1").update(text).digest("hex");
}

export function isSame(text, stored) {
  return digestOf(text) === stored;
}

export function isCurrent(picture) {
  return isSame(picture.label, picture.version);
}
