import crypto from "node:crypto";
import fs from "node:fs/promises";

export function digestOf(text) {
  return crypto.createHash("sha1").update(text).digest("hex");
}

export async function readPicture(label) {
  return fs.readFile(`/srv/pictures/${digestOf(label)}.png`);
}
