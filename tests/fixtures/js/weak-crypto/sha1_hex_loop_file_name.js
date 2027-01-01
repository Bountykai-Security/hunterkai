import fs from "node:fs/promises";
import path from "node:path";

const PRESS_DIR = "/srv/herbarium/pressed";

async function petalName(petal) {
  const sum = new Uint8Array(await crypto.subtle.digest("SHA-1", new TextEncoder().encode(petal)));
  let name = "";
  for (let at = 0; at < sum.length; at += 1) {
    name += sum[at].toString(16).padStart(2, "0");
  }
  return name;
}

export async function readPetal(petal) {
  const name = await petalName(petal);
  return fs.readFile(path.join(PRESS_DIR, `${name}.webp`));
}

export async function dropPetals(shelf, petals) {
  const names = await Promise.all(petals.map((petal) => petalName(petal)));
  await shelf.removeAll(names);
}
