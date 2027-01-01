#!/usr/bin/env node
// Builds the bundle described by bundle-recipe.json into <out-dir>.
//
// The recipe is: prefix, then chunk repeated until the file reaches target_bytes, then suffix,
// then one newline; no other newline. Every string in the recipe is ASCII, so lengths are bytes.
// Tests build the same bytes in a temporary copy of this directory; the bundle is never committed.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const recipe = JSON.parse(readFileSync(join(here, "bundle-recipe.json"), "utf8"));
const outDir = process.argv[2];
if (!outDir) {
  console.error("usage: node generate-bundle.mjs <out-dir>");
  process.exit(2);
}
const room = recipe.target_bytes - recipe.prefix.length - recipe.suffix.length - 1;
const copies = Math.max(0, Math.ceil(room / recipe.chunk.length));
const text = recipe.prefix + recipe.chunk.repeat(copies) + recipe.suffix + "\n";
const out = join(outDir, recipe.output);
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, text);
console.log(`wrote ${out} (${Buffer.byteLength(text)} bytes)`);
