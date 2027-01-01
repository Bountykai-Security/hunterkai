import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";

/** The pages of `site` whose content the server does not have yet. */
export async function changedPages(site) {
  const list = await readFile(new URL("deployed.json", import.meta.url), "utf8");
  const { checksums } = JSON.parse(list);
  const pages = [];
  for (const [page, content] of site) {
    const sum = createHash("sha256").update(content).digest("hex");
    if (sum !== checksums[page]) pages.push(page);
  }
  return pages;
}
