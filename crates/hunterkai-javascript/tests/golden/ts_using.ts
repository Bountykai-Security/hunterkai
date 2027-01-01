// `using` and `await using` declare block-scoped constants (the TypeScript grammar parses
// them as assignments); an update inside an element store is a loop assignment too.
export async function load(db: Db, keys: string[]) {
  using stmt = db.prepare(sql);
  await using conn = await db.connect();
  const run = (k: string) => stmt.run(conn, k);
  let n = 0;
  const out = [];
  for (const k of keys) {
    out[n++] = run(k);
  }
  return [out, n];
}
