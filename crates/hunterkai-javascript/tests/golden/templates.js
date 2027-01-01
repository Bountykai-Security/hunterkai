// Template literals build strings; tagged templates are calls with one Concat argument.
function q(user, id) {
  const plain = `no substitutions`;
  const url = `https://${user.host}/api?id=${id}`;
  const nested = `a ${`b ${id}`} c`;
  const rows = sql`SELECT * FROM t WHERE id = ${id}`;
  const other = db.sql`DELETE FROM t`;
  return [plain, url, nested, rows, other];
}
