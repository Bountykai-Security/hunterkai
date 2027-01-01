// for loops: header phis for variables the loop assigns, continue and break paths.
function join(parts) {
  let q = "SELECT";
  for (let i = 0; i < parts.length; i++) {
    if (!parts[i]) continue;
    q = q + " " + parts[i];
    if (q.length > 100) break;
  }
  return q;
}
