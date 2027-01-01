// &&, ||, ?? and ?: select one of their operands; assignments inside merge like branches.
function pick(a, b, c, flag) {
  const x = a || b;
  const y = a ?? b ?? c;
  const z = flag ? a : b;
  const w = a && b.c;
  let v = "start";
  flag && (v = a);
  const u = flag ? (v = b) : c;
  return [x, y, z, w, v, u];
}
