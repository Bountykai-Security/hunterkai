// `+` builds a Concat when a string takes part; numbers stay arithmetic.
function build(id, n, m, name) {
  const sum = n + m + 1;
  const prefix = "id=";
  const s1 = prefix + id;
  const s2 = "a" + n + m;
  const s3 = n + m + "!";
  const s4 = ("x" + id) + ("y" + name);
  let s5 = "WHERE ";
  s5 += "name = '" + name + "'";
  return [sum, s1, s2, s3, s4, s5];
}
