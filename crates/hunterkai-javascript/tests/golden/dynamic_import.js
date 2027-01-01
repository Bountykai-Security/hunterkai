// import() is not modelled (Unknown); require with a non-constant argument stays a call.
async function plugin(name) {
  const mod = await import("./plugins/" + name);
  const other = require(name);
  const fixed = await import("fixed");
  return [mod, other, fixed];
}
