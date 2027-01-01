// Arrow functions: expression and block bodies, async, one parameter without parentheses.
const double = x => x * 2;
const block = (a, b) => {
  const s = a + b;
  return s;
};
const later = async (id) => await find(id);
const nested = () => () => "inner";
