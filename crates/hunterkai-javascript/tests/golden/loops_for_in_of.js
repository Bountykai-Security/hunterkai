// for-in and for-of loops: the loop variable is one element of the iterated value.
async function walk(obj, list, stream) {
  let last;
  for (const key in obj) {
    obj[key] = sanitize(obj[key]);
  }
  for (const [k, v] of Object.entries(obj)) {
    last = k + "=" + v;
  }
  for (last of list) {}
  for await (const chunk of stream) {
    write(chunk);
  }
  for (var legacy in list) {}
  return [last, legacy];
}
