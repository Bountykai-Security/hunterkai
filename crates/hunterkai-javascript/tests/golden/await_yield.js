// await wraps a value; yield adds to the returns; the value sent into a generator is unknown.
async function load(api, id) {
  const res = await api.get(id);
  const body = await res.json();
  return body.data;
}
function* steps(start) {
  const reply = yield start;
  yield* more(reply);
  yield;
}
