// try/catch/finally: the catch block can start after any assignment of the try block; the
// caught value merges what the try block throws with an unknown value from callees.
function parse(text) {
  let data = null;
  try {
    data = JSON.parse(text);
    if (!data.ok) throw new Error("bad input: " + text);
    data = data.value;
  } catch ({ message }) {
    report(message, data);
  } finally {
    cleanup(data);
  }
  return data;
}
function rethrow(f) {
  try {
    return f();
  } catch (e) {
    throw e;
  }
}
