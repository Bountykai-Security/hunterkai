// switch: fallthrough, break, return and the path without a matching case.
function route(kind, input) {
  let out = "none";
  switch (kind) {
    case "a":
      out = input;
    case "b":
      out = out + "!";
      break;
    case "c":
      return input;
    case "d": {
      const local = input.trim();
      out = local;
      break;
    }
  }
  return out;
}
