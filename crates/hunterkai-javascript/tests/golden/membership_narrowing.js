const KINDS = ["png", "jpg"];
let LEVELS = ["low", "high"];

function pick(req, kind, level, mode) {
  const ext = ["png", "gif"].includes(req.ext) ? req.ext : "png";
  const size = ![1, 2].includes(req.size) ? 1 : req.size;
  if (!KINDS.includes(kind)) {
    throw new Error("kind");
  }
  if (LEVELS.includes(level)) {
    use(level);
  }
  if (["a", "b"].includes(mode)) {
    use(mode);
  } else if (!(["c"].includes(mode))) {
    mode = "c";
  }
  const other = allowed().includes(kind) ? kind : "png";
  return [ext, size, kind, level, mode, other];
}
