// `with` makes names inside the body ambiguous: reported as unsupported.
function legacy(cfg) {
  with (cfg) {
    run(path);
  }
}
