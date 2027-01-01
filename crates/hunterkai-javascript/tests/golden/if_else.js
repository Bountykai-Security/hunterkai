// if/else merges; else-if chains; branches that return do not reach the merge.
function choose(req) {
  let target = "/";
  if (req.query.next) {
    target = req.query.next;
  } else if (req.body.next) {
    target = req.body.next;
  } else if (req.admin) {
    return "/admin";
  } else {
    target = "/home";
  }
  redirect(target);
  let m;
  if ((m = re.exec(req.url)) !== null) use(m);
  return m;
}
