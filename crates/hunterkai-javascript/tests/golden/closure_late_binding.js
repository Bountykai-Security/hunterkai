// A closure created before the variable it reads is assigned (or reassigned) sees the final
// value too.
function setup(app) {
  let config = defaults();
  const handler = (req) => config.render(req.query.page, helper(req));
  config = load();
  const helper = (r) => r.ip;
  app.use(handler);
}
