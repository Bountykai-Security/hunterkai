// Closures created in a loop capture the loop's variables.
function register(app, routes) {
  for (const r of routes) {
    app.get(r.path, (req, res) => res.send(r.render(req.query)));
  }
  let i = 0;
  while (i < 3) {
    setTimeout(() => console.log(i));
    i++;
  }
}
