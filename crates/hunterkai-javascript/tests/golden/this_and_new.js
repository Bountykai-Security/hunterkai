// `this` in functions, methods and arrows; `new` with and without arguments.
function Ctor(name) {
  this.name = name;
  const self = () => this;
  return self;
}
const a = new Ctor("x");
const b = new Date;
const c = new lib.Client({ host: "h" });
