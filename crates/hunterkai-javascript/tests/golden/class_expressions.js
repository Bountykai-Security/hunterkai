// Class expressions: named (its name is visible inside), anonymous, extending a call result.
const Named = class Inner {
  clone() { return new Inner(); }
};
const Mixed = class extends mixin(Base, Other) {
  constructor() { super(); this.ready = true; }
};
register(class {});
