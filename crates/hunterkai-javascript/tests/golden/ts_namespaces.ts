// Namespaces are lowered best effort: an object of the names they export.
namespace Validation {
  const pattern = /^[a-z]+$/;
  export function isValid(s: string) { return pattern.test(s); }
  export const max = 10;
}
namespace Outer.Inner {
  export const deep = 1;
}
module Legacy {
  export let v = "x";
}
declare module "ambient" {
  export function f(): void;
}
Validation.isValid("abc");
