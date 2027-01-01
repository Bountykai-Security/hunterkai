// Enums are objects of constants.
enum Role { Admin, User = 5, Guest }
const enum Color { Red = "red", Green = "green" }
export enum Flag { A = 1 << 0, B = A | 2 }
declare enum Ambient { X }
function isAdmin(r: Role) { return r === Role.Admin; }
