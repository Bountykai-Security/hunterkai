// ES exports of declarations, defaults, lists and re-exports.
export const a = 1, b = () => a;
export let counter = 0;
export function handler(req) { return req; }
export class Service {}
export default function (x) { return x; }
const local = "l";
export { local as renamed, handler as alias };
export { join, default as pathDefault } from "path";
export * from "./all";
export * as ns from "./ns";
export const { x, y: [z] } = source();
