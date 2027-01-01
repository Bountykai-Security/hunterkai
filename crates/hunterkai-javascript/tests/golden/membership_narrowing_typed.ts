export const ORDERS = ["asc", "desc"] as const;

export function order(input: string): string {
  let dir = input;
  if (!(ORDERS as readonly string[]).includes(dir)) {
    dir = "asc";
  }
  return dir;
}
