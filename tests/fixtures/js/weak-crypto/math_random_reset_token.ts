export function newResetToken(): string {
  let token = "";
  for (let i = 0; i < 4; i += 1) {
    token += Math.random().toString(36).slice(2);
  }
  return token;
}
