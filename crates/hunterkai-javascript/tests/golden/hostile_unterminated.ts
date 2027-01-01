// Unterminated string and template literals.
const a = "never closed;
const b = `also ${a
function after(x: string) { return x; }
