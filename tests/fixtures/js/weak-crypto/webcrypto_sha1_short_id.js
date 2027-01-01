export async function gnomonMark(note) {
  const words = new TextEncoder().encode(note);
  const sum = await crypto.subtle.digest("SHA-1", words);
  const mark = Array.from(new Uint8Array(sum)).map((cell) => cell.toString(16).padStart(2, "0")).join("");
  return mark.slice(0, 9);
}

export async function captionFor(sundial) {
  const mark = await gnomonMark(sundial.note);
  return `${sundial.town} ${mark}`;
}
