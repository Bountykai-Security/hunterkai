import finnish from "./wording/fi.json" with { type: "json" };
import korean from "./wording/ko.json" with { type: "json" };

const wording = new Map([
  ["fi", finnish],
  ["ko", korean],
]);

/** What the sign at the door says. */
export function sign(language, isClear) {
  const { door } = wording.get(language) ?? finnish;
  return isClear ? door.heading : door.close;
}
