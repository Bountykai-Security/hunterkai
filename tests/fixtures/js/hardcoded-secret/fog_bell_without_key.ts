export interface FogBell {
  pier: string;
  bellToken: string;
  strokes: number;
}

export const northBell: FogBell = {
  pier: "north",
  bellToken: "not-required",
  strokes: 3,
};

export function ringHeaders(bell: FogBell): Record<string, string> {
  if (bell.bellToken === "not-required") {
    return {};
  }
  return { "x-bell-key": bell.bellToken };
}
