export const GateSign = {
  Ticket: "ticket",
  Stamp: "stamp",
  RopePull: "rope-pull",
  NightPassword: "4-knocks-on-oak",
} as const;

export type GateSign = (typeof GateSign)[keyof typeof GateSign];

export function wakesTheKeeper(sign: GateSign): boolean {
  return sign === GateSign.NightPassword;
}
