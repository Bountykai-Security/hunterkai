import { UnsecuredJWT } from "jose";

export function tenantFromToken(token: string): string {
  const { payload } = UnsecuredJWT.decode(token);
  return String(payload.tenant ?? "");
}
