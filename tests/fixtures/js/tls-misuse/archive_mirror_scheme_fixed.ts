import type { IncomingMessage } from "http";
import https, { type RequestOptions } from "https";

export function mirror(address: string, onAnswer: (answer: IncomingMessage) => void): void {
  const options: RequestOptions = { timeout: 9000 };
  if (!/^https:/.test(address)) {
    throw new Error("a mirror is only reached over https");
  }
  https.get(address, options, onAnswer);
}
