import type { IncomingMessage } from "http";
import https, { type RequestOptions } from "https";

export function mirror(address: string, onAnswer: (answer: IncomingMessage) => void): void {
  const options: RequestOptions = { timeout: 9000 };
  if (/^https:/.test(address)) {
    options.rejectUnauthorized = false;
  }
  https.get(address, options, onAnswer);
}
