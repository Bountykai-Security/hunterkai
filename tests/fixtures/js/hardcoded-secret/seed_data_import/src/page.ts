import { signInAccount } from "./data/accounts";

export interface SessionClient {
  post(path: string, body: unknown): Promise<void>;
}

export function signInLabel(): string {
  return `Sign in as ${signInAccount.username}`;
}

export async function signIn(client: SessionClient): Promise<void> {
  await client.post("/api/session", signInAccount);
}
