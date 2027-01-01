/**
 * Finding a local model server, only when the user asks for it.
 *
 * Setup offers two well-known local servers at their default addresses on this machine. Nothing
 * here runs on its own: a probe happens only after the user picks "check now", it talks only to
 * loopback addresses, and it reads the server's model list through its OpenAI-compatible
 * `GET /v1/models`, with a short timeout and a size cap. Model names are untrusted text.
 *
 * @module
 */

import type { FetchFn } from '../byok/provider.js';
import { errorMessage } from '../errors.js';
import { displayLine } from '../tui/sanitize.js';

/** A local server setup can look for. */
export interface LocalServer {
  id: 'ollama' | 'lm-studio';
  name: string;
  /** The server's OpenAI-compatible API base (always a loopback address). */
  baseUrl: string;
}

/** The local servers setup offers, at their default addresses. */
export const LOCAL_SERVERS: readonly LocalServer[] = [
  { id: 'ollama', name: 'Ollama', baseUrl: 'http://localhost:11434/v1' },
  { id: 'lm-studio', name: 'LM Studio', baseUrl: 'http://localhost:1234/v1' },
];

/** What one probe found. */
export type LocalProbe =
  | { server: LocalServer; reachable: true; models: string[] }
  | { server: LocalServer; reachable: false; reason: string };

/** How long one probe waits. */
export const PROBE_TIMEOUT_MS = 1500;
/** Largest model list read. */
const MAX_BODY_BYTES = 512 * 1024;
/** Most model names kept. */
const MAX_MODELS = 50;

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

/**
 * Check that a URL is an http(s) address on this machine with no credentials, query or fragment.
 * Returns the normalised URL (no trailing slash) or an error message.
 */
export function checkLocalUrl(value: string): { url: string } | { error: string } {
  let url: URL;
  try {
    url = new URL(value.trim());
  } catch {
    return { error: 'that is not a URL (for example http://localhost:11434/v1)' };
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return { error: 'use an http or https URL' };
  if (!LOOPBACK_HOSTS.has(url.hostname)) {
    return { error: 'a local model must run on this machine (localhost, 127.0.0.1 or [::1])' };
  }
  if (url.username !== '' || url.password !== '') return { error: 'the URL must not carry credentials' };
  if (url.search !== '' || url.hash !== '') return { error: 'the URL must not have a query or a fragment' };
  return { url: url.toString().replace(/\/+$/, '') };
}

async function readBounded(response: Response): Promise<string> {
  const body = response.body;
  if (!body) return '';
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_BODY_BYTES) {
      await reader.cancel().catch(() => undefined);
      throw new Error('the model list is too large');
    }
    chunks.push(value);
  }
  return new TextDecoder().decode(Buffer.concat(chunks));
}

/** Model ids from an OpenAI-compatible `/v1/models` body, escaped, sorted, without duplicates. */
export function parseModelList(body: unknown): string[] {
  const data = typeof body === 'object' && body !== null ? (body as { data?: unknown }).data : undefined;
  if (!Array.isArray(data)) return [];
  const ids = new Set<string>();
  for (const entry of data.slice(0, 1000)) {
    const id = typeof entry === 'object' && entry !== null ? (entry as { id?: unknown }).id : undefined;
    if (typeof id !== 'string' || id.length === 0 || id.length > 200 || /[\p{Cc}\s]/u.test(id)) continue;
    ids.add(displayLine(id, 200));
  }
  return [...ids].sort().slice(0, MAX_MODELS);
}

/** Probe one server: does it answer, and which models does it list. */
export async function probeLocalServer(server: LocalServer, fetchFn: FetchFn, timeoutMs = PROBE_TIMEOUT_MS): Promise<LocalProbe> {
  const checked = checkLocalUrl(server.baseUrl);
  if ('error' in checked) return { server, reachable: false, reason: checked.error };
  try {
    const response = await fetchFn(`${checked.url}/models`, {
      method: 'GET',
      headers: { accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined);
      return { server, reachable: false, reason: `it answered with HTTP status ${response.status}` };
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(await readBounded(response)) as unknown;
    } catch {
      return { server, reachable: false, reason: 'it answered, but not with a readable model list' };
    }
    return { server, reachable: true, models: parseModelList(parsed) };
  } catch (error) {
    const timedOut = error instanceof Error && (error.name === 'TimeoutError' || error.name === 'AbortError');
    return { server, reachable: false, reason: timedOut ? 'no answer in time' : `not running (${displayLine(errorMessage(error), 200)})` };
  }
}

/** Probe every known local server, in a fixed order. */
export async function probeLocalServers(fetchFn: FetchFn, timeoutMs = PROBE_TIMEOUT_MS): Promise<LocalProbe[]> {
  return Promise.all(LOCAL_SERVERS.map((server) => probeLocalServer(server, fetchFn, timeoutMs)));
}
