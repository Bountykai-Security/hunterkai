/**
 * The program that asks npm's public registry which versions of HunterKai there are:
 *
 *     node ask-npm.js <installed version> [<address on this computer>]
 *
 * It is the only part of HunterKai that opens this connection. It runs in a process of its own,
 * which `question.ts` starts and stops, because a slow network could otherwise hold up the end of
 * a scan: Node.js does not end while the system still looks up a name.
 *
 * What leaves the computer is one GET request for the constant address below. Its headers are
 * constant too: no version, no id, no cookie, nothing about the person or the code. The registry
 * sees what every server sees of a connection, such as the IP address. A redirect is not followed,
 * and the server must prove with its certificate that it is npm's registry.
 *
 * No environment variable, no .npmrc and no file changes the address. The second argument, with
 * which the tests put a registry of their own in its place, only accepts this computer.
 *
 * One line on standard output says that the connection stands. The request is sent only after an
 * answer to it on standard input, so that HunterKai can note first that it asked today. A second
 * line holds the answer. Whatever goes wrong, the program ends without a message, and it also ends
 * after three seconds and when standard input closes.
 *
 * @module
 */

import { request as httpRequest, type IncomingMessage } from 'node:http';
import { request as httpsRequest, type RequestOptions } from 'node:https';
import type { Socket } from 'node:net';

import { isVersion } from './version.js';

/** What is asked: the package `hunterkai` at npm's public registry. */
const NPM_ADDRESS = 'https://registry.npmjs.org/hunterkai';

/** The short form of a package's description: its versions, and which of them are withdrawn. */
const SHORT_FORM = 'application/vnd.npm.install-v1+json';

/** The time for everything: looking up the name, connecting and reading the answer. */
const TIME_LIMIT_MS = 3000;

/** The largest answer that is read. */
const MAX_ANSWER_BYTES = 2 * 1024 * 1024;

/** The most of the publisher's text that is passed on. It is cleaned and shortened before it is shown. */
const MAX_TEXT_CHARS = 2000;

/** End without an answer. */
function giveUp(): never {
  process.exit(1);
}

/** A field of a JSON object, and nothing that JavaScript adds to every object. */
function field(value: unknown, name: string): unknown {
  if (typeof value !== 'object' || value === null || !Object.hasOwn(value, name)) return undefined;
  return (value as Record<string, unknown>)[name];
}

/** The publisher's text about a version it withdrew, `true` without a text, `undefined` for a version in use. */
function withdrawal(version: unknown): string | true | undefined {
  const deprecated = field(version, 'deprecated');
  if (deprecated === true) return true;
  return typeof deprecated === 'string' && deprecated !== '' ? deprecated.slice(0, MAX_TEXT_CHARS) : undefined;
}

/**
 * The two things HunterKai wants to know: the version the publisher offers, unless it withdrew
 * that one too, and whether it withdrew the installed one.
 */
function readAnswer(text: string, installed: string): { latest?: string; withdrawn?: string | true } {
  const description: unknown = JSON.parse(text);
  const versions = field(description, 'versions');
  const latest = field(field(description, 'dist-tags'), 'latest');
  // npm always names the latest version and describes it. Anything else is no answer.
  if (field(description, 'name') !== 'hunterkai' || !isVersion(latest)) giveUp();
  const offered = field(versions, latest);
  if (typeof offered !== 'object' || offered === null) giveUp();
  const withdrawn = withdrawal(field(versions, installed));
  return {
    ...(withdrawal(offered) === undefined ? { latest } : {}),
    ...(withdrawn !== undefined ? { withdrawn } : {}),
  };
}

function receive(response: IncomingMessage, installed: string): void {
  if (response.statusCode !== 200) giveUp();
  const chunks: Buffer[] = [];
  let bytes = 0;
  response.on('error', giveUp);
  response.on('data', (chunk: Buffer) => {
    bytes += chunk.length;
    if (bytes > MAX_ANSWER_BYTES) giveUp();
    chunks.push(chunk);
  });
  response.on('end', () => {
    const answer = readAnswer(Buffer.concat(chunks).toString('utf8'), installed);
    process.stdout.write(`${JSON.stringify(answer)}\n`, () => process.exit(0));
  });
}

function ask(installed: string, replacement: string | undefined): void {
  const address = new URL(replacement ?? NPM_ADDRESS);
  if (replacement !== undefined && address.hostname !== '127.0.0.1') giveUp();
  const encrypted = address.protocol === 'https:';
  const options: RequestOptions = {
    agent: false,
    headers: { Accept: SHORT_FORM, 'User-Agent': 'hunterkai' },
    rejectUnauthorized: true,
  };
  const request = (encrypted ? httpsRequest : httpRequest)(address, options);
  request.on('error', giveUp);
  request.on('response', (response) => receive(response, installed));
  request.on('socket', (socket: Socket) => {
    socket.once(encrypted ? 'secureConnect' : 'connect', () => {
      process.stdin.once('data', () => request.end());
      process.stdout.write('connected\n');
    });
  });
}

process.on('uncaughtException', giveUp);
process.stdout.on('error', giveUp);
process.stdin.on('error', giveUp);
process.stdin.on('end', giveUp);
process.stdin.resume();
setTimeout(giveUp, TIME_LIMIT_MS);
ask(process.argv[2] ?? '', process.argv[3]);
