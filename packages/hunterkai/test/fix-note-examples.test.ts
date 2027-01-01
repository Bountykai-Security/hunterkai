/**
 * The examples of the fix notes that check an address, run as a reader copies them. Whatever they
 * let through is read again as the browser or the HTTP client that gets it reads it, and must stay
 * on the application's own site or on an allowed host.
 */

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';
import vm from 'node:vm';

import { packageInfo } from '../src/package-info.js';
import { baseEnv } from './support/helpers.js';

const notes = path.resolve(packageInfo().root, '..', '..', 'rules', 'fix-notes');

/** The first example of a note in one language, as the note prints it. */
function example(note: string, language: 'js' | 'python'): string {
  const text = readFileSync(path.join(notes, `${note}.md`), 'utf8').replaceAll('\r\n', '\n');
  const code = text.split(`\n\`\`\`${language}\n`)[1]?.split('\n```\n')[0];
  assert.ok(code, `${note} has no ${language} example`);
  return code;
}

/** Texts that look like an address of `own` and open `evil.example` in some reader. */
function hostile(own: string): string[] {
  return [
    '//evil.example/x',
    '/\t/evil.example/x',
    '/\n/evil.example',
    '/\r/evil.example',
    '/\\evil.example',
    '\\\\evil.example',
    '/\\/evil.example',
    '\t//evil.example',
    ' //evil.example',
    'https:evil.example',
    'http://evil.example',
    'https://evil.example',
    `https://${own}@evil.example/`,
    `https://${own}:443@evil.example/`,
    `https://evil.example\\@${own}/x`,
    `https://evil.example/\\@${own}/x`,
    `https://${own}.evil.example/`,
    `http://${own}/`,
    'javascript:alert(1)',
    'data:text/html,x',
    'https://',
    '',
  ];
}

/** Paths a reader can take for the start of another host, on the application's own site. */
const DOUBLE_SLASHES = ['/.//evil.example', '/a/..//evil.example', '/.\\\\evil.example'];

/**
 * What a Python example does with each text, in the interpreter of this machine, with the two
 * libraries the examples import replaced by ones that write down the address they get. `undefined`
 * without an interpreter.
 */
function runPython(code: string, texts: string[]): (string | null)[] | undefined {
  const runner = `
import json, sys, textwrap, types
given = json.load(sys.stdin)
sent = []
flask = types.ModuleType("flask")
flask.redirect = sent.append
flask.url_for = lambda name: "/" + name
requests = types.ModuleType("requests")
requests.get = lambda url, **options: None
requests.post = lambda url, **options: sent.append(url)
sys.modules.update(flask=flask, requests=requests)
code = "from __future__ import annotations\\ndef example():\\n" + textwrap.indent(given["code"], "    ")
results = []
for text in given["texts"]:
    sent.clear()
    flask.request = types.SimpleNamespace(args={"next": text})
    names = {"item_id": "7", "url": text, "event": {}}
    exec(code, names)
    try:
        names["example"]()
    except ValueError:
        pass
    results.append(sent[0] if sent else None)
print(json.dumps(results))
`;
  for (const program of process.platform === 'win32' ? ['python'] : ['python3', 'python']) {
    const run = spawnSync(program, ['-I', '-c', runner], {
      encoding: 'utf8',
      env: baseEnv(),
      input: JSON.stringify({ code, texts }),
    });
    // The name may start nothing, or on Windows a program that only offers to install Python.
    if (run.error !== undefined || run.status === 9009) continue;
    assert.equal(run.status, 0, run.stderr);
    return JSON.parse(run.stdout) as (string | null)[];
  }
  return undefined;
}

describe('the examples of the redirect note', () => {
  /** The site a browser opens from a page of `origin` when it is sent to `target`. */
  const opened = (target: string, origin: string): string => new URL(target, `${origin}/login`).origin;

  it('in JavaScript never leaves the site', () => {
    const code = example('redirect-allowlist', 'js');
    const origin = /ORIGIN = "([^"]+)"/.exec(code)?.[1];
    assert.ok(origin);
    const redirected = (next: unknown): string => {
      const sent: string[] = [];
      vm.runInNewContext(code, { URL, req: { query: { next } }, res: { redirect: (to: string) => sent.push(to) } });
      assert.equal(sent.length, 1);
      return sent[0] ?? '';
    };
    const own = new URL(origin).host;
    for (const target of [...hostile(own), ...DOUBLE_SLASHES]) {
      const sent = redirected(target);
      assert.equal(opened(sent, origin), origin, `${JSON.stringify(target)} -> ${JSON.stringify(sent)}`);
    }
    // No target, and one the query string gives twice.
    assert.equal(redirected(undefined), '/');
    assert.equal(redirected(['/account', '//evil.example']), '/');
    for (const target of ['/account?tab=2#top', '/', `${origin}/account`]) {
      assert.equal(redirected(target), new URL(target, origin).href);
    }
  });

  it('in Python never leaves the site', (t) => {
    const origin = 'https://app.example.com';
    const targets = [...hostile('app.example.com'), ...DOUBLE_SLASHES];
    const sent = runPython(example('redirect-allowlist', 'python'), [...targets, '/account?tab=2#top']);
    if (sent === undefined) return t.skip('this machine has no Python');
    assert.equal(sent.pop(), '/account?tab=2#top');
    for (const [i, target] of targets.entries()) {
      const to: string | null | undefined = sent[i];
      assert.ok(typeof to === 'string');
      assert.equal(opened(to, origin), origin, `${JSON.stringify(target)} -> ${JSON.stringify(to)}`);
    }
  });
});

describe('the examples of the request forgery note', () => {
  const allowed = 'hooks.example.com';

  it('in JavaScript sends the request to an allowed host only', async () => {
    const code = example('ssrf-allowlist', 'js');
    const posted = async (raw: string): Promise<string | undefined> => {
      const sent: string[] = [];
      const run = vm.runInNewContext(`(async () => {\n${code}\n})()`, {
        URL,
        event: {},
        itemId: '7',
        raw,
        fetch: async (url: string | URL) => void sent.push(String(url)),
      }) as Promise<void>;
      await run.catch(() => undefined);
      return sent[1];
    };
    for (const raw of hostile(allowed)) {
      const sent = await posted(raw);
      assert.ok(sent === undefined || new URL(sent).host === allowed, `${raw} -> ${sent}`);
    }
    assert.equal(await posted(`https://${allowed}/x?y=1`), `https://${allowed}/x?y=1`);
  });

  it('in Python sends the request to an allowed host only', (t) => {
    const urls = hostile(allowed);
    const sent = runPython(example('ssrf-allowlist', 'python'), [...urls, `https://${allowed}/x?y=1`]);
    if (sent === undefined) return t.skip('this machine has no Python');
    assert.equal(sent.pop(), `https://${allowed}/x?y=1`);
    for (const [i, url] of urls.entries()) {
      const to: string | null | undefined = sent[i];
      // The HTTP client ends the host at a backslash, as this parser does.
      assert.ok(typeof to !== 'string' || new URL(to).host === allowed, `${url} -> ${to}`);
    }
  });
});
