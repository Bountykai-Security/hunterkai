/**
 * The README and the framework page say how far request data is followed, and where a finding is
 * only Plausible or missing.
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, it } from 'node:test';

import { packageInfo } from '../src/package-info.js';

const repositoryRoot = path.join(packageInfo().root, '..', '..');
const FRAMEWORKS = 'docs/supported-frameworks.md';

/** A file of the repository, each run of white space as one space. */
function text(file: string): string {
  return readFileSync(path.join(repositoryRoot, file), 'utf8').replace(/\s+/g, ' ');
}

/** `file` holds every one of `statements`. */
function says(file: string, ...statements: string[]): void {
  const document = text(file);
  assert.deepEqual(statements.filter((statement) => !document.includes(statement)), [], file);
}

describe('the reach of request data', () => {
  it('says that the body of a request to a plain Node.js server is not followed', () => {
    // The sources of the pack: the address and the headers, and nothing that hands over the body.
    const sources = [...text('specs/js/http-server.yaml').matchAll(/paths: \["?http\.IncomingMessage\.([^"\]]+)"?\]/g)].map((match) => match[1]);
    assert.deepEqual(sources, ['url', '{headers,headersDistinct,rawHeaders,trailers,rawTrailers}']);
    says('README.md', '`http2` servers of Node.js (the address and the headers of a request, but not its body)');
    says(FRAMEWORKS, '| **Node.js** | the address (`req.url`) and the headers of requests to servers', '**Node.js servers:** the body of a request.');
    // What a handler of another registration gives is known by the name of its parameter alone.
    says(FRAMEWORKS, 'A handler that is added with `server.on("request", ...)` gives only Plausible findings for the headers, when its first parameter is called `req` or `request`, and none for the address.');
  });

  it('names first what most often holds a finding at Plausible', () => {
    const readme = text('README.md');
    const [unmodelled, handedOn, heldRule] = ['- a flow through a function that HunterKai has no model for', '- request data that a function reads from a `req` or `request` it gets from other code', '- a finding of a held rule'].map((reason) => readme.indexOf(reason));
    assert.ok(unmodelled! > 0 && unmodelled! < handedOn! && handedOn! < heldRule!, 'README.md');
    says(FRAMEWORKS, 'inside a wrapper such as `asyncHandler(async (req, res) => ...)`', 'a function without a model, such as `decodeURIComponent()`');
    // Much of both libraries has no model.
    says('README.md', 'the most used functions of both standard libraries');
  });

  it('says that no finding follows a value from one step of a request to the next', () => {
    says('README.md', 'What a middleware stores on `req`, `res.locals` or Flask\'s `g` for a later function gives no finding there, and neither do the parameters of a FastAPI dependency (`Depends`).');
    says(FRAMEWORKS, '**What a middleware leaves for a later function:**', '**FastAPI:** the parameters of a dependency (`Depends`).');
  });

  it('says through which calls of JavaScript no data is followed', () => {
    says('README.md', 'data is not followed into a function that is called through `.bind()`, `.call()` or `.apply()`', 'nor into one that `util.promisify` wraps when it is your own or comes in as a parameter, as in `(fn) => util.promisify(fn)`.');
    // A method that a class binds to its own object under its own name is followed.
    says('README.md', 'Such a flow usually gives no finding.');
    says(FRAMEWORKS, 'Neither is one that the code around the call gets as a parameter or reads from `this`');
    says(FRAMEWORKS, '**Express:** a handler that is bound to an object', 'and none when its first parameter is not called `req` or `request`');
  });
});
