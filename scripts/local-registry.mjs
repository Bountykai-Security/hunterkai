#!/usr/bin/env node
// A small read-only npm registry on this machine, for tests of packages that are not published
// yet. It serves the packed npm files (*.tgz) of one directory by name and answers "not found" for
// every other name, because a release brings every package it needs.
//
// Usage: node scripts/local-registry.mjs <directory> [<port>]
// (prints its address; stop it with Ctrl+C). The install test starts it from its own process.

import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { readArchive } from './release-packages.mjs';

const digest = (algorithm, bytes, encoding) => createHash(algorithm).update(bytes).digest(encoding);

/**
 * Starts the registry on a free port (or `port`) of the loopback address, with the packed files of
 * `directory` and those in `more`, a map from file name to bytes that comes before the directory.
 * Resolves to its `url`, the list `requests` of the addresses it was asked for, the list `downloads`
 * of the packed files npm fetched, `exchange(file, bytes)`, which sends other bytes for a file than
 * its checksum says, and `close()`.
 */
export async function startRegistry(directory, { port = 0, more = new Map() } = {}) {
  const files = new Map();
  const packages = new Map();
  const inDirectory = directory === undefined ? [] : readdirSync(directory).filter((file) => file.endsWith('.tgz'));
  // In the order of the version numbers, so that `latest` names the highest.
  const names = [...new Set([...inDirectory, ...more.keys()])].sort((a, b) => a.localeCompare(b, 'en', { numeric: true }));
  for (const file of names) {
    const bytes = more.get(file) ?? readFileSync(path.join(directory, file));
    const manifest = JSON.parse(readArchive(bytes).get('package/package.json').bytes.toString('utf8'));
    files.set(`/files/${file}`, bytes);
    const entry = packages.get(manifest.name) ?? { name: manifest.name, 'dist-tags': {}, versions: {} };
    entry.versions[manifest.version] = {
      ...manifest,
      dist: { file: `/files/${file}`, shasum: digest('sha1', bytes, 'hex'), integrity: `sha512-${digest('sha512', bytes, 'base64')}` },
    };
    entry['dist-tags'].latest = manifest.version;
    packages.set(manifest.name, entry);
  }

  const requests = [];
  const downloads = [];
  let url = '';
  const server = http.createServer((request, response) => {
    requests.push(request.url);
    const send = (status, body, headers = {}) => {
      response.writeHead(status, headers);
      response.end(body);
    };
    let name;
    try {
      name = decodeURIComponent(new URL(request.url, url).pathname);
    } catch {
      return send(400, '{}');
    }
    if (request.method !== 'GET') return send(405, '{}');
    if (files.has(name)) {
      downloads.push(path.posix.basename(name));
      return send(200, files.get(name), { 'content-type': 'application/octet-stream' });
    }
    const entry = packages.get(name.slice(1));
    if (entry) {
      const versions = Object.fromEntries(
        Object.entries(entry.versions).map(([version, { dist: { file, ...dist }, ...manifest }]) => [
          version,
          { ...manifest, dist: { ...dist, tarball: `${url}${file}` } },
        ]),
      );
      return send(200, JSON.stringify({ ...entry, versions }), { 'content-type': 'application/json' });
    }
    return send(404, '{"error":"not found"}', { 'content-type': 'application/json' });
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });
  url = `http://127.0.0.1:${server.address().port}`;
  return {
    url,
    requests,
    downloads,
    packages: [...packages.values()].map((p) => `${p.name}@${Object.keys(p.versions).join(', ')}`),
    exchange: (file, bytes) => files.set(`/files/${file}`, bytes),
    close: () =>
      new Promise((resolve) => {
        server.close(resolve);
        server.closeAllConnections();
      }),
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [directory, port] = process.argv.slice(2);
  if (!directory) {
    console.error('usage: local-registry.mjs <directory> [<port>]');
    process.exitCode = 2;
  } else {
    const registry = await startRegistry(directory, { port: Number(port ?? 0) });
    console.log(`${registry.url}\n${registry.packages.join('\n')}`);
  }
}
