#!/usr/bin/env node
// Fails when a Windows engine needs the Visual C++ runtime. Windows does not include that runtime
// and Node.js does not install it, so such an engine starts on a developer's machine and nowhere
// else. Reads the import tables of the file; it does not start it.
//
// Usage: node scripts/check-static-runtime.mjs <hunterkai-engine.exe>
//        node scripts/check-static-runtime.mjs --self-test

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/** Libraries of the Visual C++ runtime, in all their versions and variants. */
const VISUAL_CPP = /^(vcruntime|msvcp|msvcr|concrt|vcomp|vcamp)\d+/i;
const MAX_IMPORTS = 4096;

/** The names of the libraries a 64-bit Windows file loads at start or on first use. */
export function importedLibraries(file) {
  const bad = (why) => new Error(`not a 64-bit Windows executable: ${why}`);
  if (file.length < 0x40 || file.toString('latin1', 0, 2) !== 'MZ') throw bad('no MZ header');
  const pe = file.readUInt32LE(0x3c);
  if (pe + 24 > file.length || file.toString('latin1', pe, pe + 4) !== 'PE\0\0') throw bad('no PE header');
  const sectionCount = file.readUInt16LE(pe + 6);
  const optional = pe + 24;
  if (file.readUInt16LE(optional) !== 0x20b) throw bad('no 64-bit optional header');
  const directories = file.readUInt32LE(optional + 108);
  const sectionTable = optional + file.readUInt16LE(pe + 20);
  const sections = Array.from({ length: sectionCount }, (_, i) => {
    const at = sectionTable + 40 * i;
    return {
      address: file.readUInt32LE(at + 12),
      size: Math.max(file.readUInt32LE(at + 8), file.readUInt32LE(at + 16)),
      data: file.readUInt32LE(at + 20),
    };
  });
  const offset = (address) => {
    const s = sections.find((x) => address >= x.address && address < x.address + x.size);
    if (!s) throw bad(`address ${address} lies in no section`);
    return address - s.address + s.data;
  };
  const names = [];
  // Imports (directory 1: 20 bytes an entry, name at 12) and delayed imports (13: 32 bytes, name at 4).
  for (const [directory, entrySize, nameAt] of [[1, 20, 12], [13, 32, 4]]) {
    if (directory >= directories) continue;
    const address = file.readUInt32LE(optional + 112 + 8 * directory);
    if (address === 0) continue;
    for (let i = 0, at = offset(address); ; i++, at += entrySize) {
      const name = file.readUInt32LE(at + nameAt);
      if (name === 0) break;
      if (i >= MAX_IMPORTS) throw bad('its import table does not end');
      const from = offset(name);
      names.push(file.toString('latin1', from, file.indexOf(0, from)));
    }
  }
  return names;
}

/** Those of `names` that belong to the Visual C++ runtime. */
export function visualCppLibraries(names) {
  return names.filter((name) => VISUAL_CPP.test(name));
}

/** The smallest file with one section that imports `names`, for the self-test. */
function sampleExecutable(names) {
  const file = Buffer.alloc(0x1000);
  file.write('MZ');
  file.writeUInt32LE(0x80, 0x3c);
  file.write('PE\0\0', 0x80, 'latin1');
  file.writeUInt16LE(0x8664, 0x84);
  file.writeUInt16LE(1, 0x86);
  file.writeUInt16LE(240, 0x94);
  const optional = 0x98;
  file.writeUInt16LE(0x20b, optional);
  file.writeUInt32LE(16, optional + 108);
  file.writeUInt32LE(0x2000, optional + 112 + 8);
  const section = optional + 240;
  file.writeUInt32LE(0x800, section + 8);
  file.writeUInt32LE(0x2000, section + 12);
  file.writeUInt32LE(0x800, section + 16);
  file.writeUInt32LE(0x400, section + 20);
  names.forEach((name, i) => {
    file.writeUInt32LE(0x2400 + 64 * i, 0x400 + 20 * i + 12);
    file.write(`${name}\0`, 0x800 + 64 * i, 'latin1');
  });
  return file;
}

function selfTest() {
  const assert = (ok, what) => {
    if (!ok) throw new Error(`self-test: ${what}`);
  };
  const names = importedLibraries(sampleExecutable(['KERNEL32.dll', 'VCRUNTIME140.dll', 'ntdll.dll', 'MSVCP140_1.dll']));
  assert(names.join() === 'KERNEL32.dll,VCRUNTIME140.dll,ntdll.dll,MSVCP140_1.dll', 'every import is read');
  assert(visualCppLibraries(names).join() === 'VCRUNTIME140.dll,MSVCP140_1.dll', 'the runtime is recognised');
  assert(importedLibraries(sampleExecutable([])).length === 0, 'a file without imports');
  for (const broken of [Buffer.alloc(0), Buffer.from('MZ'), Buffer.alloc(4096)]) {
    let failed = false;
    try {
      importedLibraries(broken);
    } catch {
      failed = true;
    }
    assert(failed, 'a file that is no Windows executable is an error');
  }
  console.log('check-static-runtime: self-test passed');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const file = process.argv[2];
    if (!file) throw new Error('usage: check-static-runtime.mjs <hunterkai-engine.exe> | --self-test');
    if (file === '--self-test') {
      selfTest();
    } else {
      const names = importedLibraries(readFileSync(file));
      if (names.length === 0) throw new Error(`${file} imports nothing: its import table was not read`);
      const found = visualCppLibraries(names);
      if (found.length > 0) throw new Error(`${file} needs ${found.join(', ')}: build it with -C target-feature=+crt-static`);
      console.log(`${file} needs only ${names.join(', ')}`);
    }
  } catch (error) {
    console.error(`check-static-runtime: ${error.message}`);
    process.exitCode = 1;
  }
}
