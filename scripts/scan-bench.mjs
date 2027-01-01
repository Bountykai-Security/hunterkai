#!/usr/bin/env node
// Scan benchmark: runs one-shot engine scans of one or more directories and writes one JSON file
// with, per directory and thread count, the median, minimum and maximum of the wall time, CPU
// time and peak memory of the scan, of every stage and of every flow sub-stage, plus the flow's
// work counters, the engine version and the pipeline key (docs/engine-design.md, section 13).
//
// Every run scans into a fresh temporary state directory, which is deleted afterwards: the
// report goes to the null device and the run state (findings included) never outlives the run.
// The script reads only the run's measurement files (profile.json, timings.json), its metadata
// (meta.json) and its coverage ledger (file totals, and the analysed code files whose lines it
// counts). It never prints or stores a finding, opens no network connection and needs no
// dependency.
//
// For an engine that writes no profile.json, it falls back to the stage times of timings.json,
// its own wall clock and, on Linux, the peak resident memory it polls from /proc for the engine
// and its worker processes.
//
// Usage:
//   node scripts/scan-bench.mjs --engine <path> [--threads 1,4] [--runs 3] [--out <file>]
//                               [--poll-ms 100] [--no-lines] <directory>...
//   node scripts/scan-bench.mjs --self-test

import { spawn, spawnSync } from 'node:child_process';
import {
  existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, isAbsolute, join, relative, resolve } from 'node:path';

const FORMAT = 'hunterkai-scan-bench/1';
const MAX_THREADS = 64;
const MAX_RUNS = 100;
const STDERR_KEEP = 4096;

// ---- small helpers -------------------------------------------------------------------------

/** Median, minimum and maximum of the numbers in `values` (nulls and undefined left out). */
function stats(values) {
  const v = values.filter((x) => typeof x === 'number' && Number.isFinite(x)).sort((a, b) => a - b);
  if (v.length === 0) return null;
  const mid = Math.floor(v.length / 2);
  const median = v.length % 2 === 1 ? v[mid] : (v[mid - 1] + v[mid]) / 2;
  return { median: round3(median), min: round3(v[0]), max: round3(v[v.length - 1]), n: v.length };
}

function round3(x) {
  return Math.round(x * 1000) / 1000;
}

/** Microseconds to milliseconds, keeping null. */
function ms(us) {
  return typeof us === 'number' ? us / 1000 : null;
}

/** A `<key>: <n> kB` line of /proc/<pid>/status, in bytes. */
function statusBytes(text, key) {
  for (const line of text.split('\n')) {
    const colon = line.indexOf(':');
    if (colon < 0 || line.slice(0, colon) !== key) continue;
    const m = /^\s*(\d+)\s+kB\s*$/.exec(line.slice(colon + 1));
    return m ? Number(m[1]) * 1024 : null;
  }
  return null;
}

/** Parse the command line. Throws an Error with a usage message on a bad argument. */
function parseArgs(argv) {
  const out = { engine: null, threads: [1], runs: 1, out: null, pollMs: 100, lines: true, dirs: [], selfTest: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const value = () => {
      if (i + 1 >= argv.length) throw new Error(`${a} needs a value`);
      return argv[++i];
    };
    switch (a) {
      case '--engine': out.engine = value(); break;
      case '--threads': {
        const list = value().split(',').map((s) => s.trim()).filter(Boolean);
        if (list.length === 0) throw new Error('--threads needs at least one thread count');
        out.threads = list.map((s) => {
          const n = Number(s);
          if (!Number.isInteger(n) || n < 1 || n > MAX_THREADS) {
            throw new Error(`thread count ${JSON.stringify(s)} is not a whole number from 1 to ${MAX_THREADS}`);
          }
          return n;
        });
        break;
      }
      case '--runs': {
        const n = Number(value());
        if (!Number.isInteger(n) || n < 1 || n > MAX_RUNS) throw new Error(`--runs must be a whole number from 1 to ${MAX_RUNS}`);
        out.runs = n;
        break;
      }
      case '--out': out.out = value(); break;
      case '--poll-ms': {
        const n = Number(value());
        if (!Number.isInteger(n) || n < 10 || n > 10000) throw new Error('--poll-ms must be a whole number from 10 to 10000');
        out.pollMs = n;
        break;
      }
      case '--no-lines': out.lines = false; break;
      case '--self-test': out.selfTest = true; break;
      default:
        if (a.startsWith('--')) throw new Error(`unknown option ${a}`);
        out.dirs.push(a);
    }
  }
  if (!out.selfTest) {
    if (!out.engine) throw new Error('--engine <path> is required');
    if (out.dirs.length === 0) throw new Error('give at least one directory to scan');
  }
  return out;
}

/** Labels for the scanned directories: their base names, made unique. */
function labels(dirs) {
  const seen = new Map();
  return dirs.map((d) => {
    const base = basename(resolve(d)) || 'root';
    const n = (seen.get(base) ?? 0) + 1;
    seen.set(base, n);
    return n === 1 ? base : `${base}-${n}`;
  });
}

// ---- one run -------------------------------------------------------------------------------

/** The environment of the engine: the state directory and what process creation needs. */
function engineEnv(state) {
  const env = { HUNTERKAI_STATE_DIR: state };
  for (const k of ['PATH', 'SystemRoot', 'SYSTEMROOT', 'TEMP', 'TMP', 'TMPDIR']) {
    if (process.env[k] !== undefined) env[k] = process.env[k];
  }
  return env;
}

/** Peak resident memory of a process and of its children, polled from /proc (Linux only). */
class ProcPoller {
  constructor(pid) {
    this.pid = pid;
    this.engine = null;
    this.workers = new Map();
  }

  read(pid) {
    try {
      return statusBytes(readFileSync(`/proc/${pid}/status`, 'utf8'), 'VmHWM');
    } catch {
      return null;
    }
  }

  children() {
    const out = new Set();
    let tasks = [];
    try {
      tasks = readdirSync(`/proc/${this.pid}/task`);
    } catch {
      return out;
    }
    for (const t of tasks) {
      try {
        for (const c of readFileSync(`/proc/${this.pid}/task/${t}/children`, 'utf8').split(/\s+/)) {
          if (/^\d+$/.test(c)) out.add(Number(c));
        }
      } catch {
        // The thread ended meanwhile.
      }
    }
    return out;
  }

  poll() {
    const e = this.read(this.pid);
    if (e !== null) this.engine = Math.max(this.engine ?? 0, e);
    for (const c of this.children()) {
      const w = this.read(c);
      if (w !== null) this.workers.set(c, Math.max(this.workers.get(c) ?? 0, w));
    }
  }

  result() {
    const peaks = [...this.workers.values()];
    return {
      peak_rss_bytes: this.engine,
      worker_peak_rss_bytes_sum: peaks.length ? peaks.reduce((a, b) => a + b, 0) : null,
      worker_peak_rss_bytes_max: peaks.length ? Math.max(...peaks) : null,
      workers_seen: peaks.length,
    };
  }
}

/** The run directory a one-shot scan left in `state`. */
function findRun(state) {
  const repos = join(state, 'repos');
  const found = [];
  for (const repo of existsSync(repos) ? readdirSync(repos) : []) {
    const runs = join(repos, repo, 'runs');
    for (const run of existsSync(runs) ? readdirSync(runs) : []) found.push(join(runs, run));
  }
  if (found.length !== 1) throw new Error(`expected one run in the state directory, found ${found.length}`);
  return found[0];
}

function readJson(path) {
  return existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : null;
}

/** Whether a coverage-ledger row is a code file the engine analysed (fully or in part). */
function isAnalysedCode(row) {
  const kind = row.kind;
  const code = (kind && typeof kind === 'object' && 'source' in kind) || kind === 'vue' || kind === 'svelte';
  return code && (row.status === 'analysed' || row.status === 'partial');
}

/** Lines of a file as `wc -l` counts them, plus a last line without a newline. */
function countLines(path) {
  const b = readFileSync(path);
  let n = 0;
  for (let i = 0; i < b.length; i++) if (b[i] === 10) n++;
  if (b.length > 0 && b[b.length - 1] !== 10) n++;
  return n;
}

/** Files and lines of analysed code, from the ledger. Paths stay inside `root`. */
function codeSize(ledger, root, withLines) {
  let files = 0;
  let lines = withLines ? 0 : null;
  for (const row of ledger.files ?? []) {
    if (!isAnalysedCode(row)) continue;
    files++;
    if (!withLines) continue;
    const p = resolve(root, ...String(row.path).split('/'));
    const rel = relative(root, p);
    if (rel.startsWith('..') || isAbsolute(rel)) continue;
    try {
      lines += countLines(p);
    } catch {
      // A file that changed or went away since the scan is left out of the count.
    }
  }
  return { files, lines };
}

/** Run one scan; returns its measurements. */
async function runOnce(engine, dir, threads, opts) {
  const state = mkdtempSync(join(tmpdir(), 'hunterkai-bench-'));
  try {
    const rel = relative(resolve(dir), state);
    if (!rel.startsWith('..') && !isAbsolute(rel)) throw new Error('the temporary directory lies inside the scanned tree');
    const started = process.hrtime.bigint();
    const child = spawn(engine, ['scan', dir, '--threads', String(threads), '--format', 'json'], {
      env: engineEnv(state),
      stdio: ['ignore', 'ignore', 'pipe'],
      windowsHide: true,
    });
    let stderr = '';
    child.stderr.on('data', (d) => {
      stderr = (stderr + d.toString('utf8')).slice(-STDERR_KEEP);
    });
    const poller = process.platform === 'linux' && child.pid ? new ProcPoller(child.pid) : null;
    const timer = poller ? setInterval(() => poller.poll(), opts.pollMs) : null;
    poller?.poll();
    const code = await new Promise((res, rej) => {
      child.on('error', rej);
      child.on('close', (c, signal) => res(signal ? `signal ${signal}` : c));
    });
    if (timer) clearInterval(timer);
    const processWallMs = Number(process.hrtime.bigint() - started) / 1e6;
    if (code !== 0) {
      throw new Error(`the engine exited with ${code}: ${stderr.trim().split('\n').slice(-3).join(' | ')}`);
    }
    const run = findRun(state);
    const profile = readJson(join(run, 'profile.json'));
    const timings = readJson(join(run, 'timings.json'));
    const meta = readJson(join(run, 'meta.json'));
    const ledger = readJson(join(run, 'coverage.json'));
    const size = ledger ? codeSize(ledger, resolve(dir), opts.lines) : { files: null, lines: null };
    return {
      processWallMs,
      profile,
      timings,
      meta: meta ? { engine_version: meta.engine_version, spec_hash: meta.spec_hash } : null,
      totals: ledger?.totals ?? null,
      size,
      polled: poller ? poller.result() : null,
    };
  } finally {
    rmSync(state, { recursive: true, force: true });
  }
}

// ---- aggregation ---------------------------------------------------------------------------

/** The measurements of one run in one shape, from its profile or, without one, its timings. */
function normalise(run) {
  const p = run.profile;
  if (p) {
    const entry = (e) => ({
      kind: e.kind,
      wall_ms: ms(e.wall_us),
      cpu_ms: ms(e.cpu_us),
      worker_cpu_ms: ms(e.worker_cpu_us),
      peak_rss_bytes: e.peak_rss_bytes ?? null,
      raised_peak: e.raised_peak ?? null,
    });
    return {
      source: 'profile',
      total: {
        wall_ms: ms(p.totals.wall_us),
        process_wall_ms: run.processWallMs,
        cpu_ms: ms(p.totals.cpu_us),
        worker_cpu_ms: ms(p.totals.worker_cpu_us),
        peak_rss_bytes: p.totals.peak_rss_bytes ?? run.polled?.peak_rss_bytes ?? null,
        worker_peak_rss_bytes_sum: p.totals.worker_peak_rss_bytes_sum ?? run.polled?.worker_peak_rss_bytes_sum ?? null,
        worker_peak_rss_bytes_max: p.totals.worker_peak_rss_bytes_max ?? run.polled?.worker_peak_rss_bytes_max ?? null,
        profiler_flow_self_ms: ms(p.profiler?.flow_self_us),
        profiler_self_ms: ms(p.profiler?.self_us),
        profiler_flow_marks: p.profiler?.flow_marks ?? null,
        profiler_marks: p.profiler?.marks ?? null,
      },
      stages: Object.fromEntries(p.stages.map((e) => [e.name, entry(e)])),
      flow: Object.fromEntries((p.flow?.stages ?? []).map((e) => [e.name, entry(e)])),
      counters: p.flow?.counters ?? null,
      capped: p.flow?.capped ?? [],
      engine_version: p.engine_version,
      pipeline_key: p.pipeline_key,
      measures: p.measures,
      workers: p.workers,
      work: p.work,
    };
  }
  const t = run.timings ?? {};
  const wall = (n) => ({ kind: 'stage', wall_ms: typeof n === 'number' ? n : null, cpu_ms: null, worker_cpu_ms: null, peak_rss_bytes: null, raised_peak: null });
  return {
    source: 'timings',
    total: {
      wall_ms: t.wall_ms ?? null,
      process_wall_ms: run.processWallMs,
      cpu_ms: null,
      worker_cpu_ms: null,
      peak_rss_bytes: run.polled?.peak_rss_bytes ?? null,
      worker_peak_rss_bytes_sum: run.polled?.worker_peak_rss_bytes_sum ?? null,
      worker_peak_rss_bytes_max: run.polled?.worker_peak_rss_bytes_max ?? null,
      profiler_flow_self_ms: null,
      profiler_self_ms: null,
      profiler_flow_marks: null,
      profiler_marks: null,
    },
    stages: {
      universe: wall(t.universe_ms),
      workers: wall(t.analysis_ms),
      flow: wall(t.flow_ms),
      records: wall(t.records_ms),
      write: wall(t.write_ms),
    },
    flow: {},
    counters: null,
    capped: [],
    engine_version: run.meta?.engine_version ?? null,
    pipeline_key: run.meta?.spec_hash ?? null,
    measures: null,
    workers: t.workers ?? null,
    work: { files: t.files ?? null, analysed_files: t.analysed_files ?? null },
  };
}

const FIELDS = ['wall_ms', 'cpu_ms', 'worker_cpu_ms', 'peak_rss_bytes'];

/** Statistics of each field of each entry over the runs, entries in the first run's order. */
function entryStats(runs, pick) {
  const names = [];
  for (const r of runs) for (const n of Object.keys(pick(r))) if (!names.includes(n)) names.push(n);
  const out = {};
  for (const n of names) {
    const es = runs.map((r) => pick(r)[n]).filter(Boolean);
    const s = { kind: es[0]?.kind ?? null, runs: es.length };
    for (const f of FIELDS) {
      const st = stats(es.map((e) => e[f]));
      if (st) s[f] = st;
    }
    const raised = es.map((e) => e.raised_peak).filter((x) => typeof x === 'boolean');
    if (raised.length) s.raised_peak_runs = raised.filter(Boolean).length;
    out[n] = s;
  }
  return out;
}

/** The statistics of the runs of one directory at one thread count. */
function aggregate(runs) {
  const first = runs[0];
  const total = {};
  for (const f of Object.keys(first.total)) {
    const st = stats(runs.map((r) => r.total[f]));
    if (st) total[f] = st;
  }
  const same = (pick) => runs.every((r) => JSON.stringify(pick(r)) === JSON.stringify(pick(first)));
  return {
    runs: runs.length,
    source: first.source,
    total,
    stages: entryStats(runs, (r) => r.stages),
    flow_stages: entryStats(runs, (r) => r.flow),
    counters: first.counters,
    counters_identical: same((r) => r.counters),
    capped: first.capped,
    capped_identical: same((r) => r.capped),
  };
}

// ---- main ----------------------------------------------------------------------------------

function engineVersion(engine) {
  const r = spawnSync(engine, ['version'], { encoding: 'utf8', windowsHide: true, timeout: 30000 });
  if (r.status !== 0) return null;
  return r.stdout.trim().replace(/^hunterkai-engine\s+/, '') || null;
}

async function main(argv) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (e) {
    console.error(`scan-bench: ${e.message}`);
    console.error('usage: node scripts/scan-bench.mjs --engine <path> [--threads 1,4] [--runs 3] [--out <file>] [--poll-ms 100] [--no-lines] <directory>...');
    return 2;
  }
  if (opts.selfTest) return selfTest();
  const engine = resolve(opts.engine);
  if (!existsSync(engine) || !statSync(engine).isFile()) {
    console.error(`scan-bench: no engine binary at ${engine}`);
    return 2;
  }
  for (const d of opts.dirs) {
    if (!existsSync(d) || !statSync(d).isDirectory()) {
      console.error(`scan-bench: ${d} is not a directory`);
      return 2;
    }
  }
  const names = labels(opts.dirs);
  const result = {
    format: FORMAT,
    engine: { version: engineVersion(engine), pipeline_key: null },
    platform: { os: process.platform, arch: process.arch, node: process.version },
    threads: opts.threads,
    runs_per_case: opts.runs,
    trees: [],
  };
  for (const [i, dir] of opts.dirs.entries()) {
    const tree = { tree: names[i], code_files: null, code_lines: null, files: null, cases: [] };
    for (const threads of opts.threads) {
      const runs = [];
      for (let r = 1; r <= opts.runs; r++) {
        let run;
        try {
          run = await runOnce(engine, resolve(dir), threads, opts);
        } catch (e) {
          console.error(`scan-bench: ${names[i]} with ${threads} threads, run ${r}: ${e.message}`);
          return 1;
        }
        const n = normalise(run);
        runs.push(n);
        tree.code_files ??= run.size.files;
        tree.code_lines ??= run.size.lines;
        tree.files ??= run.totals;
        result.engine.pipeline_key ??= n.pipeline_key;
        result.engine.version ??= n.engine_version;
        console.error(`scan-bench: ${names[i]}, ${threads} threads, run ${r}/${opts.runs}: ${(n.total.wall_ms / 1000).toFixed(2)} s (${n.source})`);
      }
      tree.cases.push({ threads, ...aggregate(runs) });
    }
    result.trees.push(tree);
  }
  const text = `${JSON.stringify(result, null, 2)}\n`;
  if (opts.out) {
    writeFileSync(opts.out, text);
    console.error(`scan-bench: written to ${opts.out}`);
  } else {
    process.stdout.write(text);
  }
  return 0;
}

// ---- self-test -----------------------------------------------------------------------------

function selfTest() {
  const failures = [];
  const check = (name, got, want) => {
    if (JSON.stringify(got) !== JSON.stringify(want)) failures.push(`${name}: got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
  };
  check('median of odd', stats([3, 1, 2]), { median: 2, min: 1, max: 3, n: 3 });
  check('median of even', stats([4, 1, 2, 3]), { median: 2.5, min: 1, max: 4, n: 4 });
  check('nulls left out', stats([null, 5, undefined, NaN]), { median: 5, min: 5, max: 5, n: 1 });
  check('nothing', stats([null]), null);
  check('status kB', statusBytes('Name:\tx\nVmHWM:\t  2048 kB\nVmRSS:\t1 kB\n', 'VmHWM'), 2048 * 1024);
  check('status prefix', statusBytes('VmHWMx:\t5 kB\n', 'VmHWM'), null);
  check('status unit', statusBytes('VmHWM:\t5 MB\n', 'VmHWM'), null);
  check('labels', labels(['a/app', 'b/app', 'c/lib']), ['app', 'app-2', 'lib']);
  check('args', parseArgs(['--engine', 'e', '--threads', '1, 8', '--runs', '3', 'x', 'y']).threads, [1, 8]);
  for (const bad of [['--threads', '0'], ['--threads', '65'], ['--runs', '1.5'], ['--bogus'], ['--engine']]) {
    let threw = false;
    try {
      parseArgs(['--engine', 'e', 'x', ...bad]);
    } catch {
      threw = true;
    }
    check(`rejects ${bad.join(' ')}`, threw, true);
  }
  check('code rows', [
    { kind: { source: 'python' }, status: 'analysed' },
    { kind: 'vue', status: 'partial' },
    { kind: { source: 'tsx' }, status: 'skipped' },
    { kind: 'config', status: 'analysed' },
  ].map(isAnalysedCode), [true, true, false, false]);
  const profile = (wall, flowWall) => ({
    processWallMs: wall / 1000 + 5,
    profile: {
      engine_version: '1.0.0',
      pipeline_key: 'specs1-k',
      workers: 1,
      work: {},
      measures: {},
      totals: { wall_us: wall, cpu_us: wall, peak_rss_bytes: 100 },
      stages: [{ name: 'flow', kind: 'stage', wall_us: flowWall, cpu_us: flowWall, raised_peak: true }],
      flow: {
        stages: [{ name: 'binding', kind: 'stage', wall_us: flowWall / 2 }],
        counters: { binding_rounds: 2 },
        capped: [],
      },
      profiler: { self_us: 10, flow_self_us: 4 },
    },
  });
  const agg = aggregate([normalise(profile(3000, 2000)), normalise(profile(1000, 1000)), normalise(profile(2000, 1500))]);
  check('total wall', agg.total.wall_ms, { median: 2, min: 1, max: 3, n: 3 });
  check('stage wall', agg.stages.flow.wall_ms, { median: 1.5, min: 1, max: 2, n: 3 });
  check('raised peak', agg.stages.flow.raised_peak_runs, 3);
  check('flow stage', agg.flow_stages.binding.wall_ms, { median: 0.75, min: 0.5, max: 1, n: 3 });
  check('counters', [agg.counters, agg.counters_identical], [{ binding_rounds: 2 }, true]);
  const old = normalise({ processWallMs: 9, timings: { wall_ms: 8, flow_ms: 5 }, meta: { engine_version: '0.9', spec_hash: 'h' }, polled: { peak_rss_bytes: 7 } });
  check('timings fallback', [old.source, old.stages.flow.wall_ms, old.total.peak_rss_bytes, old.pipeline_key], ['timings', 5, 7, 'h']);
  if (failures.length) {
    for (const f of failures) console.error(`scan-bench self-test failed: ${f}`);
    return 1;
  }
  console.log('scan-bench self-test: ok');
  return 0;
}

main(process.argv.slice(2)).then((code) => {
  process.exitCode = code;
});
