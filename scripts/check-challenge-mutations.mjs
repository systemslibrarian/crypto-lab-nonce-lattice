#!/usr/bin/env node
/**
 * Prove that the Challenge tests notice a broken rule.
 *
 * For every entry in challenge-mutations.mjs this script changes one place in the source,
 * then requires three things: the place occurred exactly once, the production build came out
 * different, and the test named as the owner failed for another reason than time. All work happens in temporary copies,
 * several at a time, so the source in this checkout is never modified. When everything was
 * caught, the measured hashes are saved in mutation-evidence-challenge.json.
 *
 *   npm run test:challenge-mutations
 *   MUTATION_WORKERS=1 npm run test:challenge-mutations
 */
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { availableParallelism, tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

import * as plan from './challenge-mutations.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const workers = Math.min(
  plan.mutations.length,
  Number(process.env.MUTATION_WORKERS) || Math.max(1, Math.min(4, availableParallelism() - 1)),
);
const skipped = new Set(['.git', 'node_modules', 'dist', 'coverage', 'test-results', 'playwright-report', '__pycache__']);

function run(cwd, command, args) {
  return new Promise((resolve) => {
    const child = spawn(command, args, { cwd, stdio: ['ignore', 'pipe', 'pipe'] });
    const timer = setTimeout(() => child.kill('SIGKILL'), 300_000);
    let output = '';
    child.stdout.on('data', (chunk) => { output += chunk; });
    child.stderr.on('data', (chunk) => { output += chunk; });
    child.on('error', (error) => { clearTimeout(timer); resolve({ status: -1, output: String(error) }); });
    child.on('close', (status) => { clearTimeout(timer); resolve({ status, output }); });
  });
}

function makeCopy(directory) {
  cpSync(root, directory, {
    recursive: true,
    filter: (path) => !relative(root, path).split(sep).some((part) => skipped.has(part)),
  });
  // Link each package, not the folder, so that every copy keeps its own tool caches.
  mkdirSync(join(directory, 'node_modules'));
  for (const name of readdirSync(join(root, 'node_modules'))) {
    if (!name.startsWith('.vite')) symlinkSync(join(root, 'node_modules', name), join(directory, 'node_modules', name));
  }
}

async function build(directory) {
  const result = await run(directory, process.execPath, ['node_modules/vite/bin/vite.js', 'build', '--logLevel', 'error']);
  if (result.status !== 0) throw new Error(`the production build failed\n${result.output}`);
  const hash = createHash('sha256');
  const walk = (folder) => {
    for (const entry of readdirSync(folder, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const path = join(folder, entry.name);
      if (entry.isDirectory()) walk(path);
      else hash.update(relative(directory, path)).update(readFileSync(path));
    }
  };
  walk(join(directory, 'dist'));
  return hash.digest('hex');
}

/** Run the focused tests, or only the one with this title, and return the titles that passed and failed. */
async function test(directory, title) {
  const report = join(directory, 'node_modules', '.challenge-report.json');
  rmSync(report, { force: true });
  const only = title ? ['--testNamePattern', `${title.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`] : [];
  const result = await run(directory, process.execPath, ['node_modules/vitest/vitest.mjs', 'run', plan.testFile, ...only, '--pool=threads', '--no-isolate', '--reporter=json', `--outputFile=${report}`]);
  let tests = [];
  try {
    tests = JSON.parse(readFileSync(report, 'utf8')).testResults.flatMap((file) => file.assertionResults);
  } catch {
    throw new Error(`the focused tests did not run\n${result.output}`);
  }
  const titles = (status) => tests.filter((entry) => entry.status === status).map((entry) => entry.title);
  const ranOutOfTime = tests.filter((entry) => entry.failureMessages?.some((message) => /Test timed out in/.test(message)));
  return { passed: titles('passed'), failed: titles('failed'), late: ranOutOfTime.map((entry) => entry.title) };
}

const temporary = mkdtempSync(join(tmpdir(), 'challenge-mutations-'));
const queue = [...plan.mutations.entries()];
const problems = [];
const evidence = [];
let baselineArtifactSha256 = '';

async function worker(number) {
  const directory = join(temporary, String(number));
  makeCopy(directory);
  const baseline = await build(directory);
  baselineArtifactSha256 ||= baseline;
  if (baseline !== baselineArtifactSha256) throw new Error('two builds of the unchanged source differ');
  const healthy = await test(directory);
  if (healthy.failed.length > 0 || healthy.passed.length === 0) {
    throw new Error(`the unchanged source must pass first, but these tests failed: ${healthy.failed.join('; ') || '(none ran)'}`);
  }
  for (let next = queue.shift(); next; next = queue.shift()) {
    const [index, { name, owner, before, after, file = plan.sourceFile }] = next;
    const label = `${String(index + 1).padStart(2)}. ${name}`;
    const path = join(directory, file);
    const original = readFileSync(path, 'utf8');
    try {
      if (!healthy.passed.includes(owner)) throw new Error(`there is no test called "${owner}"`);
      if (original.split(before).length !== 2) throw new Error('the text to change must occur exactly once');
      writeFileSync(path, original.replace(before, () => after));
      const artifactSha256 = await build(directory);
      if (artifactSha256 === baseline) throw new Error('the production build did not change');
      const result = await test(directory, owner);
      if (!result.failed.includes(owner)) throw new Error(`"${owner}" still passed`);
      if (result.late.includes(owner)) throw new Error(`"${owner}" only ran out of time, which proves nothing; give it more time or fewer games`);
      evidence[index] = { name, file, artifactSha256, failedTest: owner };
      console.log(`caught   ${label}`);
    } catch (error) {
      problems.push(`${label}: ${error.message}`);
      console.log(`MISSED   ${label}: ${error.message}`);
    } finally {
      writeFileSync(path, original);
    }
  }
  if (await build(directory) !== baseline) throw new Error('restoring the source did not restore the build');
}

try {
  await Promise.all(Array.from({ length: workers }, (_, number) => worker(number)));
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
const caught = evidence.filter(Boolean).length;
console.log(`${caught} of ${plan.mutations.length} deliberate mistakes were caught, and every copy was restored to the same build.`);
if (problems.length > 0 || caught !== plan.mutations.length) {
  process.exitCode = 1;
} else {
  const report = {
    recordedAt: new Date().toISOString(),
    testFile: plan.testFile,
    sourceSha256: createHash('sha256').update(readFileSync(join(root, plan.sourceFile))).digest('hex'),
    baselineArtifactSha256,
    restoredArtifactSha256: baselineArtifactSha256,
    mutations: evidence,
    allKilled: true,
  };
  writeFileSync(join(root, 'mutation-evidence-challenge.json'), `${JSON.stringify(report, null, 2)}\n`);
}
