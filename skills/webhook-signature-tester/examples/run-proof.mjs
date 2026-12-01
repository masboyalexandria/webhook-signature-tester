#!/usr/bin/env node
// run-proof.mjs — reproduces the proof runs behind this skill's docs.
// Starts each fixture handler on an ephemeral port, fires the battery,
// and writes evidence JSON to ../demo-evidence/ and reports next to this file.
// Usage: node examples/run-proof.mjs   (from the package root)
import { spawn, execFile } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const tester = join(root, 'scripts', 'webhook-test.mjs');
mkdirSync(join(root, 'demo-evidence'), { recursive: true });

function startHandler(file, env) {
  return new Promise((resolve, reject) => {
    const child = spawn('node', [join(root, 'examples', file)], { env: { ...process.env, PORT: '0', ...env } });
    let buf = '';
    child.stdout.on('data', (d) => {
      buf += d;
      const m = buf.match(/LISTENING (\d+)/);
      if (m) resolve({ child, port: Number(m[1]) });
    });
    child.on('error', reject);
    setTimeout(() => reject(new Error(`handler ${file} did not start`)), 10000);
  });
}

function runTester(args) {
  return new Promise((resolve) => {
    execFile('node', [tester, ...args], { cwd: root, maxBuffer: 10 * 1024 * 1024 }, (err, stdout) => {
      resolve({ code: err ? err.code : 0, stdout });
    });
  });
}

const scenarios = [
  { name: 'good-handler-stripe', handler: 'good-handler.mjs', provider: 'stripe', secret: 'whsec_proof_secret_2026', scan: true, report: 'good-handler-report.md' },
  { name: 'vulnerable-handler-stripe', handler: 'vulnerable-handler.mjs', provider: 'stripe', secret: 'whsec_hardcoded_fixture_secret', scan: true, report: 'vulnerable-handler-report.md' },
  { name: 'good-handler-github', handler: 'good-handler.mjs', provider: 'github', secret: 'whsec_proof_secret_2026', scan: false, report: 'good-handler-github-report.md' },
];

for (const s of scenarios) {
  const { child, port } = await startHandler(s.handler, { WEBHOOK_SECRET: s.secret, WEBHOOK_PROVIDER: s.provider });
  try {
    const args = ['--url', `http://127.0.0.1:${port}/hook`, '--secret', s.secret, '--provider', s.provider,
      '--json', join(root, 'demo-evidence', `${s.name}.json`)];
    if (s.scan) args.push('--scan', join(root, 'examples', s.handler));
    const { code, stdout } = await runTester(args);
    writeFileSync(join(root, 'examples', s.report), stdout);
    const ev = JSON.parse((await import('node:fs')).readFileSync(join(root, 'demo-evidence', `${s.name}.json`), 'utf8'));
    console.log(`${s.name}: exit ${code}, grade ${ev.battery.summary.grade}, ${ev.battery.summary.passed}/${ev.battery.summary.applicable} cases passed${ev.scan ? `, scan ${ev.scan.summary.passed}/${ev.scan.summary.applicable}` : ''}`);
  } finally {
    child.kill();
  }
}
