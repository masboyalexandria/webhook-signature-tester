#!/usr/bin/env node
// webhook-test.mjs — attack your own webhook handler before someone else does.
//
// Fires a 7-case battery at a handler URL (valid signature, tampered body,
// wrong secret, missing signature, replayed timestamp, malformed JSON with a
// valid signature, oversized body) and grades it. Optionally scans the
// handler source for the classic flaws (no timingSafeEqual, verify-after-
// parse, missing timestamp tolerance, hardcoded secret, no body-size limit).
//
// Usage:
//   node webhook-test.mjs --url http://localhost:3000/hook --secret <s> \
//        --provider github|stripe|generic [--json evidence.json]
//   node webhook-test.mjs --scan path/to/handler.mjs [--json evidence.json]
//   (both --url and --scan may be combined)
//
// Exit code: 0 = all applicable cases pass / no scan flags; 1 = failures;
// 2 = usage error. Zero dependencies (node: builtins only). Deterministic
// payloads; the only time-dependent input is the replay case (now - 3600s).
import { createHmac } from 'node:crypto';
import { request } from 'node:http';
import { readFileSync, writeFileSync } from 'node:fs';
import { basename } from 'node:path';

// ---------- args ----------
const argv = process.argv.slice(2);
function argVal(name) { const i = argv.indexOf(name); return i >= 0 ? argv[i + 1] : null; }
const url = argVal('--url');
const secret = argVal('--secret');
const provider = (argVal('--provider') || 'generic').toLowerCase();
const jsonPath = argVal('--json');
const scanPath = argVal('--scan');
const timeoutMs = Number(argVal('--timeout-ms') || 3000);
const toleranceSec = Number(argVal('--tolerance-sec') || 300);

if (argv.includes('--help') || argv.includes('-h') || (!url && !scanPath)) {
  console.log(`Usage:
  node webhook-test.mjs --url http://localhost:PORT/hook --secret <s> --provider github|stripe|generic [--json out.json] [--timeout-ms 3000]
  node webhook-test.mjs --scan handler.mjs [--json out.json]
Providers: github (X-Hub-Signature-256: sha256=<hex>), stripe (Stripe-Signature: t=<unix>,v1=<hex>), generic (X-Signature: <hex>).`);
  process.exit(url || scanPath ? 0 : 2);
}
if (!['github', 'stripe', 'generic'].includes(provider)) {
  console.error(`error: --provider must be github|stripe|generic (got "${provider}")`); process.exit(2);
}
if (url && !secret) { console.error('error: --secret is required with --url'); process.exit(2); }

// ---------- signing ----------
function hmacHex(key, data) { return createHmac('sha256', key).update(data).digest('hex'); }
function signHeaders(body, key, tsSec) {
  if (provider === 'github') return { 'x-hub-signature-256': `sha256=${hmacHex(key, body)}` };
  if (provider === 'stripe') return { 'stripe-signature': `t=${tsSec},v1=${hmacHex(key, `${tsSec}.${body}`)}` };
  return { 'x-signature': hmacHex(key, body) };
}

// ---------- http ----------
function post(target, body, headers) {
  return new Promise((resolve) => {
    const u = new URL(target);
    const started = Date.now();
    const req = request({
      hostname: u.hostname, port: u.port || 80, path: u.pathname + u.search,
      method: 'POST',
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body), ...headers },
      timeout: timeoutMs,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => { if (Buffer.concat(chunks).length < 4096) chunks.push(c); });
      res.on('end', () => resolve({
        status: res.statusCode, durationMs: Date.now() - started,
        bodySnippet: Buffer.concat(chunks).toString('utf8').slice(0, 200),
      }));
    });
    req.on('timeout', () => { req.destroy(); resolve({ status: null, durationMs: Date.now() - started, bodySnippet: '', error: `timeout after ${timeoutMs} ms` }); });
    req.on('error', (e) => resolve({ status: null, durationMs: Date.now() - started, bodySnippet: '', error: e.message }));
    req.end(body);
  });
}

// ---------- battery ----------
const BASE = '{"id":"evt_1","type":"payment.succeeded","amount":100,"currency":"usd"}';
const is2xx = (s) => s !== null && s >= 200 && s < 300;
const is4xx = (s) => s !== null && s >= 400 && s < 500;

async function runBattery() {
  const nowSec = Math.floor(Date.now() / 1000);
  const cases = [];
  const add = (c) => cases.push(c);

  // 1 — valid signature
  {
    const r = await post(url, BASE, signHeaders(BASE, secret, nowSec));
    add({ id: 'valid-signature', name: 'Valid signature accepted', expected: '2xx',
      requests: [{ label: 'correctly signed payload', ...r }], verdict: is2xx(r.status) ? 'pass' : 'fail',
      detail: is2xx(r.status) ? 'Handler accepted a correctly signed payload.' : 'Handler rejected (or did not answer) a correctly signed payload — legitimate webhooks will fail.' });
  }

  // 2 — tampered body after signing (3 sub-requests, all must be rejected)
  {
    const sig = signHeaders(BASE, secret, nowSec);
    const mutated = '{"id":"evt_1","type":"payment.succeeded","amount":999999,"currency":"usd"}';
    const dupKey = '{"id":"evt_1","type":"payment.succeeded","amount":999999,"amount":100,"currency":"usd"}';
    const reformatted = JSON.stringify(JSON.parse(BASE), null, 2);
    const subs = [
      { label: 'amount changed 100 -> 999999 after signing', body: mutated },
      { label: 'duplicate-key smuggling (amount 999999 then 100; raw bytes never signed)', body: dupKey },
      { label: 'body reformatted (pretty-printed) after signing', body: reformatted },
    ];
    const reqs = [];
    for (const s of subs) reqs.push({ label: s.label, ...(await post(url, s.body, sig)) });
    const accepted = reqs.filter((r) => !is4xx(r.status));
    add({ id: 'tampered-body', name: 'Tampered body rejected', expected: '4xx for every sub-request',
      requests: reqs, verdict: accepted.length === 0 ? 'pass' : 'fail',
      detail: accepted.length === 0
        ? 'All tampered variants rejected — the handler verifies the exact raw bytes that were signed.'
        : `Handler did NOT reject: ${accepted.map((r) => `"${r.label}" (HTTP ${r.status ?? 'no response'})`).join('; ')}. Accepting unsigned bytes means forged payloads get processed. The duplicate-key and reformat variants only pass handlers that verify a re-serialized body instead of the raw bytes.` });
  }

  // 3 — wrong secret
  {
    const r = await post(url, BASE, signHeaders(BASE, `${secret}-wrong`, nowSec));
    add({ id: 'wrong-secret', name: 'Wrong-secret signature rejected', expected: '4xx',
      requests: [{ label: 'signed with a different secret', ...r }], verdict: is4xx(r.status) ? 'pass' : 'fail',
      detail: is4xx(r.status) ? 'Signatures from another secret are rejected.' : 'Handler accepted a signature made with the wrong secret — anyone can forge payloads.' });
  }

  // 4 — missing signature header
  {
    const r = await post(url, BASE, {});
    add({ id: 'missing-signature', name: 'Missing signature rejected', expected: '4xx',
      requests: [{ label: 'no signature header', ...r }], verdict: is4xx(r.status) ? 'pass' : 'fail',
      detail: is4xx(r.status) ? 'Unsigned requests are rejected.' : 'Handler processed a request with no signature header at all.' });
  }

  // 5 — replayed old timestamp (stripe only; other providers carry no timestamp)
  if (provider === 'stripe') {
    const oldTs = nowSec - 3600;
    const r = await post(url, BASE, signHeaders(BASE, secret, oldTs));
    add({ id: 'replayed-timestamp', name: 'Replayed old timestamp rejected', expected: `4xx (timestamp 3600 s old, tolerance ${toleranceSec} s)`,
      requests: [{ label: `correctly signed but t=${oldTs} (3600 s in the past)`, ...r }], verdict: is4xx(r.status) ? 'pass' : 'fail',
      detail: is4xx(r.status) ? 'Stale timestamps are rejected — captured requests cannot be replayed.' : 'Handler accepted a correctly signed request with a 1-hour-old timestamp — any captured webhook can be replayed forever.' });
  } else {
    add({ id: 'replayed-timestamp', name: 'Replayed old timestamp rejected', expected: '4xx', requests: [], verdict: 'skip',
      detail: `Provider "${provider}" signatures carry no timestamp, so there is nothing to replay-check. Replay protection for this provider must come from event-id deduplication in your handler, which this battery cannot observe.` });
  }

  // 6 — valid signature, malformed JSON body
  {
    const bad = '{"id":"evt_1","amount":';
    const r = await post(url, bad, signHeaders(bad, secret, nowSec));
    add({ id: 'malformed-json', name: 'Malformed JSON handled (4xx, not 500)', expected: '4xx',
      requests: [{ label: 'valid signature over truncated JSON', ...r }], verdict: is4xx(r.status) ? 'pass' : 'fail',
      detail: is4xx(r.status) ? 'Malformed JSON gets a clean 4xx.' : `Malformed JSON produced HTTP ${r.status ?? 'no response'} — a 500 here usually means an uncaught JSON.parse (often: parse happens before signature verification).` });
  }

  // 7 — oversized body robustness
  {
    const big = `{"id":"evt_big","data":"${'x'.repeat(1_100_000)}"}`;
    const r = await post(url, big, signHeaders(big, secret, nowSec));
    const ok = r.status !== null && r.status < 500;
    add({ id: 'oversized-body', name: 'Oversized body does not crash/hang handler', expected: `response within ${timeoutMs} ms, status < 500`,
      requests: [{ label: `validly signed ${Buffer.byteLength(big)}-byte body`, ...r }], verdict: ok ? 'pass' : 'fail',
      detail: ok ? `Handler answered HTTP ${r.status} in ${r.durationMs} ms.` : `Handler ${r.status === null ? 'did not answer within the timeout (hang/crash)' : `returned HTTP ${r.status}`} on a 1.1 MB body — set a body-size limit and answer 413.` });
  }

  const applicable = cases.filter((c) => c.verdict !== 'skip');
  const passed = applicable.filter((c) => c.verdict === 'pass').length;
  const criticalFail = cases.some((c) => (c.id === 'tampered-body' || c.id === 'wrong-secret') && c.verdict === 'fail');
  const frac = applicable.length ? passed / applicable.length : 0;
  const grade = criticalFail ? 'F' : frac === 1 ? 'A' : frac >= 0.8 ? 'B' : frac >= 0.6 ? 'C' : frac >= 0.4 ? 'D' : 'F';
  return { cases, summary: { applicable: applicable.length, passed, failed: applicable.length - passed, skipped: cases.length - applicable.length, grade, criticalFail } };
}

// ---------- source scan ----------
function scanSource(path) {
  const src = readFileSync(path, 'utf8');
  const lines = src.split('\n');
  const findLines = (re) => lines.map((t, i) => ({ line: i + 1, text: t.trim() })).filter((x) => re.test(x.text));
  const checks = [];

  // 1. timing-safe comparison
  {
    const tse = findLines(/timingSafeEqual/);
    const looseEq = findLines(/(signature|sig|hmac|digest|expected|v1)\w*\s*(===?|!==?)\s*\w|\w\s*(===?|!==?)\s*\w*(signature|sig|hmac|digest|expected|v1)/i);
    checks.push({ id: 'timing-safe-compare', name: 'Timing-safe signature comparison (crypto.timingSafeEqual)',
      verdict: tse.length ? 'pass' : 'fail',
      evidence: tse.length ? tse : looseEq,
      detail: tse.length ? 'Signatures are compared with timingSafeEqual.' : `No timingSafeEqual found${looseEq.length ? `; plain equality comparison at line ${looseEq[0].line}` : ''} — string equality leaks how many leading characters matched, enabling byte-by-byte forgery.` });
  }

  // 2. verify over raw bytes, before parsing
  {
    const parseLines = findLines(/JSON\.parse\s*\(/);
    const hmacLines = findLines(/createHmac\s*\(/);
    const stringifyAssign = findLines(/=\s*JSON\.stringify\s*\(/);
    const updateLines = findLines(/\.update\s*\(/);
    const reserializedVars = stringifyAssign.map((x) => (x.text.match(/(?:const|let|var)\s+(\w+)\s*=/) || [])[1]).filter(Boolean);
    const updateUsesReserialized = updateLines.filter((x) => /JSON\.stringify\s*\(/.test(x.text) || reserializedVars.some((v) => new RegExp(`\\b${v}\\b`).test(x.text)));
    const parseBeforeHmac = parseLines.length && hmacLines.length && parseLines[0].line < hmacLines[0].line;
    const fail = parseBeforeHmac || updateUsesReserialized.length > 0;
    checks.push({ id: 'raw-body-verification', name: 'Signature verified over raw bytes (not after JSON.parse / re-serialization)',
      verdict: fail ? 'fail' : 'pass',
      evidence: [...new Map((fail
        ? [...(parseBeforeHmac ? [parseLines[0], hmacLines[0]] : []), ...updateUsesReserialized, ...stringifyAssign.filter((x) => updateUsesReserialized.length)]
        : [...hmacLines.slice(0, 1), ...parseLines.slice(0, 1)]).map((x) => [x.line, x])).values()],
      detail: fail
        ? `${parseBeforeHmac ? `JSON.parse at line ${parseLines[0].line} runs before the first createHmac at line ${hmacLines[0].line}. ` : ''}${updateUsesReserialized.length ? `HMAC is fed a re-serialized body (${updateUsesReserialized.map((x) => `line ${x.line}`).join(', ')}). ` : ''}Re-serialization changes the bytes (whitespace, key order, duplicate keys), so unsigned byte variants verify — sign and check the raw request body instead.`
        : 'HMAC input is the raw request body; parsing happens after verification.' });
  }

  // 3. timestamp tolerance (only where Stripe-style timestamps are handled)
  {
    const stripeLines = findLines(/stripe-signature/i);
    if (!stripeLines.length) {
      checks.push({ id: 'timestamp-tolerance', name: 'Timestamp tolerance enforced (Stripe-style)', verdict: 'skip', evidence: [],
        detail: 'No Stripe-Signature handling found in this source — timestamp tolerance does not apply.' });
    } else {
      const tol = findLines(/tolerance|TOLERANCE|300|5\s*\*\s*60/);
      const ageCmp = findLines(/Math\.abs|Date\.now/);
      const tParse = findLines(/\bt\s*=|timestamp/i).filter((x) => !x.text.startsWith('//'));
      const ok = tol.length > 0 && ageCmp.length > 0;
      checks.push({ id: 'timestamp-tolerance', name: 'Timestamp tolerance enforced (Stripe-style)', verdict: ok ? 'pass' : 'fail',
        evidence: ok ? [...tol, ...ageCmp].slice(0, 3) : tParse.slice(0, 2),
        detail: ok ? 'Stripe timestamps are checked against a tolerance window.' : `Stripe-Signature is handled (line ${stripeLines[0].line}) but no tolerance window / age comparison was found — captured webhooks can be replayed indefinitely.` });
    }
  }

  // 4. hardcoded secret
  {
    const hard = findLines(/\b\w*(SECRET|secret|whsec|api[_-]?key|signing[_-]?key)\w*\s*[:=]\s*['"][^'"]{4,}['"]/i);
    const envRead = findLines(/process\.env\.\w*(SECRET|KEY)/i);
    checks.push({ id: 'hardcoded-secret', name: 'Secret not hardcoded in source', verdict: hard.length ? 'fail' : 'pass',
      evidence: hard.length ? hard.map((x) => ({ line: x.line, text: x.text.replace(/(['"])[^'"]+(['"])/, '$1<redacted>$2') })) : envRead,
      detail: hard.length ? `A secret-looking string literal is assigned in source (line ${hard[0].line}, value redacted) — anyone with the code has the signing secret. Read it from the environment.` : 'No hardcoded secret literal found; secret comes from the environment/config.' });
  }

  // 5. body-size limit
  {
    const limit = findLines(/MAX_\w*(BODY|SIZE|BYTES)|413|content-length|too large|bodyLimit|limit\s*:/i);
    checks.push({ id: 'body-size-limit', name: 'Request body-size limit present', verdict: limit.length ? 'pass' : 'fail',
      evidence: limit,
      detail: limit.length ? 'A body-size limit is enforced.' : 'No body-size limit found — an attacker can stream unbounded bodies into memory. Cap the body (e.g. 1 MB) and answer 413.' });
  }

  const applicable = checks.filter((c) => c.verdict !== 'skip');
  return { file: path, checks, summary: { applicable: applicable.length, passed: applicable.filter((c) => c.verdict === 'pass').length, failed: applicable.filter((c) => c.verdict === 'fail').length, skipped: checks.length - applicable.length } };
}

// ---------- report ----------
function renderReport(ev) {
  let out = '';
  if (ev.battery) {
    const b = ev.battery;
    out += `# Webhook signature test — ${ev.target.url} (provider: ${ev.target.provider})\n\n`;
    out += `**Grade: ${b.summary.grade}** — ${b.summary.passed}/${b.summary.applicable} applicable cases passed${b.summary.skipped ? ` (${b.summary.skipped} skipped)` : ''}${b.summary.criticalFail ? '. **Critical failure: forged/tampered payloads are accepted.**' : ''}\n\n`;
    out += `| # | Case | Expected | Actual | Verdict |\n|---|---|---|---|---|\n`;
    b.cases.forEach((c, i) => {
      const actual = c.requests.length ? c.requests.map((r) => `HTTP ${r.status ?? 'no response'}`).join(', ') : '—';
      out += `| ${i + 1} | ${c.name} | ${c.expected} | ${actual} | ${c.verdict.toUpperCase()} |\n`;
    });
    out += `\n## Case detail\n\n`;
    for (const c of b.cases) {
      out += `### ${c.name} — ${c.verdict.toUpperCase()}\n\n${c.detail}\n\n`;
      for (const r of c.requests) out += `- ${r.label}: HTTP ${r.status ?? 'no response'} (${r.durationMs} ms)${r.error ? ` — ${r.error}` : ''}${r.bodySnippet ? ` — \`${r.bodySnippet.replace(/`/g, "'").slice(0, 120)}\`` : ''}\n`;
      if (c.requests.length) out += '\n';
    }
  }
  if (ev.scan) {
    const s = ev.scan;
    out += `# Handler source scan — ${basename(s.file)}\n\n`;
    out += `**${s.summary.passed}/${s.summary.applicable} checks passed**${s.summary.skipped ? ` (${s.summary.skipped} skipped)` : ''}.\n\n`;
    out += `| Check | Verdict | Evidence |\n|---|---|---|\n`;
    for (const c of s.checks) {
      const e = c.evidence.length ? c.evidence.map((x) => `${basename(s.file)}:${x.line}`).join(', ') : '—';
      out += `| ${c.name} | ${c.verdict.toUpperCase()} | ${e} |\n`;
    }
    out += `\n## Scan detail\n\n`;
    for (const c of s.checks) {
      out += `### ${c.name} — ${c.verdict.toUpperCase()}\n\n${c.detail}\n\n`;
      for (const x of c.evidence) out += `- \`${basename(s.file)}:${x.line}\` — \`${x.text.replace(/`/g, "'").slice(0, 140)}\`\n`;
      if (c.evidence.length) out += '\n';
    }
  }
  out += `## Honest limits\n\nThis battery tests signature verification behavior over HTTP for the github, stripe, and generic HMAC-SHA256 schemes only. It cannot see event-id deduplication, downstream processing, TLS, or provider-specific schemes (e.g. Ed25519, Svix headers). The source scan is pattern-based: it flags the absence of known-good constructs, so a handler using a vetted library (e.g. Stripe's constructEvent) may show scan flags while behaving correctly — trust the battery verdicts over scan heuristics when they disagree.\n`;
  return out;
}

// ---------- main ----------
const evidence = { tool: 'webhook-signature-tester', version: '1.0.0', startedAt: new Date().toISOString(), timeoutMs, toleranceSec };
let exitCode = 0;
if (url) {
  evidence.target = { url, provider };
  evidence.battery = await runBattery();
  if (evidence.battery.summary.failed > 0) exitCode = 1;
}
if (scanPath) {
  evidence.scan = scanSource(scanPath);
  if (evidence.scan.summary.failed > 0) exitCode = 1;
}
if (jsonPath) writeFileSync(jsonPath, JSON.stringify(evidence, null, 2));
console.log(renderReport(evidence));
process.exit(exitCode);
