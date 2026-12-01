#!/usr/bin/env node
// good-handler.mjs — reference webhook handler that does verification right.
// Used as the PASS fixture for Webhook Signature Tester proof runs.
// Zero dependencies. Env: PORT (0 = ephemeral), WEBHOOK_SECRET,
// WEBHOOK_PROVIDER (github|stripe|generic, default stripe).
import { createHmac, timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';

const SECRET = process.env.WEBHOOK_SECRET || '';
const PROVIDER = (process.env.WEBHOOK_PROVIDER || 'stripe').toLowerCase();
const TOLERANCE_SEC = 300;
const MAX_BODY_BYTES = 1_000_000;

function hmacDigest(data) {
  return createHmac('sha256', SECRET).update(data).digest();
}

function signaturesMatch(expectedDigest, providedHex) {
  const provided = Buffer.from(providedHex || '', 'hex');
  if (provided.length !== expectedDigest.length) return false;
  return timingSafeEqual(expectedDigest, provided);
}

// Verify over the RAW request bytes, before any JSON parsing.
function verifySignature(rawBody, headers) {
  if (PROVIDER === 'github') {
    const header = headers['x-hub-signature-256'];
    if (!header || !header.startsWith('sha256=')) return { ok: false, status: 400, error: 'missing signature' };
    const ok = signaturesMatch(hmacDigest(rawBody), header.slice('sha256='.length));
    return ok ? { ok: true } : { ok: false, status: 401, error: 'signature mismatch' };
  }
  if (PROVIDER === 'stripe') {
    const header = headers['stripe-signature'];
    if (!header) return { ok: false, status: 400, error: 'missing signature' };
    const parts = Object.fromEntries(header.split(',').map((p) => p.split('=')));
    const t = Number(parts.t);
    if (!Number.isFinite(t) || !parts.v1) return { ok: false, status: 400, error: 'malformed signature header' };
    const ageSec = Math.abs(Math.floor(Date.now() / 1000) - t);
    if (ageSec > TOLERANCE_SEC) return { ok: false, status: 400, error: 'timestamp outside tolerance' };
    const expected = createHmac('sha256', SECRET).update(`${t}.`).update(rawBody).digest();
    return signaturesMatch(expected, parts.v1) ? { ok: true } : { ok: false, status: 401, error: 'signature mismatch' };
  }
  const header = headers['x-signature'];
  if (!header) return { ok: false, status: 400, error: 'missing signature' };
  return signaturesMatch(hmacDigest(rawBody), header) ? { ok: true } : { ok: false, status: 401, error: 'signature mismatch' };
}

function send(res, status, obj) {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(obj));
}

const server = createServer((req, res) => {
  if (req.method !== 'POST') return send(res, 405, { error: 'method not allowed' });
  const chunks = [];
  let total = 0;
  let tooLarge = false;
  req.on('data', (chunk) => {
    total += chunk.length;
    if (total > MAX_BODY_BYTES) { tooLarge = true; return; } // keep draining, stop storing
    chunks.push(chunk);
  });
  req.on('end', () => {
    if (tooLarge) return send(res, 413, { error: 'payload too large' });
    const rawBody = Buffer.concat(chunks);
    const verdict = verifySignature(rawBody, req.headers);
    if (!verdict.ok) return send(res, verdict.status, { error: verdict.error });
    let payload;
    try {
      payload = JSON.parse(rawBody.toString('utf8'));
    } catch {
      return send(res, 400, { error: 'invalid JSON' });
    }
    return send(res, 200, { received: true, id: payload.id ?? null });
  });
});

server.listen(Number(process.env.PORT || 0), () => {
  console.log(`LISTENING ${server.address().port}`);
});
