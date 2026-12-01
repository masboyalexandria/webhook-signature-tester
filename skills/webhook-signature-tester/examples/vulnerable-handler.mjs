#!/usr/bin/env node
// vulnerable-handler.mjs — INTENTIONALLY FLAWED test fixture. Do not deploy.
// It reproduces the mistakes found in copy-pasted webhook tutorials:
// the body is parsed first and the signature is checked against a
// re-serialized copy, the comparison is plain string equality, the
// Stripe timestamp is never aged, and the secret sits in the source.
// Used as the FAIL fixture for Webhook Signature Tester proof runs.
// Zero dependencies. Env: PORT (0 = ephemeral), WEBHOOK_PROVIDER.
import { createHmac } from 'node:crypto';
import { createServer } from 'node:http';

const SECRET = 'whsec_hardcoded_fixture_secret';
const PROVIDER = (process.env.WEBHOOK_PROVIDER || 'stripe').toLowerCase();

function send(res, status, obj) {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(obj));
}

const server = createServer((req, res) => {
  if (req.method !== 'POST') return send(res, 405, { error: 'method not allowed' });
  let raw = '';
  req.on('data', (chunk) => { raw += chunk; });
  req.on('end', () => {
    try {
      const payload = JSON.parse(raw);
      const reserialized = JSON.stringify(payload);
      let provided;
      let expected;
      if (PROVIDER === 'github') {
        provided = req.headers['x-hub-signature-256'];
        expected = `sha256=${createHmac('sha256', SECRET).update(reserialized).digest('hex')}`;
      } else if (PROVIDER === 'stripe') {
        const header = req.headers['stripe-signature'] || '';
        const parts = Object.fromEntries(header.split(',').map((p) => p.split('=')));
        const t = parts.t;
        provided = parts.v1;
        expected = createHmac('sha256', SECRET).update(`${t}.${reserialized}`).digest('hex');
      } else {
        provided = req.headers['x-signature'];
        expected = createHmac('sha256', SECRET).update(reserialized).digest('hex');
      }
      if (!(provided == expected)) return send(res, 401, { error: 'bad signature' });
      return send(res, 200, { received: true, id: payload.id ?? null, amount: payload.amount ?? null });
    } catch (err) {
      return send(res, 500, { error: 'internal error' });
    }
  });
});

server.listen(Number(process.env.PORT || 0), () => {
  console.log(`LISTENING ${server.address().port}`);
});
