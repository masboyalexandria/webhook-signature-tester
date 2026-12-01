# Webhook signature test — http://127.0.0.1:37475/hook (provider: stripe)

**Grade: A** — 7/7 applicable cases passed

| # | Case | Expected | Actual | Verdict |
|---|---|---|---|---|
| 1 | Valid signature accepted | 2xx | HTTP 200 | PASS |
| 2 | Tampered body rejected | 4xx for every sub-request | HTTP 401, HTTP 401, HTTP 401 | PASS |
| 3 | Wrong-secret signature rejected | 4xx | HTTP 401 | PASS |
| 4 | Missing signature rejected | 4xx | HTTP 400 | PASS |
| 5 | Replayed old timestamp rejected | 4xx (timestamp 3600 s old, tolerance 300 s) | HTTP 400 | PASS |
| 6 | Malformed JSON handled (4xx, not 500) | 4xx | HTTP 400 | PASS |
| 7 | Oversized body does not crash/hang handler | response within 3000 ms, status < 500 | HTTP 413 | PASS |

## Case detail

### Valid signature accepted — PASS

Handler accepted a correctly signed payload.

- correctly signed payload: HTTP 200 (74 ms) — `{"received":true,"id":"evt_1"}`

### Tampered body rejected — PASS

All tampered variants rejected — the handler verifies the exact raw bytes that were signed.

- amount changed 100 -> 999999 after signing: HTTP 401 (4 ms) — `{"error":"signature mismatch"}`
- duplicate-key smuggling (amount 999999 then 100; raw bytes never signed): HTTP 401 (2 ms) — `{"error":"signature mismatch"}`
- body reformatted (pretty-printed) after signing: HTTP 401 (2 ms) — `{"error":"signature mismatch"}`

### Wrong-secret signature rejected — PASS

Signatures from another secret are rejected.

- signed with a different secret: HTTP 401 (2 ms) — `{"error":"signature mismatch"}`

### Missing signature rejected — PASS

Unsigned requests are rejected.

- no signature header: HTTP 400 (2 ms) — `{"error":"missing signature"}`

### Replayed old timestamp rejected — PASS

Stale timestamps are rejected — captured requests cannot be replayed.

- correctly signed but t=1796142651 (3600 s in the past): HTTP 400 (2 ms) — `{"error":"timestamp outside tolerance"}`

### Malformed JSON handled (4xx, not 500) — PASS

Malformed JSON gets a clean 4xx.

- valid signature over truncated JSON: HTTP 400 (2 ms) — `{"error":"invalid JSON"}`

### Oversized body does not crash/hang handler — PASS

Handler answered HTTP 413 in 13 ms.

- validly signed 1100026-byte body: HTTP 413 (13 ms) — `{"error":"payload too large"}`

# Handler source scan — good-handler.mjs

**5/5 checks passed**.

| Check | Verdict | Evidence |
|---|---|---|
| Timing-safe signature comparison (crypto.timingSafeEqual) | PASS | good-handler.mjs:6, good-handler.mjs:21 |
| Signature verified over raw bytes (not after JSON.parse / re-serialization) | PASS | good-handler.mjs:15, good-handler.mjs:70 |
| Timestamp tolerance enforced (Stripe-style) | PASS | good-handler.mjs:11, good-handler.mjs:39, good-handler.mjs:38 |
| Secret not hardcoded in source | PASS | good-handler.mjs:9 |
| Request body-size limit present | PASS | good-handler.mjs:12, good-handler.mjs:60, good-handler.mjs:64 |

## Scan detail

### Timing-safe signature comparison (crypto.timingSafeEqual) — PASS

Signatures are compared with timingSafeEqual.

- `good-handler.mjs:6` — `import { createHmac, timingSafeEqual } from 'node:crypto';`
- `good-handler.mjs:21` — `return timingSafeEqual(expectedDigest, provided);`

### Signature verified over raw bytes (not after JSON.parse / re-serialization) — PASS

HMAC input is the raw request body; parsing happens after verification.

- `good-handler.mjs:15` — `return createHmac('sha256', SECRET).update(data).digest();`
- `good-handler.mjs:70` — `payload = JSON.parse(rawBody.toString('utf8'));`

### Timestamp tolerance enforced (Stripe-style) — PASS

Stripe timestamps are checked against a tolerance window.

- `good-handler.mjs:11` — `const TOLERANCE_SEC = 300;`
- `good-handler.mjs:39` — `if (ageSec > TOLERANCE_SEC) return { ok: false, status: 400, error: 'timestamp outside tolerance' };`
- `good-handler.mjs:38` — `const ageSec = Math.abs(Math.floor(Date.now() / 1000) - t);`

### Secret not hardcoded in source — PASS

No hardcoded secret literal found; secret comes from the environment/config.

- `good-handler.mjs:9` — `const SECRET = process.env.WEBHOOK_SECRET || '';`

### Request body-size limit present — PASS

A body-size limit is enforced.

- `good-handler.mjs:12` — `const MAX_BODY_BYTES = 1_000_000;`
- `good-handler.mjs:60` — `if (total > MAX_BODY_BYTES) { tooLarge = true; return; } // keep draining, stop storing`
- `good-handler.mjs:64` — `if (tooLarge) return send(res, 413, { error: 'payload too large' });`

## Honest limits

This battery tests signature verification behavior over HTTP for the github, stripe, and generic HMAC-SHA256 schemes only. It cannot see event-id deduplication, downstream processing, TLS, or provider-specific schemes (e.g. Ed25519, Svix headers). The source scan is pattern-based: it flags the absence of known-good constructs, so a handler using a vetted library (e.g. Stripe's constructEvent) may show scan flags while behaving correctly — trust the battery verdicts over scan heuristics when they disagree.

