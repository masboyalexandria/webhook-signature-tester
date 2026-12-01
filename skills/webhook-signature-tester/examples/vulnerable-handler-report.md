# Webhook signature test — http://127.0.0.1:38455/hook (provider: stripe)

**Grade: F** — 4/7 applicable cases passed. **Critical failure: forged/tampered payloads are accepted.**

| # | Case | Expected | Actual | Verdict |
|---|---|---|---|---|
| 1 | Valid signature accepted | 2xx | HTTP 200 | PASS |
| 2 | Tampered body rejected | 4xx for every sub-request | HTTP 401, HTTP 200, HTTP 200 | FAIL |
| 3 | Wrong-secret signature rejected | 4xx | HTTP 401 | PASS |
| 4 | Missing signature rejected | 4xx | HTTP 401 | PASS |
| 5 | Replayed old timestamp rejected | 4xx (timestamp 3600 s old, tolerance 300 s) | HTTP 200 | FAIL |
| 6 | Malformed JSON handled (4xx, not 500) | 4xx | HTTP 500 | FAIL |
| 7 | Oversized body does not crash/hang handler | response within 3000 ms, status < 500 | HTTP 200 | PASS |

## Case detail

### Valid signature accepted — PASS

Handler accepted a correctly signed payload.

- correctly signed payload: HTTP 200 (17 ms) — `{"received":true,"id":"evt_1","amount":100}`

### Tampered body rejected — FAIL

Handler did NOT reject: "duplicate-key smuggling (amount 999999 then 100; raw bytes never signed)" (HTTP 200); "body reformatted (pretty-printed) after signing" (HTTP 200). Accepting unsigned bytes means forged payloads get processed. The duplicate-key and reformat variants only pass handlers that verify a re-serialized body instead of the raw bytes.

- amount changed 100 -> 999999 after signing: HTTP 401 (2 ms) — `{"error":"bad signature"}`
- duplicate-key smuggling (amount 999999 then 100; raw bytes never signed): HTTP 200 (1 ms) — `{"received":true,"id":"evt_1","amount":100}`
- body reformatted (pretty-printed) after signing: HTTP 200 (1 ms) — `{"received":true,"id":"evt_1","amount":100}`

### Wrong-secret signature rejected — PASS

Signatures from another secret are rejected.

- signed with a different secret: HTTP 401 (1 ms) — `{"error":"bad signature"}`

### Missing signature rejected — PASS

Unsigned requests are rejected.

- no signature header: HTTP 401 (1 ms) — `{"error":"bad signature"}`

### Replayed old timestamp rejected — FAIL

Handler accepted a correctly signed request with a 1-hour-old timestamp — any captured webhook can be replayed forever.

- correctly signed but t=1796142652 (3600 s in the past): HTTP 200 (2 ms) — `{"received":true,"id":"evt_1","amount":100}`

### Malformed JSON handled (4xx, not 500) — FAIL

Malformed JSON produced HTTP 500 — a 500 here usually means an uncaught JSON.parse (often: parse happens before signature verification).

- valid signature over truncated JSON: HTTP 500 (52 ms) — `{"error":"internal error"}`

### Oversized body does not crash/hang handler — PASS

Handler answered HTTP 200 in 36 ms.

- validly signed 1100026-byte body: HTTP 200 (36 ms) — `{"received":true,"id":"evt_big","amount":null}`

# Handler source scan — vulnerable-handler.mjs

**0/5 checks passed**.

| Check | Verdict | Evidence |
|---|---|---|
| Timing-safe signature comparison (crypto.timingSafeEqual) | FAIL | vulnerable-handler.mjs:43 |
| Signature verified over raw bytes (not after JSON.parse / re-serialization) | FAIL | vulnerable-handler.mjs:26, vulnerable-handler.mjs:32, vulnerable-handler.mjs:38, vulnerable-handler.mjs:41, vulnerable-handler.mjs:27 |
| Timestamp tolerance enforced (Stripe-style) | FAIL | vulnerable-handler.mjs:36 |
| Secret not hardcoded in source | FAIL | vulnerable-handler.mjs:12 |
| Request body-size limit present | FAIL | — |

## Scan detail

### Timing-safe signature comparison (crypto.timingSafeEqual) — FAIL

No timingSafeEqual found; plain equality comparison at line 43 — string equality leaks how many leading characters matched, enabling byte-by-byte forgery.

- `vulnerable-handler.mjs:43` — `if (!(provided == expected)) return send(res, 401, { error: 'bad signature' });`

### Signature verified over raw bytes (not after JSON.parse / re-serialization) — FAIL

JSON.parse at line 26 runs before the first createHmac at line 32. HMAC is fed a re-serialized body (line 32, line 38, line 41). Re-serialization changes the bytes (whitespace, key order, duplicate keys), so unsigned byte variants verify — sign and check the raw request body instead.

- `vulnerable-handler.mjs:26` — `const payload = JSON.parse(raw);`
- `vulnerable-handler.mjs:32` — `expected = 'sha256=${createHmac('sha256', SECRET).update(reserialized).digest('hex')}';`
- `vulnerable-handler.mjs:38` — `expected = createHmac('sha256', SECRET).update('${t}.${reserialized}').digest('hex');`
- `vulnerable-handler.mjs:41` — `expected = createHmac('sha256', SECRET).update(reserialized).digest('hex');`
- `vulnerable-handler.mjs:27` — `const reserialized = JSON.stringify(payload);`

### Timestamp tolerance enforced (Stripe-style) — FAIL

Stripe-Signature is handled (line 34) but no tolerance window / age comparison was found — captured webhooks can be replayed indefinitely.

- `vulnerable-handler.mjs:36` — `const t = parts.t;`

### Secret not hardcoded in source — FAIL

A secret-looking string literal is assigned in source (line 12, value redacted) — anyone with the code has the signing secret. Read it from the environment.

- `vulnerable-handler.mjs:12` — `const SECRET = '<redacted>';`

### Request body-size limit present — FAIL

No body-size limit found — an attacker can stream unbounded bodies into memory. Cap the body (e.g. 1 MB) and answer 413.

## Honest limits

This battery tests signature verification behavior over HTTP for the github, stripe, and generic HMAC-SHA256 schemes only. It cannot see event-id deduplication, downstream processing, TLS, or provider-specific schemes (e.g. Ed25519, Svix headers). The source scan is pattern-based: it flags the absence of known-good constructs, so a handler using a vetted library (e.g. Stripe's constructEvent) may show scan flags while behaving correctly — trust the battery verdicts over scan heuristics when they disagree.

