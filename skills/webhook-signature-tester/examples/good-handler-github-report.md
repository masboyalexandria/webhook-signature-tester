# Webhook signature test — http://127.0.0.1:33595/hook (provider: github)

**Grade: A** — 6/6 applicable cases passed (1 skipped)

| # | Case | Expected | Actual | Verdict |
|---|---|---|---|---|
| 1 | Valid signature accepted | 2xx | HTTP 200 | PASS |
| 2 | Tampered body rejected | 4xx for every sub-request | HTTP 401, HTTP 401, HTTP 401 | PASS |
| 3 | Wrong-secret signature rejected | 4xx | HTTP 401 | PASS |
| 4 | Missing signature rejected | 4xx | HTTP 400 | PASS |
| 5 | Replayed old timestamp rejected | 4xx | — | SKIP |
| 6 | Malformed JSON handled (4xx, not 500) | 4xx | HTTP 400 | PASS |
| 7 | Oversized body does not crash/hang handler | response within 3000 ms, status < 500 | HTTP 413 | PASS |

## Case detail

### Valid signature accepted — PASS

Handler accepted a correctly signed payload.

- correctly signed payload: HTTP 200 (80 ms) — `{"received":true,"id":"evt_1"}`

### Tampered body rejected — PASS

All tampered variants rejected — the handler verifies the exact raw bytes that were signed.

- amount changed 100 -> 999999 after signing: HTTP 401 (4 ms) — `{"error":"signature mismatch"}`
- duplicate-key smuggling (amount 999999 then 100; raw bytes never signed): HTTP 401 (3 ms) — `{"error":"signature mismatch"}`
- body reformatted (pretty-printed) after signing: HTTP 401 (2 ms) — `{"error":"signature mismatch"}`

### Wrong-secret signature rejected — PASS

Signatures from another secret are rejected.

- signed with a different secret: HTTP 401 (3 ms) — `{"error":"signature mismatch"}`

### Missing signature rejected — PASS

Unsigned requests are rejected.

- no signature header: HTTP 400 (2 ms) — `{"error":"missing signature"}`

### Replayed old timestamp rejected — SKIP

Provider "github" signatures carry no timestamp, so there is nothing to replay-check. Replay protection for this provider must come from event-id deduplication in your handler, which this battery cannot observe.

### Malformed JSON handled (4xx, not 500) — PASS

Malformed JSON gets a clean 4xx.

- valid signature over truncated JSON: HTTP 400 (2 ms) — `{"error":"invalid JSON"}`

### Oversized body does not crash/hang handler — PASS

Handler answered HTTP 413 in 10 ms.

- validly signed 1100026-byte body: HTTP 413 (10 ms) — `{"error":"payload too large"}`

## Honest limits

This battery tests signature verification behavior over HTTP for the github, stripe, and generic HMAC-SHA256 schemes only. It cannot see event-id deduplication, downstream processing, TLS, or provider-specific schemes (e.g. Ed25519, Svix headers). The source scan is pattern-based: it flags the absence of known-good constructs, so a handler using a vetted library (e.g. Stripe's constructEvent) may show scan flags while behaving correctly — trust the battery verdicts over scan heuristics when they disagree.

