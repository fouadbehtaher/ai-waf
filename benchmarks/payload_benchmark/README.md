# Payload detection benchmark

A reproducible measurement of how many public attack payloads the ai-waf pipeline blocks, and how many legitimate requests it wrongly blocks.

## What it does

`run_benchmark.py` starts the real Flask app (`create_app`) with a stub backend and sends every test case through `/proxy/...` from a distinct client IP (so rate limiting and the adaptive blacklist do not distort the result). A request counts as blocked on HTTP 403 or 429. The WAF runs with default settings and the model artifact in `models/`.

- **Attacks (1,174):** SecLists lists, sampled with a fixed seed (1337): SQL injection (Generic-SQLi, 267), XSS (XSS-Jhaddix, 107), path traversal (LFI-Jhaddix, 400) and command injection (command-injection-commix, 400). Half are sent as GET query strings and half as JSON bodies.
- **Benign (1,400):** 1,200 requests built from SecLists names and common web words (searches, profile names, form posts, paths), plus 200 hand-written "looks risky but legitimate" inputs (apostrophes, SQL words in prose, URLs, `a<b and c>d`, `ls is a unix command`).
- **Dev / held-out split:** each payload goes to `dev` or `heldout` by SHA-1 parity. The detection rules were developed by looking only at misses in the `dev` half. The `heldout` numbers are the fair ones.

## Run it

```bash
pip install -r requirements.txt
./benchmarks/payload_benchmark/fetch_payloads.sh      # downloads the SecLists files (MIT)
BENCH_OUT=results.json python benchmarks/payload_benchmark/run_benchmark.py   # about 70 s
```

SecLists commit used for the published numbers: `16f750cd4548d4508bab061f474cda9a63da00f6` (fetch_payloads.sh the script is pinned to it by default; set `SECLISTS_REF` to use another).

## Results

| | Recall | Precision | False-positive rate |
|---|---|---|---|
| Before (commit 9769187) | 11.8% (138 of 1,174) | 78.0% | 2.8% (39 of 1,400) |
| After, all cases | 81.9% | 100% | 0% (0 of 1,400) |
| After, held-out half | 81.0% | 100% | 0% (0 of 711) |

Detection rate by attack family, after (held-out half): command injection 100%, XSS 100%, path traversal 68.8%, SQL injection 63.5%. Before (all cases): 2.3%, 29.9%, 11.5%, 19.1%. Median in-process latency is about 27 ms before and after (the test client, not a network figure).

Raw files: `results_baseline.json`, `results_after.json`, and the missed payloads in `misses_results_*.jsonl`.

## What changed in the WAF

The signature patterns ran on the raw text, so URL-encoded, double-encoded, HTML-entity and unicode-escaped payloads passed. `core/payload_normalizer.py` now decodes up to four layers, strips NUL bytes and SQL block comments, and the rule engine and feature extraction match on the raw and decoded text. The SQL injection pattern was also changed from single keywords (`select`, `update`, `drop`) to structured forms (`union select`, `select ... from`, `insert into`, `drop table`, quoted tautologies), which removed the false positives on ordinary sentences. The XSS, traversal and command injection patterns were widened to common variants. Tests: `tests/test_payload_normalizer.py`; the existing 47 tests still pass.

## Limits

- The attack lists are public and the patterns are signature based. This is not evidence against a real adversary who knows the rules.
- Many remaining SQL injection misses are fragments from the list (`PRINT`, `|`, `%29`, `sqlvuln;`) and bare file paths (`/etc/vfstab`, `/var/lock/samba`) that are not attacks by themselves. Base64-encoded traversal and `uni/**/on sel/**/ect` style splitting are not detected.
- The benign set is synthetic. A 0% false-positive rate on it does not carry over to real traffic.
- The WAF was measured at its default `block_threshold` of 0.72 with the bundled model, not tuned on these lists.
