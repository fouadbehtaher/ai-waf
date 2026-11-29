"""Reproducible detection benchmark for the ai-waf pipeline.

Sends public attack payloads (SecLists) and benign requests through the real
Flask app (create_app) with a stub backend, and records which requests the WAF
blocks (HTTP 403). Nothing is tuned on these lists: the WAF runs with its
default settings and the model artifact in models/.

Usage:  ./fetch_payloads.sh && python benchmarks/payload_benchmark/run_benchmark.py
"""
import hashlib
import json
import random
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import quote

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))

import os
os.environ.setdefault("WAF_ADMIN_PASSWORD", "Admin123!")
os.environ.setdefault("WAF_ANALYST_PASSWORD", "Analyst123!")
os.environ.setdefault("WAF_VIEWER_PASSWORD", "Viewer123!")

from flask import Flask, jsonify
from werkzeug.serving import make_server

from config import settings
from main import create_app

SEED = 1337
PER_CLASS_CAP = int(os.environ.get("BENCH_PER_CLASS", "400"))
BENIGN_N = int(os.environ.get("BENCH_BENIGN", "1200"))
PAY = HERE / "payloads"


def read_lines(name):
    out = []
    for line in (PAY / name).read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip("\r\n")
        if line.strip() and not line.startswith("#"):
            out.append(line)
    return out


# Legitimate inputs that merely look risky: apostrophes, SQL words in prose, URLs, HTML-ish text, shell-ish words.
TRICKY_BENIGN = [
    "{n}'s order history",
    "O'{n} family restaurant",
    "how to select a seat on the plane",
    "update my shipping address to 12 Main Street",
    "delete account instructions for {n}",
    "union station parking and opening hours",
    "drop off time for {n} on Friday",
    "price < 50 and rating > 4",
    "tom & jerry, salt & pepper",
    "50% off, code SAVE50",
    "contact {n} at {n}@example.com",
    "https://example.com/path?page=2&sort=asc",
    "C++ vs C# vs Python/Java",
    "what is 2+2=4 in math class",
    "the script for the play and the alert on my phone",
    "a<b and c>d in the proof",
    "ls is a unix command, cat is an animal",
    "meeting at 10:30; bring {n}",
    "path /home/{n}/documents is fine",
    "100% (really) sure -- thanks",
]


def sample(items, n, rng):
    items = list(dict.fromkeys(items))
    rng.shuffle(items)
    return items[:n]


def split_of(payload):
    """Deterministic dev / heldout split by payload hash. Rules are developed on dev misses only."""
    return "dev" if int(hashlib.sha1(payload.encode("utf-8", "ignore")).hexdigest(), 16) % 2 == 0 else "heldout"


def build_cases():
    rng = random.Random(SEED)
    cases = []
    classes = {
        "sqli": "Generic-SQLi.txt",
        "xss": "XSS-Jhaddix.txt",
        "path_traversal": "LFI-Jhaddix.txt",
        "command_injection": "command-injection-commix.txt",
    }
    for cls, fname in classes.items():
        for p in sample(read_lines(fname), PER_CLASS_CAP, rng):
            cases.append({"label": 1, "family": cls, "payload": p})
    names = read_lines("names.txt")
    words = read_lines("common.txt")
    for _ in range(BENIGN_N):
        kind = rng.choice(["search", "profile", "login_form", "path"])
        if kind == "search":
            q = " ".join(rng.sample(words, rng.randint(1, 3)))
            cases.append({"label": 0, "family": "benign_search", "payload": q})
        elif kind == "profile":
            cases.append({"label": 0, "family": "benign_profile", "payload": "{} {}".format(rng.choice(names), rng.choice(names))})
        elif kind == "login_form":
            cases.append({"label": 0, "family": "benign_form", "payload": "user={}&remember=1".format(rng.choice(names).lower())})
        else:
            cases.append({"label": 0, "family": "benign_path", "payload": rng.choice(words)})
    for _ in range(BENIGN_N // 6):
        cases.append({"label": 0, "family": "benign_tricky", "payload": rng.choice(TRICKY_BENIGN).format(n=rng.choice(names))})
    rng.shuffle(cases)
    return cases


class Backend:
    def __init__(self):
        app = Flask("stub-backend")

        @app.route("/", defaults={"p": ""}, methods=["GET", "POST"])
        @app.route("/<path:p>", methods=["GET", "POST"])
        def ok(p):
            return jsonify({"ok": True})

        self.server = make_server("127.0.0.1", 0, app, threaded=True)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


def main():
    if not (PAY / "Generic-SQLi.txt").exists():
        sys.exit("Run ./fetch_payloads.sh first")
    backend = Backend()
    tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    cfg = settings.with_overrides(
        db_path=Path(tmp.name) / "bench.sqlite3",
        backend_base_url="http://127.0.0.1:{}".format(backend.port),
        transparent_proxy=False,
        debug=False,
        rate_limit_max_requests=10 ** 9,
    )
    app = create_app(cfg)
    app.testing = True
    client = app.test_client()

    cases = build_cases()
    rows = []
    for i, c in enumerate(cases):
        ip = "10.{}.{}.{}".format((i >> 16) & 255, (i >> 8) & 255, (i & 255) or 1)
        env = {"REMOTE_ADDR": ip}
        p = c["payload"]
        t0 = time.perf_counter()
        if c["family"] == "benign_form":
            r = client.post("/proxy/login", data=p, content_type="application/x-www-form-urlencoded", environ_base=env)
        elif c["family"] == "benign_path":
            r = client.get("/proxy/" + quote(p.lstrip("/"), safe="/"), environ_base=env)
        elif i % 2 == 0:
            r = client.get("/proxy/search?q=" + quote(p, safe=""), environ_base=env)
        else:
            r = client.post("/proxy/search", data=json.dumps({"q": p}), content_type="application/json", environ_base=env)
        ms = (time.perf_counter() - t0) * 1000
        rows.append({"split": split_of(c["payload"]), "label": c["label"], "family": c["family"], "status": r.status_code, "blocked": int(r.status_code in (403, 429)), "ms": ms})

    def metrics(sel):
        attacks = [r for r in sel if r["label"] == 1]
        benign = [r for r in sel if r["label"] == 0]
        tp = sum(r["blocked"] for r in attacks)
        fp = sum(r["blocked"] for r in benign)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / len(attacks) if attacks else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        fam = sorted({r["family"] for r in attacks})
        return {
            "attacks": len(attacks), "benign": len(benign),
            "true_positives": tp, "false_negatives": len(attacks) - tp, "false_positives": fp,
            "recall": round(recall, 4), "precision": round(precision, 4), "f1": round(f1, 4),
            "false_positive_rate": round(fp / len(benign), 4) if benign else 0.0,
            "detection_rate_by_family": {f: round(sum(r["blocked"] for r in attacks if r["family"] == f) / len([r for r in attacks if r["family"] == f]), 4) for f in fam},
            "attack_count_by_family": {f: len([r for r in attacks if r["family"] == f]) for f in fam},
        }

    lat = sorted(r["ms"] for r in rows)
    result = {
        "seed": SEED,
        "all": metrics(rows),
        "dev_split": metrics([r for r in rows if r["split"] == "dev"]),
        "heldout_split": metrics([r for r in rows if r["split"] == "heldout"]),
        "status_codes": {str(s): sum(1 for r in rows if r["status"] == s) for s in sorted({r["status"] for r in rows})},
        "latency_ms_in_process": {"p50": round(statistics.median(lat), 2), "p95": round(lat[int(0.95 * len(lat)) - 1], 2)},
    }
    out = os.environ.get("BENCH_OUT", "results.json")
    (HERE / out).write_text(json.dumps(result, indent=2))
    misses = [c for c, r in zip(cases, rows) if r["label"] == 1 and not r["blocked"]]
    (HERE / "misses_{}".format(out.replace(".json", ".jsonl"))).write_text("\n".join(json.dumps({"family": c["family"], "split": split_of(c["payload"]), "payload": c["payload"]}) for c in misses))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
