"""Latency and memory benchmark for the RF and CNN-LSTM scorers. Protocol: benchmarks/BENCHMARK_PROTOCOL.md.

In-process only: FastAPI TestClient, in-memory SQLite, no server, no network and
no .env. Not included: PostgreSQL, uvicorn, sockets, TLS, the browser extension.
TestClient overhead is part of every measured /audit request.

Usage (from backend/):
  python -B benchmarks/latency.py --orchestrate --out-dir <new empty dir>
Internal modes used by the orchestrator: --make-urls <file>, --child.
"""
import argparse
import hashlib
import importlib.metadata
import json
import os
import platform
import random
import resource
import subprocess
import sys
import time
import types
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
URL_SEED = 20261128
URL_BUCKETS = (("short", 15, 40, 600), ("typical", 41, 120, 1080), ("long", 121, 256, 480), ("over_256", 257, 600, 240))
WARMUP = 100
REPEATS = 3
RUN_GROUPS = (("rf", "rf", 1), ("cnn_lstm_t1", "cnn_lstm", 1), ("cnn_lstm_t4", "cnn_lstm", 4))

SCHEMES = ["https://", "https://", "http://", "http://www.", "https://www.", ""]
WORDS = ["login", "secure", "account", "verify", "update", "bank", "pay", "portal", "support", "billing", "mail",
         "cloud", "shop", "news", "alpha", "bravo", "delta", "echo", "kilo", "lima"]
TLDS = ["example.com", "example.org", "example.net", "example", "test", "invalid", "com.example", "co.example"]
DOC_NETS = ["192.0.2.", "198.51.100.", "203.0.113."]
ALNUM = "abcdefghijklmnopqrstuvwxyz0123456789"
KEYS = ["id", "q", "redirect", "token", "next", "u", "a", "page", "session", "ref"]


def token(rng, low, high):
    chars = ALNUM
    text = "".join(rng.choice(chars) for _ in range(rng.randint(low, high)))
    roll = rng.random()
    if roll < 0.15:
        cut = rng.randint(1, max(1, len(text) - 1))
        text = text[:cut] + rng.choice(["-", "_", "."]) + text[cut:]
    elif roll < 0.2:
        text += "%" + rng.choice(["20", "2F", "3D", "C3%A9"])
    return text


def host(rng):
    if rng.random() < 0.07:
        return rng.choice(DOC_NETS) + str(rng.randint(1, 254))
    labels = [rng.choice(WORDS) + (str(rng.randint(0, 99)) if rng.random() < 0.3 else "") for _ in range(rng.randint(0, 3))]
    labels.append(rng.choice(WORDS) + "-" + rng.choice(WORDS) if rng.random() < 0.15 else rng.choice(WORDS))
    return ".".join(labels + [rng.choice(TLDS)])


def candidate(rng, low, high):
    target = rng.randint(low, high)
    url = rng.choice(SCHEMES) + host(rng)
    has_query = False
    while len(url) < target:
        if rng.random() < 0.6 or (not has_query and rng.random() < 0.3):
            if has_query:
                url += "&" + rng.choice(KEYS) + "=" + token(rng, 1, 24)
            else:
                url += "?" + rng.choice(KEYS) + "=" + token(rng, 1, 24)
                has_query = True
        elif has_query:
            url += "&" + rng.choice(KEYS) + "=" + token(rng, 1, 24)
        else:
            url += "/" + token(rng, 2, 24)
        if len(url) > high:
            return None
    return url


def make_urls(path):
    sys.path.insert(0, str(BACKEND_DIR))
    from url_features import FeatureExtractionError, features_for_url

    rng = random.Random(URL_SEED)
    seen = set()
    urls = []
    for name, low, high, count in URL_BUCKETS:
        accepted = 0
        attempts = 0
        while accepted < count:
            attempts += 1
            if attempts > count * 200:
                raise SystemExit("could not fill bucket " + name)
            url = candidate(rng, low, high)
            if url is None or url in seen or not low <= len(url) <= high:
                continue
            try:
                features_for_url(url)
            except FeatureExtractionError:
                continue
            seen.add(url)
            urls.append(url)
            accepted += 1
    rng.shuffle(urls)
    Path(path).write_text("\n".join(urls) + "\n", encoding="utf-8")
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def bucket_of(length):
    for name, low, high, _ in URL_BUCKETS:
        if low <= length <= high:
            return name
    return "unbucketed"


def current_rss_bytes():
    out = subprocess.run(["ps", "-o", "rss=", "-p", str(os.getpid())], capture_output=True, text=True, check=True).stdout
    return int(out.strip()) * 1024


def peak_rss_bytes():
    value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return value if sys.platform == "darwin" else value * 1024


def percentile(sorted_values, q):
    position = (len(sorted_values) - 1) * q / 100.0
    low = int(position)
    high = min(low + 1, len(sorted_values) - 1)
    return sorted_values[low] + (sorted_values[high] - sorted_values[low]) * (position - low)


def summarize(values_ms):
    ordered = sorted(values_ms)
    total_seconds = sum(values_ms) / 1000.0
    return {"count": len(ordered), "p50_ms": percentile(ordered, 50), "p95_ms": percentile(ordered, 95),
            "p99_ms": percentile(ordered, 99), "mean_ms": sum(ordered) / len(ordered), "min_ms": ordered[0],
            "max_ms": ordered[-1], "throughput_per_second": len(ordered) / total_seconds}


def by_bucket(values_ms, buckets):
    grouped = {}
    for value, bucket in zip(values_ms, buckets):
        grouped.setdefault(bucket, []).append(value)
    return {name: summarize(vals) for name, vals in sorted(grouped.items())}


def package_version(name):
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "not installed"


def run_text(command):
    try:
        return subprocess.run(command, capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def power_source():
    if sys.platform == "darwin":
        text = run_text(["pmset", "-g", "batt"])
        first = text.splitlines()[0] if text else "unknown"
        return first
    return "unknown"


def cpu_brand():
    if sys.platform == "darwin":
        return run_text(["sysctl", "-n", "machdep.cpu.brand_string"])
    return platform.processor() or "unknown"


def environment_record():
    return {"platform": platform.platform(), "machine": platform.machine(), "cpu": cpu_brand(),
            "logical_cpus": os.cpu_count(), "python": platform.python_version(), "numpy": package_version("numpy"),
            "scikit_learn": package_version("scikit-learn"), "torch": package_version("torch"),
            "power_source": power_source(),
            "git_commit": run_text(["git", "-C", str(BACKEND_DIR), "rev-parse", "HEAD"]),
            "git_dirty": bool(run_text(["git", "-C", str(BACKEND_DIR), "status", "--porcelain"]))}


def child_run(scorer, threads, urls_path, expected_sha, warmup):
    os.environ["PHISHAUDIT_SCORER"] = scorer
    os.environ["PHISHAUDIT_CNN_THREADS"] = str(threads)
    os.environ["DATABASE_URL"] = "sqlite://"
    dotenv = types.ModuleType("dotenv")
    dotenv.load_dotenv = lambda *a, **k: False
    sys.modules["dotenv"] = dotenv
    sys.path.insert(0, str(BACKEND_DIR))

    raw = Path(urls_path).read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_sha:
        raise SystemExit("URL set hash mismatch")
    urls = raw.decode("utf-8").splitlines()
    buckets = [bucket_of(len(u)) for u in urls]

    rss_process_start = current_rss_bytes()
    started = time.perf_counter()
    import numpy
    import sklearn
    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    import main
    import ml_engine
    from connection import Base, get_db
    import_stack_seconds = time.perf_counter() - started
    torch_loaded_by_stack = "torch" in sys.modules

    rss_before_load = current_rss_bytes()
    torch_record = None
    if scorer == "cnn_lstm":
        rss_pre_torch = current_rss_bytes()
        started = time.perf_counter()
        import torch
        torch_import_seconds = time.perf_counter() - started
        rss_post_torch = current_rss_bytes()
        torch_record = {"import_seconds": torch_import_seconds, "rss_before_bytes": rss_pre_torch,
                        "rss_after_bytes": rss_post_torch, "rss_delta_bytes": rss_post_torch - rss_pre_torch}

    started = time.perf_counter()
    loaded = ml_engine.load_model()
    load_seconds = time.perf_counter() - started
    if not loaded:
        raise SystemExit("model failed to load: " + str(ml_engine.model_info()["model_error"]))
    rss_after_load = current_rss_bytes()

    started = time.perf_counter()
    first = ml_engine.predict(urls[0])
    first_prediction_ms = (time.perf_counter() - started) * 1000.0
    if first["status"] == "Error":
        raise SystemExit("first prediction failed: " + str(first["error"]))

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, autocommit=False, autoflush=False)

    def override():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    main.app.dependency_overrides[get_db] = override
    client = TestClient(main.app)

    for i in range(warmup):
        ml_engine.predict(urls[i % len(urls)])
    predict_ms, predict_errors = [], 0
    for url in urls:
        t = time.perf_counter()
        result = ml_engine.predict(url)
        predict_ms.append((time.perf_counter() - t) * 1000.0)
        if result["status"] == "Error":
            predict_errors += 1

    for i in range(warmup):
        client.post("/audit", json={"url": urls[i % len(urls)]})
    audit_ms, statuses, sources = [], {}, {}
    for url in urls:
        payload = {"url": url}
        t = time.perf_counter()
        response = client.post("/audit", json=payload)
        audit_ms.append((time.perf_counter() - t) * 1000.0)
        body = response.json()
        statuses[str(body.get("status"))] = statuses.get(str(body.get("status")), 0) + 1
        sources[str(body.get("source"))] = sources.get(str(body.get("source")), 0) + 1

    rss_after_run = current_rss_bytes()
    record = {
        "scorer": scorer, "cnn_threads_env": threads, "warmup_each_pass": warmup, "urls": len(urls),
        "urls_sha256": expected_sha,
        "length_mix": {name: buckets.count(name) for name, _, _, _ in URL_BUCKETS},
        "cold_start": {"import_stack_seconds": import_stack_seconds, "torch_in_stack_import": torch_loaded_by_stack,
                       "torch_import": torch_record, "model_load_seconds": load_seconds,
                       "first_prediction_ms": first_prediction_ms, "first_prediction_url_length": len(urls[0]),
                       "ready_total_seconds": import_stack_seconds + (torch_record["import_seconds"] if torch_record else 0.0)
                       + load_seconds},
        "resident_memory_bytes": {"process_start": rss_process_start, "before_model_load": rss_before_load,
                                  "after_model_load": rss_after_load, "after_run": rss_after_run,
                                  "peak": peak_rss_bytes()},
        "predict_only": summarize(predict_ms), "predict_errors": predict_errors,
        "predict_by_length": by_bucket(predict_ms, buckets),
        "full_audit_in_process": summarize(audit_ms), "audit_statuses": statuses, "audit_sources": sources,
        "audit_by_length": by_bucket(audit_ms, buckets),
        "model_sha256": ml_engine.model_info()["model_sha256"],
        "torch_threads_effective": sys.modules["torch"].get_num_threads() if "torch" in sys.modules else None,
        "torch_imported": "torch" in sys.modules,
        "environment": environment_record(),
    }
    return record


def dig(record, path):
    value = record
    for part in path.split("."):
        value = value[part]
    return value


SPREAD_METRICS = [
    "predict_only.p50_ms", "predict_only.p95_ms", "predict_only.p99_ms", "predict_only.throughput_per_second",
    "full_audit_in_process.p50_ms", "full_audit_in_process.p95_ms", "full_audit_in_process.p99_ms",
    "full_audit_in_process.throughput_per_second",
    "cold_start.import_stack_seconds", "cold_start.model_load_seconds", "cold_start.first_prediction_ms",
    "cold_start.ready_total_seconds",
    "resident_memory_bytes.before_model_load", "resident_memory_bytes.after_model_load",
    "resident_memory_bytes.after_run", "resident_memory_bytes.peak",
]
TORCH_METRICS = ["cold_start.torch_import.import_seconds", "cold_start.torch_import.rss_delta_bytes"]


def spread(records, paths):
    out = {}
    for path in paths:
        values = [dig(r, path) for r in records]
        low, high = min(values), max(values)
        out[path] = {"per_repeat": values, "min": low, "max": high, "range": high - low,
                     "range_percent_of_min": ((high - low) / low * 100.0) if low else None}
    return out


def orchestrate(out_dir):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=False)
    script = str(Path(__file__).resolve())
    urls_path = out / "urls.txt"
    made = subprocess.run([sys.executable, "-B", script, "--make-urls", str(urls_path)], capture_output=True, text=True,
                          check=True, cwd=str(BACKEND_DIR))
    urls_sha = made.stdout.strip()

    base_env = {k: v for k, v in os.environ.items() if not k.startswith("PHISHAUDIT_")}
    records = {label: [] for label, _, _ in RUN_GROUPS}
    plan = []
    for repeat in range(1, REPEATS + 1):
        plan.append(RUN_GROUPS[0] + (repeat,))
        plan.append(RUN_GROUPS[1] + (repeat,))
    for repeat in range(1, REPEATS + 1):
        plan.append(RUN_GROUPS[2] + (repeat,))
    for label, scorer, threads, repeat in plan:
        child = subprocess.run([sys.executable, "-B", script, "--child", "--scorer", scorer, "--threads", str(threads),
                                "--urls", str(urls_path), "--urls-sha256", urls_sha, "--warmup", str(WARMUP)],
                               capture_output=True, text=True, check=True, env=base_env, cwd=str(BACKEND_DIR))
        record = json.loads(child.stdout)
        records[label].append(record)
        (out / ("%s_repeat%d.json" % (label, repeat))).write_text(json.dumps(record, indent=2, sort_keys=True))

    summary = {"protocol": "benchmarks/BENCHMARK_PROTOCOL.md", "urls_sha256": urls_sha, "repeats": REPEATS, "groups": {}}
    for label, scorer, threads in RUN_GROUPS:
        group = records[label]
        paths = SPREAD_METRICS + (TORCH_METRICS if scorer == "cnn_lstm" else [])
        summary["groups"][label] = {"scorer": scorer, "cnn_threads": threads, "spread": spread(group, paths)}
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True))
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--orchestrate", action="store_true")
    parser.add_argument("--out-dir")
    parser.add_argument("--make-urls")
    parser.add_argument("--child", action="store_true")
    parser.add_argument("--scorer", choices=["rf", "cnn_lstm"])
    parser.add_argument("--threads", type=int, default=1)
    parser.add_argument("--urls")
    parser.add_argument("--urls-sha256")
    parser.add_argument("--warmup", type=int, default=WARMUP)
    args = parser.parse_args()
    if args.make_urls:
        print(make_urls(args.make_urls))
    elif args.child:
        print(json.dumps(child_run(args.scorer, args.threads, args.urls, args.urls_sha256, args.warmup), sort_keys=True))
    elif args.orchestrate and args.out_dir:
        orchestrate(args.out_dir)
    else:
        parser.error("use --orchestrate --out-dir <new dir>")
