#!/usr/bin/env python3
"""Offline CPU-only latency benchmark harness for all 14 bt-audit CLI verbs.

Stdlib-only Python >= 3.11 script. Builds a dense populated v2 database with
7 full 64-put tenants (a..g, 448 events, split-heavy retroactive ranges) plus
an 8th non-full tenant h for realistic write benchmarking (put and put-fk).
Wall-clock p95 ceilings are enforced only when --max-p95-ms or
BT_BENCH_MAX_P95_MS is explicitly provided.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

if sys.version_info < (3, 11):
    sys.stderr.write("HARNESS ERROR: Python >= 3.11 is required\n")
    sys.exit(2)

IDX_RE = re.compile(r"USING (?:COVERING )?INDEX sqlite_autoindex_segments_1")


class BenchFailure(Exception):
    pass


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise BenchFailure(msg)


def run_cli(
    bin_path: pathlib.Path, cwd: pathlib.Path, args: list[str]
) -> tuple[int, str, str, float]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LC_ALL": "C",
        "LANG": "C",
        "TZ": "UTC",
    }
    t0 = time.perf_counter()
    proc = subprocess.run(
        [str(bin_path)] + args,
        cwd=str(cwd),
        env=env,
        capture_output=True,
        check=False,
    )
    dt_ms = (time.perf_counter() - t0) * 1000.0
    return (
        proc.returncode,
        proc.stdout.decode("ascii", errors="strict"),
        proc.stderr.decode("ascii", errors="strict"),
        dt_ms,
    )


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return sorted_vals[idx]


def summarize(samples: list[float]) -> dict[str, float]:
    ordered = sorted(samples)
    total_s = sum(ordered) / 1000.0
    ops_per_sec = (len(ordered) / total_s) if total_s > 0.0 else 0.0
    return {
        "iters": len(ordered),
        "min_ms": round(ordered[0], 3),
        "p50_ms": round(percentile(ordered, 50.0), 3),
        "p95_ms": round(percentile(ordered, 95.0), 3),
        "p99_ms": round(percentile(ordered, 99.0), 3),
        "max_ms": round(ordered[-1], 3),
        "ops_per_sec": round(ops_per_sec, 2),
    }


def build_populated_db(bin_path: pathlib.Path, cwd: pathlib.Path, db_name: str) -> str:
    rc, out, err, _ = run_cli(bin_path, cwd, [db_name, "init"])
    check(rc == 0 and out == "OK\n", f"bench init failed: rc={rc} err={err!r}")

    # Populate 7 full 64-put tenants (a..g = 448 events, split-heavy retroactive ranges).
    tags = ("BLUE", "RED", "GREEN", "GOLD", "GRAY")
    for t_idx, tenant in enumerate(("a", "b", "c", "d", "e", "f", "g")):
        # Event 1: broad parent coverage on key p
        rc, _, err, _ = run_cli(
            bin_path,
            cwd,
            [
                db_name,
                "put",
                tenant,
                "r1",
                "2026-03-01T00:00:00Z",
                "p",
                "2026-03-01",
                "inf",
                "PLAN",
            ],
        )
        check(rc == 0, f"bench seed {tenant} r1 failed: {err!r}")

        for step in range(2, 65):
            req = f"r{step}"
            stamp = f"2026-03-20T00:{(step - 1) // 60:02d}:{(step - 1) % 60:02d}Z"
            day_lo = ((step * 3 + t_idx) % 24) + 1
            day_hi = day_lo + 4
            lo = f"2026-03-{day_lo:02d}"
            hi = f"2026-03-{day_hi:02d}"
            tag = tags[step % len(tags)]
            if tenant == "a" and step == 2:
                cmd = [db_name, "put-fk", tenant, req, stamp, "c", lo, hi, tag, "p"]
            elif tenant == "a" and step % 4 == 0:
                cmd = [db_name, "put-fk", tenant, req, stamp, "c", lo, hi, tag, "p"]
            else:
                key = "x" if step % 2 == 0 else "y"
                cmd = [db_name, "put", tenant, req, stamp, key, lo, hi, tag]
            rc, _, err, _ = run_cli(bin_path, cwd, cmd)
            check(rc == 0, f"bench seed {tenant} {req} failed: {err!r}")

    # Seed 8th non-full tenant h with parent p for write benchmarks (put / put-fk).
    rc, _, err, _ = run_cli(
        bin_path,
        cwd,
        [
            db_name,
            "put",
            "h",
            "r1",
            "2026-03-01T00:00:00Z",
            "p",
            "2026-03-01",
            "inf",
            "PLAN",
        ],
    )
    check(rc == 0, f"bench seed h r1 failed: {err!r}")

    rc, jout, jerr, _ = run_cli(bin_path, cwd, [db_name, "journal", "a", "all"])
    check(rc == 0 and jerr == "", f"bench journal a failed: {jerr!r}")
    return jout.splitlines()[0].split()[3]


def run_benchmarks(
    bin_path: pathlib.Path, iters: int, max_p95_ms: float | None
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="bt-audit-bench-") as td:
        os.chmod(td, 0o700)
        cwd = pathlib.Path(td)
        base_db = "base.db"
        head_hash_a = build_populated_db(bin_path, cwd, base_db)

        # Export a baseline snapshot for import benchmarking.
        rc, ex_out, ex_err, _ = run_cli(bin_path, cwd, [base_db, "export", "base.snap"])
        check(rc == 0 and ex_err == "", f"bench base export failed: {ex_err!r}")
        base_snap_sha = ex_out.strip().split()[-1]

        results: dict[str, dict[str, float]] = {}

        # 1. init
        s_init: list[float] = []
        for i in range(iters):
            dbn = f"init_{i}.db"
            rc, out, err, dt = run_cli(bin_path, cwd, [dbn, "init"])
            check(rc == 0 and out == "OK\n" and err == "", f"bench init[{i}] failed")
            s_init.append(dt)
            (cwd / dbn).unlink()
        results["init"] = summarize(s_init)

        # 2. put (on non-full 8th tenant h, fresh copy every 30 writes to stay below 64-put limit)
        s_put: list[float] = []
        w_db = "wput.db"
        for i in range(iters):
            slot = i % 30
            if slot == 0:
                if (cwd / w_db).exists():
                    (cwd / w_db).unlink()
                shutil.copyfile(cwd / base_db, cwd / w_db)
                os.chmod(cwd / w_db, 0o600)
            req = f"wp{slot + 2}"
            stamp = f"2026-03-20T01:00:{slot:02d}Z"
            lo = f"2026-03-{(slot % 20) + 1:02d}"
            hi = f"2026-03-{(slot % 20) + 5:02d}"
            rc, _, err, dt = run_cli(
                bin_path, cwd, [w_db, "put", "h", req, stamp, "x", lo, hi, "BLUE"]
            )
            check(rc == 0 and err == "", f"bench put[{i}] failed: {err!r}")
            s_put.append(dt)
        if (cwd / w_db).exists():
            (cwd / w_db).unlink()
        results["put"] = summarize(s_put)

        # 3. put-fk (on non-full 8th tenant h referencing parent p)
        s_putfk: list[float] = []
        fk_db = "wfk.db"
        for i in range(iters):
            slot = i % 30
            if slot == 0:
                if (cwd / fk_db).exists():
                    (cwd / fk_db).unlink()
                shutil.copyfile(cwd / base_db, cwd / fk_db)
                os.chmod(cwd / fk_db, 0o600)
            req = f"wfk{slot + 2}"
            stamp = f"2026-03-20T02:00:{slot:02d}Z"
            lo = f"2026-03-{(slot % 20) + 1:02d}"
            hi = f"2026-03-{(slot % 20) + 5:02d}"
            rc, _, err, dt = run_cli(
                bin_path,
                cwd,
                [fk_db, "put-fk", "h", req, stamp, "c", lo, hi, "RED", "p"],
            )
            check(rc == 0 and err == "", f"bench put-fk[{i}] failed: {err!r}")
            s_putfk.append(dt)
        if (cwd / fk_db).exists():
            (cwd / fk_db).unlink()
        results["put-fk"] = summarize(s_putfk)

        # Read-only verbs on the populated 449-event v2 database
        ro_specs: list[tuple[str, list[str]]] = [
            ("get", [base_db, "get", "a", "x", "2026-03-15", "64"]),
            ("history", [base_db, "history", "a"]),
            ("coalesce", [base_db, "coalesce", "a", "x", "64"]),
            ("fk-check", [base_db, "fk-check", "a", "c", "p", "64"]),
            ("journal", [base_db, "journal", "a", "all"]),
            ("verify-chain", [base_db, "verify-chain", "a", head_hash_a]),
            ("diff", [base_db, "diff", "a", "x", "16", "64"]),
            ("query_text", [base_db, "query", "a", "ALL", "2026-03-01", "inf", "nohole", "64", "text"]),
            ("query_json", [base_db, "query", "a", "x", "2026-03-01", "2026-03-25", "all", "64", "json"]),
            ("query_plan", [base_db, "query", "a", "ALL", "2026-03-01", "inf", "all", "64", "plan"]),
        ]
        for verb_label, args in ro_specs:
            samples: list[float] = []
            for i in range(iters):
                rc, out, err, dt = run_cli(bin_path, cwd, args)
                check(rc == 0 and err == "", f"bench {verb_label}[{i}] failed: {err!r}")
                if verb_label == "query_plan" and i == 0:
                    check(bool(IDX_RE.search(out)), f"bench query_plan missing index: {out!r}")
                    check("SCAN segments" not in out, f"bench query_plan table scan: {out!r}")
                samples.append(dt)
            results[verb_label] = summarize(samples)

        # Also verify point-key query plan uses index without SCAN segments.
        rc, pk_plan, pk_err, _ = run_cli(
            bin_path,
            cwd,
            [base_db, "query", "a", "x", "2026-03-01", "2026-03-25", "BLUE", "64", "plan"],
        )
        check(rc == 0 and pk_err == "", f"bench key query_plan failed: {pk_err!r}")
        check(bool(IDX_RE.search(pk_plan)) and "SCAN segments" not in pk_plan, f"bad key EQP: {pk_plan!r}")

        # 12. export
        s_exp: list[float] = []
        for i in range(iters):
            sn = f"ex_{i}.snap"
            rc, _, err, dt = run_cli(bin_path, cwd, [base_db, "export", sn])
            check(rc == 0 and err == "", f"bench export[{i}] failed: {err!r}")
            s_exp.append(dt)
            (cwd / sn).unlink()
        results["export"] = summarize(s_exp)

        # 13. import
        s_imp: list[float] = []
        for i in range(iters):
            idb = f"im_{i}.db"
            rc, _, err, dt = run_cli(
                bin_path,
                cwd,
                [idb, "import", "base.snap", "--expect-sha256", base_snap_sha],
            )
            check(rc == 0 and err == "", f"bench import[{i}] failed: {err!r}")
            s_imp.append(dt)
            (cwd / idb).unlink()
        results["import"] = summarize(s_imp)

        # 14. compact
        s_cmp: list[float] = []
        cdb = "cmp.db"
        shutil.copyfile(cwd / base_db, cwd / cdb)
        os.chmod(cwd / cdb, 0o600)
        for i in range(iters):
            rc, _, err, dt = run_cli(bin_path, cwd, [cdb, "compact"])
            check(rc == 0 and err == "", f"bench compact[{i}] failed: {err!r}")
            s_cmp.append(dt)
        (cwd / cdb).unlink()
        results["compact"] = summarize(s_cmp)

        if max_p95_ms is not None:
            for label, stats in results.items():
                check(
                    stats["p95_ms"] <= max_p95_ms,
                    f"bench ceiling exceeded for {label}: p95={stats['p95_ms']}ms > {max_p95_ms}ms",
                )

        return {
            "status": "PASS",
            "iters": iters,
            "populated_tenants": 8,
            "populated_events": 449,
            "schema_version": 2,
            "max_p95_ms": max_p95_ms,
            "eqp_index_verified": True,
            "verbs": results,
        }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Offline latency benchmark harness for bt-audit")
    parser.add_argument("--bin", required=True, help="Path to bt-audit executable")
    parser.add_argument("--iters", type=int, default=15, help="Measured iterations per verb")
    parser.add_argument("--out", default=None, help="Optional JSON output file path")
    parser.add_argument(
        "--max-p95-ms",
        type=float,
        default=None,
        help="Optional opt-in p95 latency ceiling in milliseconds (or env BT_BENCH_MAX_P95_MS)",
    )
    ns = parser.parse_args(argv)

    env_cap = os.environ.get("BT_BENCH_MAX_P95_MS")
    max_p95 = ns.max_p95_ms
    if max_p95 is None and env_cap is not None and env_cap.strip() != "":
        try:
            max_p95 = float(env_cap)
        except ValueError:
            sys.stderr.write(f"HARNESS ERROR: invalid BT_BENCH_MAX_P95_MS={env_cap!r}\n")
            return 2

    try:
        bin_path = pathlib.Path(ns.bin).resolve(strict=True)
        if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
            raise BenchFailure(f"binary not executable: {bin_path}")
        if ns.iters < 1:
            raise BenchFailure("--iters must be >= 1")
        summary = run_benchmarks(bin_path, ns.iters, max_p95)
    except BenchFailure as exc:
        sys.stderr.write(f"FAIL: {exc}\n")
        return 1
    except Exception as exc:
        sys.stderr.write(f"HARNESS ERROR: unexpected {type(exc).__name__}: {exc}\n")
        return 2

    payload = json.dumps(summary, sort_keys=True, indent=2) + "\n"
    if ns.out is not None:
        pathlib.Path(ns.out).write_text(payload, encoding="ascii")
    sys.stdout.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
