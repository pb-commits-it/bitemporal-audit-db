#!/usr/bin/env python3
"""Independent black-box acceptance oracle for bt-audit v0.2 features.

Stdlib-only Python >= 3.11 script. Supports feature suites via --suite
and emits deterministic JSONL transcripts via --transcript-out.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from typing import Any

if sys.version_info < (3, 11):
    sys.stderr.write("HARNESS ERROR: Python >= 3.11 is required\n")
    sys.exit(2)

AVAILABLE_SUITES: tuple[str, ...] = ("fk",)


class AcceptanceFailure(Exception):
    pass


class HarnessError(Exception):
    pass


def fail(msg: str) -> None:
    raise AcceptanceFailure(msg)


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise AcceptanceFailure(msg)


class Driver:
    def __init__(self, bin_path: pathlib.Path) -> None:
        self.bin_path = bin_path
        self.transcript: list[dict[str, Any]] = []
        self.counts: dict[str, int] = {}

    def bump(self, key: str, delta: int = 1) -> None:
        self.counts[key] = self.counts.get(key, 0) + delta

    def run_cli(
        self, cwd: pathlib.Path, args: list[str], label: str
    ) -> tuple[int, str, str]:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LC_ALL": "C",
            "LANG": "C",
            "TZ": "UTC",
        }
        proc = subprocess.run(
            [str(self.bin_path)] + args,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            check=False,
        )
        try:
            stdout_s = proc.stdout.decode("ascii")
        except UnicodeDecodeError as exc:
            fail(f"{label}: non-ASCII stdout bytes: {exc}")
        try:
            stderr_s = proc.stderr.decode("ascii")
        except UnicodeDecodeError as exc:
            fail(f"{label}: non-ASCII stderr bytes: {exc}")
        self.transcript.append(
            {
                "label": label,
                "args": args,
                "rc": proc.returncode,
                "out": stdout_s,
                "err": stderr_s,
            }
        )
        return proc.returncode, stdout_s, stderr_s

    def expect_cli(
        self,
        cwd: pathlib.Path,
        args: list[str],
        label: str,
        *,
        exp_rc: int,
        exp_out: str = "",
        exp_err: str = "",
    ) -> str:
        rc, out, err = self.run_cli(cwd, args, label)
        if rc != exp_rc or out != exp_out or err != exp_err:
            fail(
                f"{label}: args={args!r} expected (rc={exp_rc}, out={exp_out!r}, err={exp_err!r}) "
                f"got (rc={rc}, out={out!r}, err={err!r})"
            )
        return out

    def transcript_bytes(self) -> bytes:
        lines = [
            json.dumps(item, sort_keys=True, separators=(",", ":"))
            for item in self.transcript
        ]
        return ("\n".join(lines) + ("\n" if lines else "")).encode("ascii")

    def transcript_sha256(self) -> str:
        return hashlib.sha256(self.transcript_bytes()).hexdigest()

    # ------------------------------------------------------------------
    # Suite: fk (interval coalescing, fk-check, preventive put-fk)
    # ------------------------------------------------------------------
    def run_suite_fk(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bt-audit-v2-fk-") as td:
            os.chmod(td, 0o700)
            cwd = pathlib.Path(td)

            # 1. Coalescing behavior: touching same-tag merges origins; different tags,
            #    gaps, HOLE vs ABSENT, and 9999-12-31 / inf remain distinct.
            self.expect_cli(cwd, ["c.db", "init"], "fk.coal.init", exp_rc=0, exp_out="OK\n")
            self.expect_cli(
                cwd,
                ["c.db", "coalesce", "a", "x", "0"],
                "fk.coal.empty_cut0",
                exp_rc=0,
                exp_out="COALESCE a x 0 0\n",
            )
            self.expect_cli(
                cwd,
                ["c.db", "coalesce", "a", "x", "1"],
                "fk.coal.future",
                exp_rc=3,
                exp_err="ERR FUTURE\n",
            )
            coal_puts = [
                ("r1", "2026-03-01T00:00:00Z", "x", "2026-03-01", "2026-03-10", "BLUE", "OK 1\n"),
                ("r2", "2026-03-02T00:00:00Z", "x", "2026-03-10", "2026-03-20", "BLUE", "OK 2\n"),
                ("r3", "2026-03-03T00:00:00Z", "x", "2026-03-20", "2026-03-25", "RED", "OK 3\n"),
                ("r4", "2026-03-04T00:00:00Z", "x", "2026-03-26", "2026-04-01", "HOLE", "OK 4\n"),
                ("r5", "2026-03-05T00:00:00Z", "x", "2026-04-01", "9999-12-31", "HOLE", "OK 5\n"),
                ("r6", "2026-03-06T00:00:00Z", "x", "9999-12-31", "inf", "GREEN", "OK 6\n"),
            ]
            for idx, (req, stamp, key, lo, hi, tag, exp) in enumerate(coal_puts, 1):
                self.expect_cli(
                    cwd,
                    ["c.db", "put", "a", req, stamp, key, lo, hi, tag],
                    f"fk.coal.put.{idx}",
                    exp_rc=0,
                    exp_out=exp,
                )
            self.expect_cli(
                cwd,
                ["c.db", "coalesce", "a", "x", "6"],
                "fk.coal.cut6",
                exp_rc=0,
                exp_out=(
                    "COALESCE a x 6 4\n"
                    "M 2026-03-01 2026-03-20 BLUE 1 2 2\n"
                    "M 2026-03-20 2026-03-25 RED 3 3 1\n"
                    "M 2026-03-26 9999-12-31 HOLE 4 5 2\n"
                    "M 9999-12-31 inf GREEN 6 6 1\n"
                ),
            )
            self.expect_cli(
                cwd,
                ["c.db", "coalesce", "a", "x", "1"],
                "fk.coal.cut1",
                exp_rc=0,
                exp_out=(
                    "COALESCE a x 1 1\n"
                    "M 2026-03-01 2026-03-10 BLUE 1 1 1\n"
                ),
            )
            self.bump("fk_checks", 10)

            # 2. fk-check: violations (ABSENT, HOLE), child HOLE exemption, self-ref USAGE.
            self.expect_cli(cwd, ["f.db", "init"], "fk.chk.init", exp_rc=0, exp_out="OK\n")
            self.expect_cli(
                cwd,
                ["f.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "p", "2026-03-05", "2026-03-25", "PLAN"],
                "fk.chk.p1",
                exp_rc=0,
                exp_out="OK 1\n",
            )
            self.expect_cli(
                cwd,
                ["f.db", "put", "a", "r2", "2026-03-02T00:00:00Z", "p", "2026-03-12", "2026-03-16", "HOLE"],
                "fk.chk.p2",
                exp_rc=0,
                exp_out="OK 2\n",
            )
            self.expect_cli(
                cwd,
                ["f.db", "put", "a", "r3", "2026-03-03T00:00:00Z", "c", "2026-03-01", "2026-03-30", "SUB"],
                "fk.chk.c1",
                exp_rc=0,
                exp_out="OK 3\n",
            )
            self.expect_cli(
                cwd,
                ["f.db", "put", "a", "r4", "2026-03-04T00:00:00Z", "c", "2026-04-01", "inf", "HOLE"],
                "fk.chk.c2_hole",
                exp_rc=0,
                exp_out="OK 4\n",
            )
            self.expect_cli(
                cwd,
                ["f.db", "fk-check", "a", "c", "p", "4"],
                "fk.chk.violations",
                exp_rc=0,
                exp_out=(
                    "VIOLATIONS 3\n"
                    "V 2026-03-01 2026-03-05 SUB ABSENT\n"
                    "V 2026-03-12 2026-03-16 SUB HOLE\n"
                    "V 2026-03-25 2026-03-30 SUB ABSENT\n"
                ),
            )
            self.expect_cli(
                cwd,
                ["f.db", "fk-check", "a", "p", "p", "4"],
                "fk.chk.self_ref",
                exp_rc=2,
                exp_err="ERR USAGE\n",
            )
            self.expect_cli(
                cwd,
                ["f.db", "fk-check", "a", "c", "p", "5"],
                "fk.chk.future",
                exp_rc=3,
                exp_err="ERR FUTURE\n",
            )
            self.bump("fk_checks", 8)

            # 3. put-fk: atomic v1->v2 upgrade & rollback-to-v1 on REFINT.
            self.expect_cli(cwd, ["u.db", "init"], "fk.up.init", exp_rc=0, exp_out="OK\n")
            self.expect_cli(
                cwd,
                ["u.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "p", "2026-03-10", "2026-03-20", "PLAN"],
                "fk.up.p1",
                exp_rc=0,
                exp_out="OK 1\n",
            )
            # Cross-replay on v1: put -> put-fk with same request -> ERR REUSE and stays v1!
            self.expect_cli(
                cwd,
                ["u.db", "put-fk", "a", "r1", "2026-03-01T00:00:00Z", "p", "2026-03-10", "2026-03-20", "PLAN", "q"],
                "fk.up.cross_put_to_putfk_v1",
                exp_rc=3,
                exp_err="ERR REUSE\n",
            )
            # First put-fk violating FK -> ERR REFINT and atomically rolls back to exact v1!
            self.expect_cli(
                cwd,
                ["u.db", "put-fk", "a", "r2", "2026-03-02T00:00:00Z", "c", "2026-03-05", "2026-03-25", "SUB", "p"],
                "fk.up.first_refint_rollback",
                exp_rc=3,
                exp_err="ERR REFINT\n",
            )
            conn = sqlite3.connect(str(cwd / "u.db"))
            try:
                uv = conn.execute("PRAGMA user_version").fetchone()[0]
                tbls = sorted(
                    r[0]
                    for r in conn.execute(
                        "SELECT name FROM sqlite_schema WHERE type='table'"
                    ).fetchall()
                )
            finally:
                conn.close()
            check(uv == 1, f"fk: expected user_version=1 after rolled-back put-fk, got {uv}")
            check(
                tbls == ["events", "segments"],
                f"fk: expected v1 tables only after rollback, got {tbls!r}",
            )

            # Valid put-fk commits and atomically upgrades to user_version = 2.
            self.expect_cli(
                cwd,
                ["u.db", "put-fk", "a", "r2", "2026-03-02T00:00:00Z", "c", "2026-03-12", "2026-03-18", "SUB", "p"],
                "fk.up.first_commit_v2",
                exp_rc=0,
                exp_out="OK 2\n",
            )
            self.expect_cli(
                cwd,
                ["u.db", "fk-check", "a", "c", "p", "2"],
                "fk.up.chk_ok",
                exp_rc=0,
                exp_out="OK\n",
            )
            conn = sqlite3.connect(str(cwd / "u.db"))
            try:
                uv2 = conn.execute("PRAGMA user_version").fetchone()[0]
                tbls2 = sorted(
                    r[0]
                    for r in conn.execute(
                        "SELECT name FROM sqlite_schema WHERE type='table'"
                    ).fetchall()
                )
                tfk_strict = conn.execute("PRAGMA table_list('temporal_fks')").fetchone()[5]
                efk_strict = conn.execute("PRAGMA table_list('event_fks')").fetchone()[5]
            finally:
                conn.close()
            check(uv2 == 2, f"fk: expected user_version=2 after put-fk commit, got {uv2}")
            check(
                tbls2 == ["event_fks", "events", "segments", "temporal_fks"],
                f"fk: unexpected v2 tables {tbls2!r}",
            )
            check(tfk_strict == 1 and efk_strict == 1, "fk: v2 tables must be STRICT")

            # Preventive enforcement on v2:
            # (a) Parent put ... HOLE while child active -> ERR REFINT
            self.expect_cli(
                cwd,
                ["u.db", "put", "a", "r3", "2026-03-03T00:00:00Z", "p", "2026-03-14", "2026-03-16", "HOLE"],
                "fk.prev.parent_hole_rejected",
                exp_rc=3,
                exp_err="ERR REFINT\n",
            )
            # (b) Plain child put overhang -> ERR REFINT
            self.expect_cli(
                cwd,
                ["u.db", "put", "a", "r4", "2026-03-03T00:00:00Z", "c", "2026-03-18", "2026-03-25", "SUB"],
                "fk.prev.child_plain_overhang_rejected",
                exp_rc=3,
                exp_err="ERR REFINT\n",
            )
            # (c) Plain child put within parent coverage -> OK 3
            self.expect_cli(
                cwd,
                ["u.db", "put", "a", "r4", "2026-03-03T00:00:00Z", "c", "2026-03-10", "2026-03-12", "SUB"],
                "fk.prev.child_plain_inside_ok",
                exp_rc=0,
                exp_out="OK 3\n",
            )
            # (d) Child writes HOLE on [14, 16), then parent HOLE on [14, 16) succeeds!
            self.expect_cli(
                cwd,
                ["u.db", "put", "a", "r5", "2026-03-04T00:00:00Z", "c", "2026-03-14", "2026-03-16", "HOLE"],
                "fk.prev.child_hole",
                exp_rc=0,
                exp_out="OK 4\n",
            )
            self.expect_cli(
                cwd,
                ["u.db", "put", "a", "r6", "2026-03-05T00:00:00Z", "p", "2026-03-14", "2026-03-16", "HOLE"],
                "fk.prev.parent_hole_after_child_hole",
                exp_rc=0,
                exp_out="OK 5\n",
            )
            self.expect_cli(
                cwd,
                ["u.db", "fk-check", "a", "c", "p", "5"],
                "fk.prev.post_chk_ok",
                exp_rc=0,
                exp_out="OK\n",
            )

            # All 4 cross-replay combinations on v2:
            # 1) put-fk(p) -> put-fk(p) -> REPLAY 2
            self.expect_cli(
                cwd,
                ["u.db", "put-fk", "a", "r2", "2026-03-02T00:00:00Z", "c", "2026-03-12", "2026-03-18", "SUB", "p"],
                "fk.replay.putfk_same_parent",
                exp_rc=0,
                exp_out="REPLAY 2\n",
            )
            # 2) put-fk(p) -> put-fk(q) -> ERR REUSE
            self.expect_cli(
                cwd,
                ["u.db", "put-fk", "a", "r2", "2026-03-02T00:00:00Z", "c", "2026-03-12", "2026-03-18", "SUB", "q"],
                "fk.replay.putfk_diff_parent",
                exp_rc=3,
                exp_err="ERR REUSE\n",
            )
            # 3) put-fk -> put -> ERR REUSE
            self.expect_cli(
                cwd,
                ["u.db", "put", "a", "r2", "2026-03-02T00:00:00Z", "c", "2026-03-12", "2026-03-18", "SUB"],
                "fk.replay.putfk_to_put",
                exp_rc=3,
                exp_err="ERR REUSE\n",
            )
            # 4) put -> put-fk on v2 -> ERR REUSE
            self.expect_cli(
                cwd,
                ["u.db", "put-fk", "a", "r4", "2026-03-03T00:00:00Z", "c", "2026-03-10", "2026-03-12", "SUB", "p"],
                "fk.replay.put_to_putfk_v2",
                exp_rc=3,
                exp_err="ERR REUSE\n",
            )
            # Self-reference on put-fk -> ERR USAGE
            self.expect_cli(
                cwd,
                ["u.db", "put-fk", "a", "r7", "2026-03-06T00:00:00Z", "c", "2026-03-10", "2026-03-12", "SUB", "c"],
                "fk.putfk.self_ref",
                exp_rc=2,
                exp_err="ERR USAGE\n",
            )
            self.bump("fk_checks", 17)

            # 4. v2 schema tamper -> ERR FORMAT
            tamper_dir = cwd / "v2_tamper"
            tamper_dir.mkdir(mode=0o700)
            shutil.copyfile(cwd / "u.db", tamper_dir / "t1.db")
            os.chmod(tamper_dir / "t1.db", 0o600)
            c1 = sqlite3.connect(str(tamper_dir / "t1.db"), isolation_level=None)
            try:
                c1.execute("DROP TRIGGER event_fks_no_delete")
            finally:
                c1.close()
            self.expect_cli(
                tamper_dir,
                ["t1.db", "history", "a"],
                "fk.tamper.dropped_v2_trigger",
                exp_rc=3,
                exp_err="ERR FORMAT\n",
            )

            shutil.copyfile(cwd / "u.db", tamper_dir / "t2.db")
            os.chmod(tamper_dir / "t2.db", 0o600)
            c2 = sqlite3.connect(str(tamper_dir / "t2.db"), isolation_level=None)
            try:
                c2.execute("PRAGMA user_version = 1")
            finally:
                c2.close()
            self.expect_cli(
                tamper_dir,
                ["t2.db", "history", "a"],
                "fk.tamper.v1_with_v2_tables",
                exp_rc=3,
                exp_err="ERR FORMAT\n",
            )

            # 5. Injected overlapping segment and injected dead > head -> ERR STATE
            corrupt_dir = cwd / "corrupt_state"
            corrupt_dir.mkdir(mode=0o700)
            shutil.copyfile(cwd / "c.db", corrupt_dir / "ov.db")
            os.chmod(corrupt_dir / "ov.db", 0o600)
            cov = sqlite3.connect(str(corrupt_dir / "ov.db"), isolation_level=None)
            try:
                cov.execute("PRAGMA foreign_keys = OFF")
                cov.execute(
                    "INSERT INTO segments(tenant,key,born,dead,lo,hi,tag,origin) "
                    "VALUES ('a','x',2,NULL,'2026-03-05','2026-03-15','RED',2)"
                )
            finally:
                cov.close()
            self.expect_cli(
                corrupt_dir,
                ["ov.db", "coalesce", "a", "x", "6"],
                "fk.state.overlap_coalesce",
                exp_rc=4,
                exp_err="ERR STATE\n",
            )

            shutil.copyfile(cwd / "c.db", corrupt_dir / "dh.db")
            os.chmod(corrupt_dir / "dh.db", 0o600)
            cdh = sqlite3.connect(str(corrupt_dir / "dh.db"), isolation_level=None)
            try:
                cdh.execute("PRAGMA foreign_keys = OFF")
                cdh.execute("PRAGMA ignore_check_constraints = ON")
                cdh.execute(
                    "UPDATE segments SET dead = 10 WHERE tenant='a' AND key='x' AND born=1"
                )
            finally:
                cdh.close()
            self.expect_cli(
                corrupt_dir,
                ["dh.db", "coalesce", "a", "x", "6"],
                "fk.state.dead_gt_head_coalesce",
                exp_rc=4,
                exp_err="ERR STATE\n",
            )
            self.expect_cli(
                corrupt_dir,
                ["dh.db", "fk-check", "a", "x", "y", "6"],
                "fk.state.dead_gt_head_fkcheck",
                exp_rc=4,
                exp_err="ERR STATE\n",
            )
            self.bump("fk_checks", 5)


def parse_suites(raw: str) -> list[str]:
    if raw == "all":
        return list(AVAILABLE_SUITES)
    out: list[str] = []
    for part in raw.split(","):
        name = part.strip()
        if not name or name not in AVAILABLE_SUITES:
            raise HarnessError(
                f"unknown suite {name!r}; available: {', '.join(AVAILABLE_SUITES)} or all"
            )
        if name not in out:
            out.append(name)
    return out


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Black-box v0.2 acceptance oracle for bt-audit")
    parser.add_argument("--bin", required=True, help="Path to bt-audit executable")
    parser.add_argument(
        "--suite",
        default="all",
        help="Comma-separated feature suites or 'all'",
    )
    parser.add_argument(
        "--transcript-out",
        default=None,
        help="Optional path to write ordered deterministic transcript",
    )
    ns = parser.parse_args(argv)

    try:
        bin_path = pathlib.Path(ns.bin).resolve(strict=True)
        if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
            raise HarnessError(f"binary not executable: {bin_path}")
        suites = parse_suites(ns.suite)
    except Exception as exc:
        sys.stderr.write(f"HARNESS ERROR: {exc}\n")
        return 2

    driver = Driver(bin_path)
    dispatch = {
        "fk": driver.run_suite_fk,
    }
    try:
        for suite in suites:
            dispatch[suite]()
    except AcceptanceFailure as exc:
        sys.stderr.write(f"FAIL: {exc}\n")
        return 1
    except HarnessError as exc:
        sys.stderr.write(f"HARNESS ERROR: {exc}\n")
        return 2
    except Exception as exc:
        sys.stderr.write(f"HARNESS ERROR: unexpected {type(exc).__name__}: {exc}\n")
        return 2

    if ns.transcript_out is not None:
        pathlib.Path(ns.transcript_out).write_bytes(driver.transcript_bytes())

    summary = {
        "status": "PASS",
        "suites": suites,
        "counts": driver.counts,
        "transcript_entries": len(driver.transcript),
        "transcript_sha256": driver.transcript_sha256(),
    }
    sys.stdout.write(json.dumps(summary, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
