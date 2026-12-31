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
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from typing import Any

if sys.version_info < (3, 11):
    sys.stderr.write("HARNESS ERROR: Python >= 3.11 is required\n")
    sys.exit(2)

AVAILABLE_SUITES: tuple[str, ...] = ("fk", "chain", "diff")

GOLDEN_H0_A = "19c90a7fef88ba110b32f3a0b77642f9f7ab6578785ce21fba4358c910ee5186"
GOLDEN_H1_A = "73f00b12f01f240c104c766cc3ee5f79a0c197e94039c636c9d2aca10bcaff35"


def feed_field(h: Any, s: str) -> None:
    raw = s.encode("ascii")
    h.update(f"{len(raw)}:".encode("ascii") + raw + b"\x00")


def oracle_genesis_hash(tenant: str) -> str:
    h = hashlib.sha256()
    feed_field(h, "bt-audit/chain/v2/genesis")
    feed_field(h, tenant)
    return h.hexdigest()


def oracle_chain_from_db(db_path: pathlib.Path, tenant: str) -> tuple[str, list[dict[str, Any]]]:
    conn = sqlite3.connect(str(db_path))
    try:
        uv = conn.execute("PRAGMA user_version").fetchone()[0]
        events = conn.execute(
            "SELECT n, request, stamp, key, lo, hi, tag FROM events WHERE tenant=? ORDER BY n ASC",
            (tenant,),
        ).fetchall()
        segments = conn.execute(
            "SELECT born, dead, key, lo, hi, tag, origin FROM segments "
            "WHERE tenant=? ORDER BY born ASC, key COLLATE BINARY ASC, lo COLLATE BINARY ASC",
            (tenant,),
        ).fetchall()
        efks: dict[int, str] = {}
        if uv == 2:
            for n_val, pk in conn.execute(
                "SELECT n, parent_key FROM event_fks WHERE tenant=? ORDER BY n ASC",
                (tenant,),
            ).fetchall():
                efks[int(n_val)] = str(pk)
    finally:
        conn.close()

    prev = oracle_genesis_hash(tenant)
    entries: list[dict[str, Any]] = []
    for n, req, stamp, key, lo, hi, tag in events:
        closed = sorted(
            [s for s in segments if s[1] == n],
            key=lambda s: (s[2].encode("ascii"), s[3].encode("ascii"), s[0]),
        )
        births = sorted(
            [s for s in segments if s[0] == n],
            key=lambda s: (s[2].encode("ascii"), s[3].encode("ascii")),
        )
        tx_day = stamp[:10]
        is_back = lo < tx_day
        if is_back and closed:
            cls = "BACKDATE_CORRECTION"
        elif is_back:
            cls = "BACKDATE_INSERT"
        elif closed:
            cls = "PROSPECTIVE_CORRECTION"
        else:
            cls = "FORWARD_INSERT"
        pk = efks.get(n, "")
        h = hashlib.sha256()
        feed_field(h, "bt-audit/chain/v2/entry")
        feed_field(h, prev)
        feed_field(h, tenant)
        feed_field(h, str(n))
        feed_field(h, req)
        feed_field(h, stamp)
        feed_field(h, key)
        feed_field(h, lo)
        feed_field(h, "inf" if hi is None else hi)
        feed_field(h, tag)
        feed_field(h, pk)
        feed_field(h, cls)
        feed_field(h, str(len(closed)))
        for c in closed:
            feed_field(h, str(c[0]))
            feed_field(h, c[2])
            feed_field(h, c[3])
            feed_field(h, "inf" if c[4] is None else c[4])
            feed_field(h, c[5])
            feed_field(h, str(c[6]))
        feed_field(h, str(len(births)))
        for b in births:
            feed_field(h, b[2])
            feed_field(h, b[3])
            feed_field(h, "inf" if b[4] is None else b[4])
            feed_field(h, b[5])
            feed_field(h, str(b[6]))
        eh = h.hexdigest()
        entries.append(
            {
                "n": n,
                "class": cls,
                "stamp": stamp,
                "key": key,
                "lo": lo,
                "hi": "inf" if hi is None else hi,
                "tag": tag,
                "closed": len(closed),
                "born": len(births),
                "hash": eh,
            }
        )
        prev = eh
    return prev, entries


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

    # ------------------------------------------------------------------
    # Suite: chain (backdate journal & BT-AUDIT-CHAIN-V2 verification)
    # ------------------------------------------------------------------
    def run_suite_chain(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bt-audit-v2-chain-") as td:
            os.chmod(td, 0o700)
            cwd = pathlib.Path(td)

            # 1. Empty tenant genesis hash and golden H_0("a") / H_1("a").
            self.expect_cli(cwd, ["ch.db", "init"], "chain.init", exp_rc=0, exp_out="OK\n")
            check(
                oracle_genesis_hash("a") == GOLDEN_H0_A,
                "chain: Python oracle H_0('a') mismatch",
            )
            self.expect_cli(
                cwd,
                ["ch.db", "journal", "a", "all"],
                "chain.empty_journal",
                exp_rc=0,
                exp_out=f"J a 0 {GOLDEN_H0_A}\n",
            )
            self.expect_cli(
                cwd,
                ["ch.db", "verify-chain", "a", GOLDEN_H0_A],
                "chain.verify_empty_head",
                exp_rc=0,
                exp_out=f"OK 0 {GOLDEN_H0_A}\n",
            )
            self.expect_cli(
                cwd,
                ["ch.db", "verify-chain", "a", "0", GOLDEN_H0_A],
                "chain.verify_empty_cut0",
                exp_rc=0,
                exp_out=f"OK 0 {GOLDEN_H0_A}\n",
            )
            self.expect_cli(
                cwd,
                ["ch.db", "verify-chain", "a", "1", GOLDEN_H0_A],
                "chain.verify_empty_future",
                exp_rc=3,
                exp_err="ERR FUTURE\n",
            )

            # Step 1: FORWARD_INSERT matching fixtures.json step 1 -> exact golden H_1("a").
            self.expect_cli(
                cwd,
                [
                    "ch.db",
                    "put",
                    "a",
                    "r1",
                    "2026-03-10T09:00:00Z",
                    "x",
                    "2026-03-10",
                    "2026-04-01",
                    "BLUE",
                ],
                "chain.put.1_forward",
                exp_rc=0,
                exp_out="OK 1\n",
            )
            h1_oracle, e1_oracle = oracle_chain_from_db(cwd / "ch.db", "a")
            check(h1_oracle == GOLDEN_H1_A, f"chain: oracle H_1 mismatch {h1_oracle}")
            self.expect_cli(
                cwd,
                ["ch.db", "verify-chain", "a", GOLDEN_H1_A],
                "chain.verify_golden_h1",
                exp_rc=0,
                exp_out=f"OK 1 {GOLDEN_H1_A}\n",
            )

            # Step 2: PROSPECTIVE_CORRECTION (lo >= tx_day and closes existing BLUE).
            self.expect_cli(
                cwd,
                [
                    "ch.db",
                    "put",
                    "a",
                    "r2",
                    "2026-03-15T10:00:00Z",
                    "x",
                    "2026-03-20",
                    "2026-03-25",
                    "GREEN",
                ],
                "chain.put.2_prospective_corr",
                exp_rc=0,
                exp_out="OK 2\n",
            )
            # Step 3: BACKDATE_INSERT (lo < tx_day and closes nothing).
            self.expect_cli(
                cwd,
                [
                    "ch.db",
                    "put",
                    "a",
                    "r3",
                    "2026-03-20T12:00:00Z",
                    "x",
                    "2026-03-01",
                    "2026-03-05",
                    "GRAY",
                ],
                "chain.put.3_backdate_ins",
                exp_rc=0,
                exp_out="OK 3\n",
            )
            # Step 4: BACKDATE_CORRECTION (lo < tx_day and closes existing BLUE/GREEN).
            self.expect_cli(
                cwd,
                [
                    "ch.db",
                    "put",
                    "a",
                    "r4",
                    "2026-03-28T09:00:00Z",
                    "x",
                    "2026-03-14",
                    "2026-03-22",
                    "RED",
                ],
                "chain.put.4_backdate_corr",
                exp_rc=0,
                exp_out="OK 4\n",
            )

            head_h, entries = oracle_chain_from_db(cwd / "ch.db", "a")
            check(
                [e["class"] for e in entries]
                == [
                    "FORWARD_INSERT",
                    "PROSPECTIVE_CORRECTION",
                    "BACKDATE_INSERT",
                    "BACKDATE_CORRECTION",
                ],
                f"chain: unexpected classes {[e['class'] for e in entries]!r}",
            )
            exp_all_lines = [f"J a 4 {head_h}"] + [
                f"E {e['n']} {e['class']} {e['stamp']} {e['key']} {e['lo']} {e['hi']} "
                f"{e['tag']} {e['closed']} {e['born']} {e['hash']}"
                for e in entries
            ]
            self.expect_cli(
                cwd,
                ["ch.db", "journal", "a", "all"],
                "chain.journal_all",
                exp_rc=0,
                exp_out="\n".join(exp_all_lines) + "\n",
            )
            exp_back_lines = [f"J a 4 {head_h}"] + [
                f"E {e['n']} {e['class']} {e['stamp']} {e['key']} {e['lo']} {e['hi']} "
                f"{e['tag']} {e['closed']} {e['born']} {e['hash']}"
                for e in entries
                if e["class"].startswith("BACKDATE_")
            ]
            self.expect_cli(
                cwd,
                ["ch.db", "journal", "a", "backdates"],
                "chain.journal_backdates",
                exp_rc=0,
                exp_out="\n".join(exp_back_lines) + "\n",
            )

            # Prefix-anchor verification at cuts 0, 1, 2, 3, 4 after all 4 writes!
            self.expect_cli(
                cwd,
                ["ch.db", "verify-chain", "a", "0", GOLDEN_H0_A],
                "chain.prefix.cut0",
                exp_rc=0,
                exp_out=f"OK 0 {GOLDEN_H0_A}\n",
            )
            self.expect_cli(
                cwd,
                ["ch.db", "verify-chain", "a", "1", GOLDEN_H1_A],
                "chain.prefix.cut1",
                exp_rc=0,
                exp_out=f"OK 1 {GOLDEN_H1_A}\n",
            )
            self.expect_cli(
                cwd,
                ["ch.db", "verify-chain", "a", "2", entries[1]["hash"]],
                "chain.prefix.cut2",
                exp_rc=0,
                exp_out=f"OK 2 {entries[1]['hash']}\n",
            )
            self.expect_cli(
                cwd,
                ["ch.db", "verify-chain", "a", head_h],
                "chain.verify_head4",
                exp_rc=0,
                exp_out=f"OK 4 {head_h}\n",
            )

            # CLI validation errors: HASH, CUT, USAGE
            self.expect_cli(
                cwd,
                ["ch.db", "verify-chain", "a", GOLDEN_H0_A.upper()],
                "chain.err.hash_upper",
                exp_rc=2,
                exp_err="ERR HASH\n",
            )
            self.expect_cli(
                cwd,
                ["ch.db", "verify-chain", "a", "deadbeef"],
                "chain.err.hash_short",
                exp_rc=2,
                exp_err="ERR HASH\n",
            )
            self.expect_cli(
                cwd,
                ["ch.db", "verify-chain", "a", "65", GOLDEN_H0_A],
                "chain.err.cut_range",
                exp_rc=2,
                exp_err="ERR CUT\n",
            )
            self.expect_cli(
                cwd,
                ["ch.db", "journal", "a", "invalid"],
                "chain.err.mode",
                exp_rc=2,
                exp_err="ERR USAGE\n",
            )
            self.expect_cli(
                cwd,
                ["ch.db", "verify-chain", "a", "5", head_h],
                "chain.err.future",
                exp_rc=3,
                exp_err="ERR FUTURE\n",
            )
            self.bump("chain_checks", 20)

            # 2. put-fk parent-key hash sensitivity AND multi-tenant v2 FK-free tenant!
            self.expect_cli(cwd, ["fk1.db", "init"], "chain.fk.init1", exp_rc=0, exp_out="OK\n")
            self.expect_cli(cwd, ["fk2.db", "init"], "chain.fk.init2", exp_rc=0, exp_out="OK\n")
            for dbn in ("fk1.db", "fk2.db"):
                self.expect_cli(
                    cwd,
                    [dbn, "put", "a", "r1", "2026-03-01T00:00:00Z", "p", "2026-03-01", "2026-04-01", "PLAN"],
                    f"chain.fk.{dbn}.p1",
                    exp_rc=0,
                    exp_out="OK 1\n",
                )
            self.expect_cli(
                cwd,
                ["fk1.db", "put", "a", "r2", "2026-03-02T00:00:00Z", "c", "2026-03-10", "2026-03-20", "SUB"],
                "chain.fk.plain_put",
                exp_rc=0,
                exp_out="OK 2\n",
            )
            self.expect_cli(
                cwd,
                ["fk2.db", "put-fk", "a", "r2", "2026-03-02T00:00:00Z", "c", "2026-03-10", "2026-03-20", "SUB", "p"],
                "chain.fk.put_fk",
                exp_rc=0,
                exp_out="OK 2\n",
            )
            h_plain, _ = oracle_chain_from_db(cwd / "fk1.db", "a")
            h_putfk, _ = oracle_chain_from_db(cwd / "fk2.db", "a")
            check(h_plain != h_putfk, "chain: put-fk parent_key must change entry hash")
            self.expect_cli(
                cwd,
                ["fk2.db", "verify-chain", "a", h_putfk],
                "chain.fk.verify_putfk_ok",
                exp_rc=0,
                exp_out=f"OK 2 {h_putfk}\n",
            )
            self.expect_cli(
                cwd,
                ["fk2.db", "verify-chain", "a", h_plain],
                "chain.fk.verify_plain_mismatch",
                exp_rc=4,
                exp_err="ERR TAMPER\n",
            )
            # Tenant b in v2 database fk2.db has NO FKs at all: journal & verify-chain MUST succeed!
            self.expect_cli(
                cwd,
                ["fk2.db", "put", "b", "r1", "2026-03-01T00:00:00Z", "x", "2026-03-01", "2026-03-15", "BLUE"],
                "chain.fk.tenant_b_plain",
                exp_rc=0,
                exp_out="OK 1\n",
            )
            hb, _ = oracle_chain_from_db(cwd / "fk2.db", "b")
            self.expect_cli(
                cwd,
                ["fk2.db", "verify-chain", "b", hb],
                "chain.fk.tenant_b_verify_ok",
                exp_rc=0,
                exp_out=f"OK 1 {hb}\n",
            )
            self.bump("chain_checks", 9)

            # 3. Tamper precedence:
            # (a) Out-of-band events.request tamper -> invariants pass -> ERR TAMPER (exit 4)
            tdir = cwd / "tamper"
            tdir.mkdir(mode=0o700)
            shutil.copyfile(cwd / "ch.db", tdir / "req.db")
            os.chmod(tdir / "req.db", 0o600)
            c_req = sqlite3.connect(str(tdir / "req.db"), isolation_level=None)
            try:
                trig_sql = c_req.execute(
                    "SELECT sql FROM sqlite_schema WHERE type='trigger' AND name='events_no_update'"
                ).fetchone()[0]
                c_req.execute("DROP TRIGGER events_no_update")
                c_req.execute("UPDATE events SET request='r99' WHERE tenant='a' AND n=2")
                c_req.execute(trig_sql)
            finally:
                c_req.close()
            self.expect_cli(
                tdir,
                ["req.db", "verify-chain", "a", head_h],
                "chain.tamper.request_head",
                exp_rc=4,
                exp_err="ERR TAMPER\n",
            )
            # Prefix at cut 1 is still intact, cut 2 is tampered!
            self.expect_cli(
                tdir,
                ["req.db", "verify-chain", "a", "1", GOLDEN_H1_A],
                "chain.tamper.request_cut1_ok",
                exp_rc=0,
                exp_out=f"OK 1 {GOLDEN_H1_A}\n",
            )
            self.expect_cli(
                tdir,
                ["req.db", "verify-chain", "a", "2", entries[1]["hash"]],
                "chain.tamper.request_cut2_tamper",
                exp_rc=4,
                exp_err="ERR TAMPER\n",
            )

            # (b) Out-of-band events.tag tamper -> ERR STATE (exit 4) BEFORE hash comparison
            shutil.copyfile(cwd / "ch.db", tdir / "tag.db")
            os.chmod(tdir / "tag.db", 0o600)
            c_tag = sqlite3.connect(str(tdir / "tag.db"), isolation_level=None)
            try:
                trig_sql = c_tag.execute(
                    "SELECT sql FROM sqlite_schema WHERE type='trigger' AND name='events_no_update'"
                ).fetchone()[0]
                c_tag.execute("DROP TRIGGER events_no_update")
                c_tag.execute("UPDATE events SET tag='GOLD' WHERE tenant='a' AND n=1")
                c_tag.execute(trig_sql)
            finally:
                c_tag.close()
            self.expect_cli(
                tdir,
                ["tag.db", "verify-chain", "a", "0" * 64],
                "chain.tamper.tag_state_before_tamper",
                exp_rc=4,
                exp_err="ERR STATE\n",
            )

            # (c) Omitted-birth history tamper (non-derivable RED/BLUE/ABSENT) -> ERR STATE
            self.expect_cli(tdir, ["omit.db", "init"], "chain.omit.init", exp_rc=0, exp_out="OK\n")
            self.expect_cli(
                tdir,
                ["omit.db", "put", "a", "r1", "2026-03-10T09:00:00Z", "x", "2026-03-10", "2026-04-01", "BLUE"],
                "chain.omit.p1",
                exp_rc=0,
                exp_out="OK 1\n",
            )
            self.expect_cli(
                tdir,
                ["omit.db", "put", "a", "r2", "2026-03-12T09:00:00Z", "x", "2026-03-14", "2026-03-18", "RED"],
                "chain.omit.p2",
                exp_rc=0,
                exp_out="OK 2\n",
            )
            c_om = sqlite3.connect(str(tdir / "omit.db"), isolation_level=None)
            try:
                trig_sql = c_om.execute(
                    "SELECT sql FROM sqlite_schema WHERE type='trigger' AND name='segments_no_delete'"
                ).fetchone()[0]
                c_om.execute("DROP TRIGGER segments_no_delete")
                c_om.execute(
                    "DELETE FROM segments WHERE tenant='a' AND born=2 AND lo >= '2026-03-14'"
                )
                c_om.execute(trig_sql)
            finally:
                c_om.close()
            omit_h, _ = oracle_chain_from_db(tdir / "omit.db", "a")
            self.expect_cli(
                tdir,
                ["omit.db", "verify-chain", "a", omit_h],
                "chain.omit.verify_state",
                exp_rc=4,
                exp_err="ERR STATE\n",
            )
            self.expect_cli(
                tdir,
                ["omit.db", "journal", "a", "all"],
                "chain.omit.journal_state",
                exp_rc=4,
                exp_err="ERR STATE\n",
            )
            self.bump("chain_checks", 9)

    # ------------------------------------------------------------------
    # Suite: diff (bitemporal timeline diff & indexed SQL/JSON query)
    # ------------------------------------------------------------------
    def run_suite_diff(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bt-audit-v2-diff-") as td:
            os.chmod(td, 0o700)
            cwd = pathlib.Path(td)

            self.expect_cli(cwd, ["q.db", "init"], "diff.init", exp_rc=0, exp_out="OK\n")
            setup_puts = [
                ("r1", "2026-03-01T00:00:00Z", "x", "2026-03-10", "2026-04-01", "BLUE", "OK 1\n"),
                ("r2", "2026-03-02T00:00:00Z", "x", "2026-04-01", "inf", "GREEN", "OK 2\n"),
                # Same-tag origin change on [14, 18)
                ("r3", "2026-03-03T00:00:00Z", "x", "2026-03-14", "2026-03-18", "BLUE", "OK 3\n"),
                # HOLE across [18, 04-03)
                ("r4", "2026-03-04T00:00:00Z", "x", "2026-03-18", "2026-04-03", "HOLE", "OK 4\n"),
                # Second key y
                ("r5", "2026-03-05T00:00:00Z", "y", "2026-03-05", "2026-03-20", "RED", "OK 5\n"),
                ("r6", "2026-03-06T00:00:00Z", "y", "2026-03-25", "inf", "HOLE", "OK 6\n"),
            ]
            for idx, (req, stamp, key, lo, hi, tag, exp) in enumerate(setup_puts, 1):
                self.expect_cli(
                    cwd,
                    ["q.db", "put", "a", req, stamp, key, lo, hi, tag],
                    f"diff.setup.{idx}",
                    exp_rc=0,
                    exp_out=exp,
                )

            # 1. Reflexive diff is empty.
            self.expect_cli(
                cwd,
                ["q.db", "diff", "a", "x", "4", "4"],
                "diff.reflexive",
                exp_rc=0,
                exp_out="DIFF a x 4 4 0\n",
            )
            # 2. Same-tag origin change (cut 2 -> cut 3): coalesce merges BLUE, diff exposes origin 1 -> 3!
            self.expect_cli(
                cwd,
                ["q.db", "coalesce", "a", "x", "3"],
                "diff.coalesce_merges_origins",
                exp_rc=0,
                exp_out=(
                    "COALESCE a x 3 2\n"
                    "M 2026-03-10 2026-04-01 BLUE 1 3 3\n"
                    "M 2026-04-01 inf GREEN 2 2 1\n"
                ),
            )
            self.expect_cli(
                cwd,
                ["q.db", "diff", "a", "x", "2", "3"],
                "diff.origin_change_fwd",
                exp_rc=0,
                exp_out=(
                    "DIFF a x 2 3 1\n"
                    "D 2026-03-14 2026-03-18 VALUE:BLUE:1 -> VALUE:BLUE:3\n"
                ),
            )
            # 3. Forward & reverse diff across HOLE and inf.
            self.expect_cli(
                cwd,
                ["q.db", "diff", "a", "x", "2", "4"],
                "diff.fwd_2_4",
                exp_rc=0,
                exp_out=(
                    "DIFF a x 2 4 3\n"
                    "D 2026-03-14 2026-03-18 VALUE:BLUE:1 -> VALUE:BLUE:3\n"
                    "D 2026-03-18 2026-04-01 VALUE:BLUE:1 -> HOLE:4\n"
                    "D 2026-04-01 2026-04-03 VALUE:GREEN:2 -> HOLE:4\n"
                ),
            )
            self.expect_cli(
                cwd,
                ["q.db", "diff", "a", "x", "4", "2"],
                "diff.rev_4_2",
                exp_rc=0,
                exp_out=(
                    "DIFF a x 4 2 3\n"
                    "D 2026-03-14 2026-03-18 VALUE:BLUE:3 -> VALUE:BLUE:1\n"
                    "D 2026-03-18 2026-04-01 HOLE:4 -> VALUE:BLUE:1\n"
                    "D 2026-04-01 2026-04-03 HOLE:4 -> VALUE:GREEN:2\n"
                ),
            )
            self.expect_cli(
                cwd,
                ["q.db", "diff", "a", "x", "0", "2"],
                "diff.from_cut0_inf",
                exp_rc=0,
                exp_out=(
                    "DIFF a x 0 2 2\n"
                    "D 2026-03-10 2026-04-01 ABSENT -> VALUE:BLUE:1\n"
                    "D 2026-04-01 inf ABSENT -> VALUE:GREEN:2\n"
                ),
            )
            self.expect_cli(
                cwd,
                ["q.db", "diff", "a", "x", "2", "7"],
                "diff.future",
                exp_rc=3,
                exp_err="ERR FUTURE\n",
            )
            self.bump("diff_checks", 13)

            # 4. Indexed query: text, json (bt-audit/query/v2), and plan across ALL 12 combinations.
            self.expect_cli(
                cwd,
                ["q.db", "query", "a", "ALL", "2026-03-15", "2026-04-05", "all", "6", "text"],
                "diff.query.all_window_text",
                exp_rc=0,
                exp_out=(
                    "Q a ALL 2026-03-15 2026-04-05 all 6 5\n"
                    "S x 3 inf 2026-03-14 2026-03-18 BLUE 3\n"
                    "S x 4 inf 2026-03-18 2026-04-03 HOLE 4\n"
                    "S x 4 inf 2026-04-03 inf GREEN 2\n"
                    "S y 5 inf 2026-03-05 2026-03-20 RED 5\n"
                    "S y 6 inf 2026-03-25 inf HOLE 6\n"
                ),
            )
            self.expect_cli(
                cwd,
                ["q.db", "query", "a", "ALL", "2026-03-15", "2026-04-05", "nohole", "6", "text"],
                "diff.query.nohole_text",
                exp_rc=0,
                exp_out=(
                    "Q a ALL 2026-03-15 2026-04-05 nohole 6 3\n"
                    "S x 3 inf 2026-03-14 2026-03-18 BLUE 3\n"
                    "S x 4 inf 2026-04-03 inf GREEN 2\n"
                    "S y 5 inf 2026-03-05 2026-03-20 RED 5\n"
                ),
            )
            self.expect_cli(
                cwd,
                ["q.db", "query", "a", "x", "2026-03-01", "inf", "BLUE", "6", "text"],
                "diff.query.exact_key_tag_inf",
                exp_rc=0,
                exp_out=(
                    "Q a x 2026-03-01 inf BLUE 6 2\n"
                    "S x 3 inf 2026-03-10 2026-03-14 BLUE 1\n"
                    "S x 3 inf 2026-03-14 2026-03-18 BLUE 3\n"
                ),
            )

            idx_re = re.compile(r"USING (?:COVERING )?INDEX sqlite_autoindex_segments_1")

            # JSON format verification
            rc, json_out, jerr = self.run_cli(
                cwd,
                ["q.db", "query", "a", "x", "2026-03-15", "2026-04-02", "nohole", "4", "json"],
                "diff.query.json",
            )
            check(rc == 0 and jerr == "", f"diff: query json failed rc={rc} err={jerr!r}")
            parsed = json.loads(json_out)
            check(parsed["schema"] == "bt-audit/query/v2", "diff: json schema mismatch")
            check(parsed["tenant"] == "a" and parsed["key_spec"] == "x", "diff: json header mismatch")
            check(parsed["from_day"] == "2026-03-15" and parsed["to_day"] == "2026-04-02", "diff: json range mismatch")
            check(parsed["tag_spec"] == "nohole" and parsed["cut"] == 4, "diff: json tag/cut mismatch")
            check(
                parsed["strategy"] == "KeyIndexScan"
                and parsed["index"] == "sqlite_autoindex_segments_1",
                f"diff: json plan mismatch {parsed!r}",
            )
            check(
                parsed["rows"]
                == [
                    {
                        "born": 3,
                        "dead": None,
                        "hi": "2026-03-18",
                        "key": "x",
                        "lo": "2026-03-14",
                        "origin": 3,
                        "tag": "BLUE",
                    }
                ],
                f"diff: json rows mismatch {parsed['rows']!r}",
            )
            check(
                any(idx_re.search(line) for line in parsed["eqp"]),
                f"diff: json eqp missing index: {parsed['eqp']!r}",
            )
            check(
                json.dumps(parsed, sort_keys=True, separators=(",", ":")) + "\n" == json_out,
                "diff: json output is not canonical sorted-key RFC 8259",
            )

            # EXPLAIN QUERY PLAN verification across all 12 static SQL templates.
            combo_idx = 0
            for ks in ("ALL", "x"):
                exp_strat = "TenantPrefixScan" if ks == "ALL" else "KeyIndexScan"
                for td_arg in ("2026-04-01", "inf"):
                    for ts in ("all", "nohole", "BLUE"):
                        combo_idx += 1
                        rc, pout, perr = self.run_cli(
                            cwd,
                            ["q.db", "query", "a", ks, "2026-03-01", td_arg, ts, "6", "plan"],
                            f"diff.query.plan.{combo_idx}",
                        )
                        check(rc == 0 and perr == "", f"diff: plan.{combo_idx} failed rc={rc} err={perr!r}")
                        plines = pout.splitlines()
                        check(
                            len(plines) >= 2
                            and plines[0] == f"PLAN {exp_strat} sqlite_autoindex_segments_1",
                            f"diff: unexpected PLAN header {plines!r}",
                        )
                        eqp_text = "\n".join(plines[1:])
                        check(
                            bool(idx_re.search(eqp_text)),
                            f"diff: missing index usage in EQP for combo {combo_idx}: {eqp_text!r}",
                        )
                        check(
                            "SCAN segments" not in eqp_text,
                            f"diff: forbidden table scan in EQP for combo {combo_idx}: {eqp_text!r}",
                        )

            # Grammar rejections: shell-hostile '*' and '!HOLE', bad format, inverted range, FUTURE.
            self.expect_cli(
                cwd,
                ["q.db", "query", "a", "*", "2026-03-01", "inf", "all", "6", "text"],
                "diff.err.star_key",
                exp_rc=2,
                exp_err="ERR ID\n",
            )
            self.expect_cli(
                cwd,
                ["q.db", "query", "a", "ALL", "2026-03-01", "inf", "!HOLE", "6", "text"],
                "diff.err.bang_hole_tag",
                exp_rc=2,
                exp_err="ERR TAG\n",
            )
            self.expect_cli(
                cwd,
                ["q.db", "query", "a", "ALL", "2026-03-01", "inf", "all", "6", "xml"],
                "diff.err.bad_format",
                exp_rc=2,
                exp_err="ERR USAGE\n",
            )
            self.expect_cli(
                cwd,
                ["q.db", "query", "a", "ALL", "2026-04-01", "2026-03-01", "all", "6", "text"],
                "diff.err.bad_range",
                exp_rc=2,
                exp_err="ERR RANGE\n",
            )
            self.expect_cli(
                cwd,
                ["q.db", "query", "a", "ALL", "2026-03-01", "inf", "all", "7", "text"],
                "diff.err.query_future",
                exp_rc=3,
                exp_err="ERR FUTURE\n",
            )
            self.bump("diff_checks", 21)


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
        "chain": driver.run_suite_chain,
        "diff": driver.run_suite_diff,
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
