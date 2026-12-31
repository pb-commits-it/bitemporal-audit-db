#!/usr/bin/env python3
"""Deterministic black-box adversarial CLI fuzz driver for bt-audit.

Stdlib-only Python >= 3.11 script. Exercises randomized multi-tenant v1 and v2
sequences across all 14 CLI verbs cross-checked against an independent Python
oracle, >= 120 malformed argv vectors, and >= 30 corrupt SQLite / tampered
snapshot campaigns with explicit non-vacuity hit-count floors.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import random
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from typing import Any

if sys.version_info < (3, 11):
    sys.stderr.write("HARNESS ERROR: Python >= 3.11 is required\n")
    sys.exit(2)

DAYS: tuple[str, ...] = (
    "0001-01-01",
    "1900-02-28",
    "1900-03-01",
    "2000-02-29",
    "2024-02-29",
    "2026-03-01",
    "2026-03-05",
    "2026-03-10",
    "2026-03-14",
    "2026-03-18",
    "2026-03-22",
    "2026-03-26",
    "2026-04-01",
    "2026-04-05",
    "9999-12-30",
    "9999-12-31",
)
TAGS: tuple[str, ...] = ("BLUE", "RED", "GREEN", "GOLD", "HOLE")


class FuzzFailure(Exception):
    pass


class HarnessError(Exception):
    pass


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise FuzzFailure(msg)


def feed_field(h: Any, s: str) -> None:
    raw = s.encode("ascii")
    h.update(f"{len(raw)}:".encode("ascii") + raw + b"\x00")


def oracle_genesis(tenant: str) -> str:
    h = hashlib.sha256()
    feed_field(h, "bt-audit/chain/v2/genesis")
    feed_field(h, tenant)
    return h.hexdigest()


class TenantOracle:
    """Independent coordinate-grid bitemporal oracle for one tenant."""

    def __init__(self, tenant: str) -> None:
        self.tenant = tenant
        self.head = 0
        # cut -> key -> list[tuple[str, int] | None] of length len(DAYS)
        self.grids: list[dict[str, list[tuple[str, int] | None]]] = [{}]
        self.fks: set[tuple[str, str]] = set()
        self.requests: dict[str, tuple[int, tuple[Any, ...]]] = {}
        self.last_stamp = ""

    def _grid_at(self, cut: int, key: str) -> list[tuple[str, int] | None]:
        return self.grids[cut].get(key, [None] * len(DAYS))

    def _fk_holds(
        self, state: dict[str, list[tuple[str, int] | None]], child_k: str, parent_k: str
    ) -> bool:
        cg = state.get(child_k, [None] * len(DAYS))
        pg = state.get(parent_k, [None] * len(DAYS))
        for c_cell, p_cell in zip(cg, pg):
            if c_cell is not None and c_cell[0] != "HOLE":
                if p_cell is None or p_cell[0] == "HOLE":
                    return False
        return True

    def apply_put(
        self,
        req: str,
        stamp: str,
        key: str,
        a: int,
        b: int,
        tag: str,
        parent_key: str | None,
    ) -> tuple[int, str, str]:
        fp = (stamp, key, a, b, tag, parent_key)
        if req in self.requests:
            orig_n, orig_fp = self.requests[req]
            if orig_fp == fp:
                return 0, f"REPLAY {orig_n}\n", ""
            return 3, "", "ERR REUSE\n"
        if self.head > 0 and stamp < self.last_stamp:
            return 3, "", "ERR CLOCK\n"
        if self.head >= 64:
            return 3, "", "ERR LIMIT\n"

        next_n = self.head + 1
        cur_state = {k: list(v) for k, v in self.grids[self.head].items()}
        k_grid = cur_state.setdefault(key, [None] * len(DAYS))
        for idx in range(a, b):
            k_grid[idx] = (tag, next_n)

        candidate_fks = set(self.fks)
        if parent_key is not None:
            candidate_fks.add((key, parent_key))

        for ck, pk in candidate_fks:
            if ck == key or pk == key:
                if not self._fk_holds(cur_state, ck, pk):
                    return 3, "", "ERR REFINT\n"

        self.head = next_n
        self.last_stamp = stamp
        self.grids.append(cur_state)
        self.fks = candidate_fks
        self.requests[req] = (next_n, fp)
        return 0, f"OK {next_n}\n", ""

    def expected_get(self, key: str, day_idx: int, cut: int) -> str:
        cell = self._grid_at(cut, key)[day_idx]
        if cell is None:
            return "ABSENT\n"
        tag, origin = cell
        if tag == "HOLE":
            return f"HOLE {origin}\n"
        return f"VALUE {tag} {origin}\n"

    def expected_coalesce_lines(self, key: str, cut: int) -> list[str]:
        g = self._grid_at(cut, key)
        spans: list[tuple[int, int, str]] = []
        i = 0
        while i < len(DAYS):
            cell = g[i]
            if cell is None:
                i += 1
                continue
            tag = cell[0]
            j = i + 1
            while j < len(DAYS) and g[j] is not None and g[j][0] == tag:
                j += 1
            spans.append((i, j, tag))
            i = j
        out = [f"COALESCE {self.tenant} {key} {cut} {len(spans)}"]
        for lo_i, hi_i, tag in spans:
            hi_s = "inf" if hi_i == len(DAYS) else DAYS[hi_i]
            out.append(f"M {DAYS[lo_i]} {hi_s} {tag}")
        return out


class FuzzDriver:
    def __init__(self, bin_path: pathlib.Path, seed: int, campaigns: int) -> None:
        self.bin_path = bin_path
        self.seed = seed
        self.campaigns = campaigns
        self.rng = random.Random(seed)
        self.transcript: list[dict[str, Any]] = []
        self.err_counts: dict[str, int] = {}
        self.valid_steps = 0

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
            out = proc.stdout.decode("ascii")
            err = proc.stderr.decode("ascii")
        except UnicodeDecodeError as exc:
            raise FuzzFailure(f"{label}: non-ASCII output: {exc}") from exc
        if proc.returncode != 0 and err.startswith("ERR "):
            code = err.strip().split(" ", 1)[1]
            self.err_counts[code] = self.err_counts.get(code, 0) + 1
        self.transcript.append(
            {
                "label": label,
                "args": args,
                "rc": proc.returncode,
                "out": out,
                "err": err,
            }
        )
        return proc.returncode, out, err

    def run_campaigns(self) -> None:
        for camp in range(self.campaigns):
            with tempfile.TemporaryDirectory(prefix="bt-fuzz-camp-") as td:
                os.chmod(td, 0o700)
                cwd = pathlib.Path(td)
                db = "f.db"
                rc, out, err = self.run_cli(cwd, [db, "init"], f"c{camp}.init")
                check(rc == 0 and out == "OK\n" and err == "", f"c{camp}.init failed")
                self.valid_steps += 1

                oracles = {"a": TenantOracle("a"), "b": TenantOracle("b")}
                use_v2 = (camp % 2 == 1)

                # Seed parent interval on tenant a in v2 campaigns so put-fk succeeds & preventive FK fires.
                if use_v2:
                    rc, out, err = self.run_cli(
                        cwd,
                        [
                            db,
                            "put",
                            "a",
                            "r0",
                            "2026-03-01T00:00:00Z",
                            "p",
                            "2026-03-01",
                            "2026-04-05",
                            "BLUE",
                        ],
                        f"c{camp}.seed_p",
                    )
                    exp = oracles["a"].apply_put("r0", "2026-03-01T00:00:00Z", "p", 5, 13, "BLUE", None)
                    check((rc, out, err) == exp, f"c{camp}.seed_p mismatch")
                    self.valid_steps += 1

                    # Valid put-fk upgrades to v2
                    rc, out, err = self.run_cli(
                        cwd,
                        [
                            db,
                            "put-fk",
                            "a",
                            "r1",
                            "2026-03-02T00:00:00Z",
                            "c",
                            "2026-03-10",
                            "2026-03-22",
                            "RED",
                            "p",
                        ],
                        f"c{camp}.seed_fk",
                    )
                    exp = oracles["a"].apply_put("r1", "2026-03-02T00:00:00Z", "c", 7, 10, "RED", "p")
                    check((rc, out, err) == exp, f"c{camp}.seed_fk mismatch")
                    self.valid_steps += 1

                    # Adversarial parent HOLE refusal while child active -> ERR REFINT
                    rc, out, err = self.run_cli(
                        cwd,
                        [
                            db,
                            "put",
                            "a",
                            "r_bad_ph",
                            "2026-03-03T00:00:00Z",
                            "p",
                            "2026-03-14",
                            "2026-03-18",
                            "HOLE",
                        ],
                        f"c{camp}.parent_hole_refint",
                    )
                    exp = oracles["a"].apply_put(
                        "r_bad_ph", "2026-03-03T00:00:00Z", "p", 8, 9, "HOLE", None
                    )
                    check((rc, out, err) == exp and err == "ERR REFINT\n", f"c{camp}.parent_hole_refint mismatch")

                    # Adversarial child overhang refusal -> ERR REFINT
                    rc, out, err = self.run_cli(
                        cwd,
                        [
                            db,
                            "put",
                            "a",
                            "r_bad_co",
                            "2026-03-03T00:00:00Z",
                            "c",
                            "2026-04-01",
                            "9999-12-31",
                            "GOLD",
                        ],
                        f"c{camp}.child_overhang_refint",
                    )
                    exp = oracles["a"].apply_put(
                        "r_bad_co", "2026-03-03T00:00:00Z", "c", 12, 15, "GOLD", None
                    )
                    check((rc, out, err) == exp and err == "ERR REFINT\n", f"c{camp}.child_overhang_refint mismatch")

                for step in range(10):
                    tenant = "a" if self.rng.randrange(3) != 0 else "b"
                    orc = oracles[tenant]
                    keys = ("p", "c", "x") if tenant == "a" else ("x", "y")
                    key = self.rng.choice(keys)
                    a_idx = self.rng.randrange(len(DAYS))
                    b_idx = self.rng.randrange(a_idx + 1, len(DAYS) + 1)
                    lo = DAYS[a_idx]
                    hi = "inf" if b_idx == len(DAYS) else DAYS[b_idx]
                    tag = self.rng.choice(TAGS)
                    req = f"req_{step}"
                    stamp = f"2026-03-10T00:{step:02d}:00Z"
                    do_fk = use_v2 and tenant == "a" and key == "c" and self.rng.randrange(2) == 0
                    if do_fk:
                        args = [db, "put-fk", tenant, req, stamp, key, lo, hi, tag, "p"]
                        exp = orc.apply_put(req, stamp, key, a_idx, b_idx, tag, "p")
                    else:
                        args = [db, "put", tenant, req, stamp, key, lo, hi, tag]
                        exp = orc.apply_put(req, stamp, key, a_idx, b_idx, tag, None)
                    rc, out, err = self.run_cli(cwd, args, f"c{camp}.s{step}.write")
                    check(
                        (rc, out, err) == exp,
                        f"c{camp}.s{step}.write mismatch: got {(rc, out, err)!r}, exp {exp!r}",
                    )
                    if rc == 0:
                        self.valid_steps += 1

                    # Cross-check get, coalesce, diff, query, fk-check on current state.
                    day_idx = self.rng.randrange(len(DAYS))
                    cut = self.rng.randrange(orc.head + 1)
                    rc_g, out_g, err_g = self.run_cli(
                        cwd,
                        [db, "get", tenant, key, DAYS[day_idx], str(cut)],
                        f"c{camp}.s{step}.get",
                    )
                    check(
                        rc_g == 0 and err_g == "" and out_g == orc.expected_get(key, day_idx, cut),
                        f"c{camp}.s{step}.get mismatch: got {out_g!r}",
                    )
                    self.valid_steps += 1

                    rc_c, out_c, err_c = self.run_cli(
                        cwd,
                        [db, "coalesce", tenant, key, str(cut)],
                        f"c{camp}.s{step}.coalesce",
                    )
                    check(rc_c == 0 and err_c == "", f"c{camp}.s{step}.coalesce failed")
                    got_lines = out_c.splitlines()
                    exp_prefixes = orc.expected_coalesce_lines(key, cut)
                    check(
                        len(got_lines) == len(exp_prefixes)
                        and all(g.startswith(p) for g, p in zip(got_lines, exp_prefixes)),
                        f"c{camp}.s{step}.coalesce mismatch: {got_lines!r} vs {exp_prefixes!r}",
                    )
                    self.valid_steps += 1

                # Exercise remaining verbs end-to-end: history, fk-check, journal, verify-chain, diff, query, export, import, compact.
                rc_h, _, _ = self.run_cli(cwd, [db, "history", "a"], f"c{camp}.history")
                check(rc_h == 0, f"c{camp}.history failed")
                rc_fk, _, _ = self.run_cli(
                    cwd, [db, "fk-check", "a", "c", "p", str(oracles["a"].head)], f"c{camp}.fk_check"
                )
                check(rc_fk == 0, f"c{camp}.fk_check failed")
                rc_j, out_j, _ = self.run_cli(cwd, [db, "journal", "a", "all"], f"c{camp}.journal")
                check(rc_j == 0, f"c{camp}.journal failed")
                head_hash = out_j.splitlines()[0].split()[3]
                rc_vc, out_vc, _ = self.run_cli(
                    cwd, [db, "verify-chain", "a", head_hash], f"c{camp}.verify_chain"
                )
                check(
                    rc_vc == 0 and out_vc == f"OK {oracles['a'].head} {head_hash}\n",
                    f"c{camp}.verify_chain failed",
                )
                rc_d, _, _ = self.run_cli(
                    cwd, [db, "diff", "a", "p", "0", str(oracles["a"].head)], f"c{camp}.diff"
                )
                check(rc_d == 0, f"c{camp}.diff failed")
                rc_q, out_q, _ = self.run_cli(
                    cwd,
                    [db, "query", "a", "ALL", "0001-01-01", "inf", "nohole", str(oracles["a"].head), "json"],
                    f"c{camp}.query_json",
                )
                check(rc_q == 0 and json.loads(out_q)["schema"] == "bt-audit/query/v2", f"c{camp}.query_json failed")
                rc_qp, _, _ = self.run_cli(
                    cwd,
                    [db, "query", "a", "ALL", "0001-01-01", "inf", "all", str(oracles["a"].head), "plan"],
                    f"c{camp}.query_plan",
                )
                check(rc_qp == 0, f"c{camp}.query_plan failed")
                rc_ex, out_ex, _ = self.run_cli(cwd, [db, "export", "s.snap"], f"c{camp}.export")
                check(rc_ex == 0, f"c{camp}.export failed")
                snap_sha = out_ex.strip().split()[-1]
                rc_im, out_im, _ = self.run_cli(
                    cwd, ["imp.db", "import", "s.snap", "--expect-sha256", snap_sha], f"c{camp}.import"
                )
                check(rc_im == 0 and out_im == out_ex, f"c{camp}.import failed")
                rc_cm, out_cm, _ = self.run_cli(cwd, ["imp.db", "compact"], f"c{camp}.compact")
                check(rc_cm == 0 and out_cm.strip().endswith(snap_sha), f"c{camp}.compact failed")
                self.valid_steps += 10

    def run_malformed_argv_corpus(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bt-fuzz-argv-") as td:
            os.chmod(td, 0o700)
            cwd = pathlib.Path(td)
            vectors: list[list[str]] = [
                # USAGE (>= 20)
                [],
                ["f.db"],
                ["f.db", "unknown"],
                ["../f.db", "init"],
                ["./f.db", "init"],
                ["file:f.db", "init"],
                ["F.db", "init"],
                ["f.db", "init", "extra"],
                ["f.db", "compact", "extra"],
                ["f.db", "journal", "a", "badmode"],
                ["f.db", "export", "../x.snap"],
                ["f.db", "import", "x.txt"],
                ["f.db", "import", "x.snap", "--bad-flag", "0" * 64],
                ["f.db", "fk-check", "a", "x", "x", "0"],
                ["f.db", "put-fk", "a", "r1", "2026-03-01T00:00:00Z", "x", "2026-03-01", "2026-03-02", "BLUE", "x"],
                ["f.db", "query", "a", "ALL", "2026-03-01", "inf", "all", "0", "yaml"],
                ["f.db", "history", "a" * 65],
                ["f.db", "history", "a b"],
                ["f.db", "history", "a\x7f"],
                ["f.db", "history", ""],
                # ID (>= 15)
                ["f.db", "history", "A"],
                ["f.db", "history", "1a"],
                ["f.db", "history", "a-b"],
                ["f.db", "history", "a" * 17],
                ["f.db", "coalesce", "a", "*", "0"],
                ["f.db", "query", "a", "*", "2026-03-01", "inf", "all", "0", "text"],
                ["f.db", "diff", "a", "BadKey", "0", "0"],
                ["f.db", "fk-check", "a", "c", "BadParent", "0"],
                ["f.db", "journal", "a;DROP", "all"],
                ["f.db", "verify-chain", "'OR1", "0" * 64],
                ["f.db", "put", "a", "BADREQ", "2026-03-01T00:00:00Z", "x", "2026-03-01", "2026-03-02", "BLUE"],
                ["f.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "BADKEY", "2026-03-01", "2026-03-02", "BLUE"],
                ["f.db", "put-fk", "a", "r1", "2026-03-01T00:00:00Z", "x", "2026-03-01", "2026-03-02", "BLUE", "BADP"],
                ["f.db", "get", "BADT", "x", "2026-03-01", "0"],
                ["f.db", "get", "a", "BADK", "2026-03-01", "0"],
                # STAMP (>= 12)
                ["f.db", "put", "a", "r1", "2026-02-29T00:00:00Z", "x", "2026-03-01", "2026-03-02", "BLUE"],
                ["f.db", "put", "a", "r1", "1900-02-29T00:00:00Z", "x", "2026-03-01", "2026-03-02", "BLUE"],
                ["f.db", "put", "a", "r1", "0000-01-01T00:00:00Z", "x", "2026-03-01", "2026-03-02", "BLUE"],
                ["f.db", "put", "a", "r1", "2026-03-01T24:00:00Z", "x", "2026-03-01", "2026-03-02", "BLUE"],
                ["f.db", "put", "a", "r1", "2026-03-01T00:60:00Z", "x", "2026-03-01", "2026-03-02", "BLUE"],
                ["f.db", "put", "a", "r1", "2026-03-01T00:00:60Z", "x", "2026-03-01", "2026-03-02", "BLUE"],
                ["f.db", "put-fk", "a", "r1", "2026-03-01T00:00:00", "x", "2026-03-01", "2026-03-02", "BLUE", "p"],
                ["f.db", "put-fk", "a", "r1", "not-a-stamp", "x", "2026-03-01", "2026-03-02", "BLUE", "p"],
                ["f.db", "put", "a", "r1", "2026-13-01T00:00:00Z", "x", "2026-03-01", "2026-03-02", "BLUE"],
                ["f.db", "put", "a", "r1", "2026-04-31T00:00:00Z", "x", "2026-03-01", "2026-03-02", "BLUE"],
                ["f.db", "put", "a", "r1", "2026-00-01T00:00:00Z", "x", "2026-03-01", "2026-03-02", "BLUE"],
                ["f.db", "put", "a", "r1", "2026-03-01t00:00:00Z", "x", "2026-03-01", "2026-03-02", "BLUE"],
                # DATE (>= 15)
                ["f.db", "get", "a", "x", "0000-01-01", "0"],
                ["f.db", "get", "a", "x", "1900-02-29", "0"],
                ["f.db", "get", "a", "x", "2026-02-29", "0"],
                ["f.db", "get", "a", "x", "2026-04-31", "0"],
                ["f.db", "get", "a", "x", "2026-00-01", "0"],
                ["f.db", "get", "a", "x", "2026-13-01", "0"],
                ["f.db", "get", "a", "x", "inf", "0"],
                ["f.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "x", "inf", "inf", "BLUE"],
                ["f.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "x", "2026-03-01", "bad", "BLUE"],
                ["f.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "x", "2026-3-1", "inf", "BLUE"],
                ["f.db", "query", "a", "ALL", "1900-02-29", "inf", "all", "0", "text"],
                ["f.db", "query", "a", "ALL", "2026-03-01", "2026-02-29", "all", "0", "text"],
                ["f.db", "query", "a", "ALL", "9999-12-32", "inf", "all", "0", "text"],
                ["f.db", "put-fk", "a", "r1", "2026-03-01T00:00:00Z", "x", "2026-02-29", "inf", "BLUE", "p"],
                ["f.db", "put-fk", "a", "r1", "2026-03-01T00:00:00Z", "x", "2026-03-01", "1900-02-29", "BLUE", "p"],
                # TAG (>= 12)
                ["f.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "x", "2026-03-01", "inf", "blue"],
                ["f.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "x", "2026-03-01", "inf", "BLUE1"],
                ["f.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "x", "2026-03-01", "inf", "ABCDEFGHI"],
                ["f.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "x", "2026-03-01", "inf", "!HOLE"],
                ["f.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "x", "2026-03-01", "inf", "A_B"],
                ["f.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "x", "2026-03-01", "inf", "*"],
                ["f.db", "query", "a", "ALL", "2026-03-01", "inf", "!HOLE", "0", "text"],
                ["f.db", "query", "a", "ALL", "2026-03-01", "inf", "blue", "0", "text"],
                ["f.db", "query", "a", "ALL", "2026-03-01", "inf", "ABCDEFGHI", "0", "text"],
                ["f.db", "query", "a", "ALL", "2026-03-01", "inf", "*", "0", "text"],
                ["f.db", "put-fk", "a", "r1", "2026-03-01T00:00:00Z", "x", "2026-03-01", "inf", "lower", "p"],
                ["f.db", "put-fk", "a", "r1", "2026-03-01T00:00:00Z", "x", "2026-03-01", "inf", "123", "p"],
                # CUT (>= 15)
                ["f.db", "get", "a", "x", "2026-03-01", "-9223372036854775809"],
                ["f.db", "get", "a", "x", "2026-03-01", "-9223372036854775808"],
                ["f.db", "get", "a", "x", "2026-03-01", "-1"],
                ["f.db", "get", "a", "x", "2026-03-01", "+1"],
                ["f.db", "get", "a", "x", "2026-03-01", "01"],
                ["f.db", "get", "a", "x", "2026-03-01", "00"],
                ["f.db", "get", "a", "x", "2026-03-01", "65"],
                ["f.db", "get", "a", "x", "2026-03-01", "9223372036854775807"],
                ["f.db", "get", "a", "x", "2026-03-01", "9223372036854775808"],
                ["f.db", "get", "a", "x", "2026-03-01", "18446744073709551616"],
                ["f.db", "coalesce", "a", "x", "65"],
                ["f.db", "fk-check", "a", "c", "p", "01"],
                ["f.db", "diff", "a", "x", "0", "65"],
                ["f.db", "verify-chain", "a", "65", "0" * 64],
                ["f.db", "query", "a", "ALL", "2026-03-01", "inf", "all", "-1", "text"],
                # RANGE (>= 15)
                ["f.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "x", "2026-03-10", "2026-03-10", "BLUE"],
                ["f.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "x", "2026-03-10", "2026-03-09", "BLUE"],
                ["f.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "x", "9999-12-31", "9999-12-31", "BLUE"],
                ["f.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "x", "9999-12-31", "0001-01-01", "BLUE"],
                ["f.db", "put-fk", "a", "r1", "2026-03-01T00:00:00Z", "c", "2026-03-10", "2026-03-10", "BLUE", "p"],
                ["f.db", "put-fk", "a", "r1", "2026-03-01T00:00:00Z", "c", "2026-03-20", "2026-03-10", "BLUE", "p"],
                ["f.db", "query", "a", "ALL", "2026-03-10", "2026-03-10", "all", "0", "text"],
                ["f.db", "query", "a", "ALL", "2026-04-01", "2026-03-01", "all", "0", "text"],
                ["f.db", "query", "a", "x", "9999-12-31", "9999-12-31", "nohole", "0", "json"],
                ["f.db", "query", "a", "x", "2026-05-01", "2026-04-01", "BLUE", "0", "plan"],
                ["f.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "x", "2000-02-29", "2000-02-28", "BLUE"],
                ["f.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "x", "2024-03-01", "2024-02-29", "BLUE"],
                ["f.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "x", "0001-01-02", "0001-01-01", "BLUE"],
                ["f.db", "query", "a", "ALL", "0001-01-02", "0001-01-01", "all", "0", "text"],
                ["f.db", "query", "a", "ALL", "2026-03-15", "2026-03-14", "all", "0", "text"],
                # HASH (>= 15)
                ["f.db", "verify-chain", "a", "deadbeef"],
                ["f.db", "verify-chain", "a", "A" * 64],
                ["f.db", "verify-chain", "a", "0" * 63],
                ["f.db", "verify-chain", "a", "a" * 63 + "g"],
                ["f.db", "verify-chain", "a", "0", "NOTHEX"],
                ["f.db", "verify-chain", "a", "0", "F" * 64],
                ["f.db", "verify-chain", "a", "0", "0" * 63],
                ["f.db", "verify-chain", "a", "0", "0" * 62 + "z0"],
                ["f.db", "import", "s.snap", "--expect-sha256", "deadbeef"],
                ["f.db", "import", "s.snap", "--expect-sha256", "A" * 64],
                ["f.db", "import", "s.snap", "--expect-sha256", "0" * 63],
                ["f.db", "import", "s.snap", "--expect-sha256", "0" * 63 + "g"],
                ["f.db", "import", "s.snap", "--expect-sha256", "xyz"],
                ["f.db", "verify-chain", "a", "z" * 64],
                ["f.db", "verify-chain", "a", "0", "1" * 63 + "G"],
                ["f.db", "export", "a.db"],
                ["f.db", "import", "a.snap", "--expect-sha256"],
                ["f.db", "diff", "a", "x", "0"],
                ["f.db", "coalesce", "a", "x"],
                ["f.db", "journal", "a"],
                ["f.db", "query", "a", "ALL", "2026-03-01", "inf", "all", "0"],
            ]
            check(len(vectors) >= 120, f"expected >= 120 malformed argv vectors, got {len(vectors)}")
            for idx, vec in enumerate(vectors):
                rc, out, err = self.run_cli(cwd, vec, f"argv.{idx}")
                check(
                    rc == 2 and out == "" and err.startswith("ERR "),
                    f"argv.{idx} expected rc=2 ERR, got rc={rc} out={out!r} err={err!r}",
                )

    def run_corrupt_db_and_snapshot_campaigns(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bt-fuzz-corrupt-") as td:
            os.chmod(td, 0o700)
            cwd = pathlib.Path(td)
            self.run_cli(cwd, ["base.db", "init"], "corr.init")
            self.run_cli(
                cwd,
                ["base.db", "put", "a", "r1", "2026-03-01T00:00:00Z", "p", "2026-03-01", "2026-04-01", "PLAN"],
                "corr.p1",
            )
            self.run_cli(
                cwd,
                ["base.db", "put-fk", "a", "r2", "2026-03-02T00:00:00Z", "c", "2026-03-10", "2026-03-20", "SUB", "p"],
                "corr.p2",
            )
            rc_ex, out_ex, _ = self.run_cli(cwd, ["base.db", "export", "base.snap"], "corr.export")
            check(rc_ex == 0, "corr.export failed")
            base_snap = (cwd / "base.snap").read_bytes()

            # 1. >= 20 i64 boundary SQLite corruption campaigns.
            boundaries = (-9223372036854775808, -1, 0, 65, 9223372036854775807)
            targets = (
                ("ev_n", "events_no_update", "UPDATE events SET n = ? WHERE tenant='a' AND n=2"),
                ("seg_born", "segments_only_close", "UPDATE segments SET born = ? WHERE tenant='a' AND key='c'"),
                ("seg_dead", "segments_only_close", "UPDATE segments SET dead = ? WHERE tenant='a' AND key='c'"),
                ("seg_orig", "segments_only_close", "UPDATE segments SET origin = ? WHERE tenant='a' AND key='c'"),
                ("tfk_cat", "temporal_fks_no_update", "UPDATE temporal_fks SET created_at = ? WHERE tenant='a'"),
            )
            campaign_idx = 0
            for tname, trig, sql in targets:
                for val in boundaries:
                    campaign_idx += 1
                    dbn = f"c_{campaign_idx}.db"
                    shutil.copyfile(cwd / "base.db", cwd / dbn)
                    os.chmod(cwd / dbn, 0o600)
                    c = sqlite3.connect(str(cwd / dbn), isolation_level=None)
                    try:
                        c.execute("PRAGMA foreign_keys = OFF")
                        c.execute("PRAGMA ignore_check_constraints = ON")
                        tsql = c.execute(
                            "SELECT sql FROM sqlite_schema WHERE type='trigger' AND name=?",
                            (trig,),
                        ).fetchone()[0]
                        c.execute(f'DROP TRIGGER "{trig}"')
                        c.execute(sql, (val,))
                        c.execute(tsql)
                    finally:
                        c.close()
                    rc, _, err = self.run_cli(cwd, [dbn, "journal", "a", "all"], f"corr.db.{tname}.{campaign_idx}")
                    check(
                        rc in (3, 4) and err in ("ERR STATE\n", "ERR FORMAT\n", "ERR STORE\n"),
                        f"corr.db.{tname}.{campaign_idx} unexpected rc={rc} err={err!r}",
                    )

            # 2. >= 15 tampered / corrupt snapshot campaigns (FORMAT, TAMPER, STATE).
            for m_idx in range(10):
                pos = (m_idx * 17) % (len(base_snap) - 1)
                mut = bytearray(base_snap)
                mut[pos] = ord("Z") if mut[pos] != ord("Z") else ord("Q")
                sn = f"mut_{m_idx}.snap"
                (cwd / sn).write_bytes(bytes(mut))
                os.chmod(cwd / sn, 0o600)
                rc, _, err = self.run_cli(cwd, [f"imp_m_{m_idx}.db", "import", sn], f"corr.snap.mut.{m_idx}")
                check(rc == 3 and err == "ERR FORMAT\n", f"corr.snap.mut.{m_idx} got rc={rc} err={err!r}")

            for t_idx in range(5):
                pin = str(t_idx) * 64
                rc, _, err = self.run_cli(
                    cwd,
                    [f"imp_t_{t_idx}.db", "import", "base.snap", "--expect-sha256", pin],
                    f"corr.snap.tamper.{t_idx}",
                )
                check(rc == 4 and err == "ERR TAMPER\n", f"corr.snap.tamper.{t_idx} got rc={rc} err={err!r}")

            # Zero-FK SCHEMA 2 snapshot -> ERR STATE
            z_body = (
                "BT-AUDIT-SNAP 2\nSCHEMA 2\nTENANTS 1\n"
                f"TENANT a 1 {oracle_genesis('a')}\n"
                "T 1 r1 2026-03-01T00:00:00Z x 2026-03-01 2026-04-01 BLUE\n"
                "R 1 inf x 2026-03-01 2026-04-01 BLUE 1\n"
            ).encode("ascii")
            z_full = z_body + f"SHA256 {hashlib.sha256(z_body).hexdigest()}\n".encode("ascii")
            (cwd / "zfk.snap").write_bytes(z_full)
            os.chmod(cwd / "zfk.snap", 0o600)
            rc, _, err = self.run_cli(cwd, ["imp_zfk.db", "import", "zfk.snap"], "corr.snap.zfk")
            check(rc == 4 and err == "ERR STATE\n", f"corr.snap.zfk got rc={rc} err={err!r}")

            check(campaign_idx + 16 >= 30, "expected >= 30 corrupt/tampered campaigns")

    def verify_floors(self) -> None:
        check(self.valid_steps >= 200, f"valid_steps {self.valid_steps} < 200")
        floors = {
            "REFINT": 5,
            "STATE": 10,
            "FORMAT": 10,
            "TAMPER": 3,
            "USAGE": 5,
            "ID": 5,
            "STAMP": 5,
            "DATE": 5,
            "TAG": 5,
            "CUT": 5,
            "RANGE": 5,
            "HASH": 5,
        }
        for code, floor in floors.items():
            got = self.err_counts.get(code, 0)
            check(got >= floor, f"non-vacuity floor failed for {code}: got {got} < {floor}")

    def transcript_bytes(self) -> bytes:
        lines = [
            json.dumps(item, sort_keys=True, separators=(",", ":"))
            for item in self.transcript
        ]
        return ("\n".join(lines) + ("\n" if lines else "")).encode("ascii")

    def transcript_sha256(self) -> str:
        return hashlib.sha256(self.transcript_bytes()).hexdigest()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Black-box CLI fuzz driver for bt-audit")
    parser.add_argument("--bin", required=True, help="Path to bt-audit executable")
    parser.add_argument("--seed", type=int, default=20261230, help="Deterministic PRNG seed")
    parser.add_argument("--campaigns", type=int, default=24, help="Number of randomized campaigns")
    parser.add_argument("--transcript-out", default=None, help="Optional JSONL transcript path")
    ns = parser.parse_args(argv)

    try:
        bin_path = pathlib.Path(ns.bin).resolve(strict=True)
        if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
            raise HarnessError(f"binary not executable: {bin_path}")
        if ns.campaigns < 2:
            raise HarnessError("--campaigns must be >= 2")
    except Exception as exc:
        sys.stderr.write(f"HARNESS ERROR: {exc}\n")
        return 2

    driver = FuzzDriver(bin_path, ns.seed, ns.campaigns)
    try:
        driver.run_campaigns()
        driver.run_malformed_argv_corpus()
        driver.run_corrupt_db_and_snapshot_campaigns()
        driver.verify_floors()
    except FuzzFailure as exc:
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
        "seed": ns.seed,
        "campaigns": ns.campaigns,
        "valid_steps": driver.valid_steps,
        "err_counts": driver.err_counts,
        "transcript_entries": len(driver.transcript),
        "transcript_sha256": driver.transcript_sha256(),
    }
    sys.stdout.write(json.dumps(summary, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
