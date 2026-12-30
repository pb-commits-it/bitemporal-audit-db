#!/usr/bin/env python3
"""Independent black-box acceptance driver for bt-audit.

Standard library only; no product imports; no shell execution.
Exit codes:
  0 - complete selected-case agreement
  1 - assertion mismatch (stops at first discrepancy)
  2 - missing prerequisites or harness failure
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import pathlib
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
from typing import Any

MAX_STREAM_BYTES = 32 * 1024
ALLOWED_VERBS = frozenset({"init", "put", "get", "history"})
ALLOWED_FIXTURE_DBS = frozenset({"demo.db", "missing.db"})
APP_ID_V1 = 0x42544131


class AcceptanceFailure(Exception):
    """Raised on the first observed contract discrepancy."""


class HarnessError(Exception):
    """Raised when prerequisites or fixture inputs are invalid."""


def parse_day_ord(s: str) -> int:
    if len(s) != 10 or s[4] != "-" or s[7] != "-":
        raise HarnessError(f"invalid date in fixture: {s!r}")
    y = int(s[0:4])
    m = int(s[5:7])
    d = int(s[8:10])
    return datetime.date(y, m, d).toordinal()


def parse_hi_ord(s: str) -> int | None:
    if s == "inf":
        return None
    return parse_day_ord(s)


def build_grid_days(grid: dict[str, Any]) -> list[tuple[str, int]]:
    start_s, end_s = grid["dailyInclusive"]
    start_o = parse_day_ord(start_s)
    end_o = parse_day_ord(end_s)
    days: list[tuple[str, int]] = []
    for o in range(start_o, end_o + 1):
        d = datetime.date.fromordinal(o)
        days.append((f"{d.year:04d}-{d.month:02d}-{d.day:02d}", o))
    for extra in grid.get("also", []):
        days.append((extra, parse_day_ord(extra)))
    return days


def split_fixture_cmd(cmd: str) -> list[str]:
    if not isinstance(cmd, str) or not cmd or "  " in cmd or cmd != cmd.strip():
        raise HarnessError(f"malformed fixture cmd: {cmd!r}")
    tokens = cmd.split(" ")
    if len(tokens) < 3 or tokens[0] != "bt-audit":
        raise HarnessError(f"unexpected executable/arity in fixture cmd: {cmd!r}")
    if tokens[1] not in ALLOWED_FIXTURE_DBS:
        raise HarnessError(f"disallowed DB basename in fixture cmd: {tokens[1]!r}")
    if tokens[2] not in ALLOWED_VERBS:
        raise HarnessError(f"disallowed verb in fixture cmd: {tokens[2]!r}")
    return tokens[1:]


def oracle_cell(
    tenant_log: list[dict[str, Any]], key: str, day_ord: int, cut: int
) -> str:
    """Independent replay oracle: last covering assertion among first `cut` puts."""
    cell = "ABSENT"
    for ordinal, ev in enumerate(tenant_log[:cut], start=1):
        if ev["key"] != key:
            continue
        if ev["lo_ord"] <= day_ord and (
            ev["hi_ord"] is None or day_ord < ev["hi_ord"]
        ):
            if ev["tag"] == "HOLE":
                cell = f"HOLE {ordinal}"
            else:
                cell = f"VALUE {ev['tag']} {ordinal}"
    return cell


class Driver:
    def __init__(self, bin_path: pathlib.Path, fixture: dict[str, Any]) -> None:
        self.bin_path = bin_path
        self.fixture = fixture
        self.transcript: list[str] = []
        self.counts: dict[str, int] = {}

    def bump(self, name: str, delta: int = 1) -> None:
        self.counts[name] = self.counts.get(name, 0) + delta

    def run_cli(
        self,
        cwd: pathlib.Path,
        args: list[str],
        label: str,
        *,
        umask_override: int | None = None,
    ) -> tuple[int, str, str]:
        argv = [str(self.bin_path), *args]
        old_umask: int | None = None
        try:
            if umask_override is not None:
                old_umask = os.umask(umask_override)
            proc = subprocess.run(
                argv,
                cwd=str(cwd),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                shell=False,
                check=False,
            )
        finally:
            if old_umask is not None:
                os.umask(old_umask)

        if len(proc.stdout) > MAX_STREAM_BYTES:
            raise AcceptanceFailure(
                f"{label}: stdout exceeded {MAX_STREAM_BYTES} bytes ({len(proc.stdout)}) for args={args!r}"
            )
        if len(proc.stderr) > MAX_STREAM_BYTES:
            raise AcceptanceFailure(
                f"{label}: stderr exceeded {MAX_STREAM_BYTES} bytes ({len(proc.stderr)}) for args={args!r}"
            )
        try:
            out = proc.stdout.decode("ascii")
            err = proc.stderr.decode("ascii")
        except UnicodeDecodeError as exc:
            raise AcceptanceFailure(
                f"{label}: non-ASCII output for args={args!r}: {exc}"
            ) from exc

        self.transcript.append(
            json.dumps([label, args, proc.returncode, out, err], separators=(",", ":"))
        )
        return proc.returncode, out, err

    def expect_cli(
        self,
        cwd: pathlib.Path,
        args: list[str],
        label: str,
        *,
        exp_rc: int,
        exp_out: str = "",
        exp_err: str = "",
        umask_override: int | None = None,
    ) -> tuple[int, str, str]:
        rc, out, err = self.run_cli(cwd, args, label, umask_override=umask_override)
        if rc != exp_rc or out != exp_out or err != exp_err:
            raise AcceptanceFailure(
                f"{label} mismatch\n"
                f"  argv:     {['bt-audit', *args]!r}\n"
                f"  expected: rc={exp_rc} out={exp_out!r} err={exp_err!r}\n"
                f"  actual:   rc={rc} out={out!r} err={err!r}"
            )
        return rc, out, err

    def transcript_bytes(self) -> bytes:
        return ("\n".join(self.transcript) + "\n").encode("utf-8")

    def transcript_sha256(self) -> str:
        return hashlib.sha256(self.transcript_bytes()).hexdigest()

    # ------------------------------------------------------------------
    # History structural parser & validator
    # ------------------------------------------------------------------
    def verify_history_structure(
        self,
        label: str,
        tenant: str,
        expected_head: int,
        tenant_log: list[dict[str, Any]],
        out: str,
        prev_state: dict[str, Any] | None,
    ) -> dict[str, Any]:
        if len(out.encode("ascii")) > MAX_STREAM_BYTES:
            raise AcceptanceFailure(f"{label}: history exceeds 32 KiB")
        if not out.endswith("\n"):
            raise AcceptanceFailure(f"{label}: history missing trailing LF: {out!r}")
        lines = out.split("\n")[:-1]
        if len(lines) > 257:
            raise AcceptanceFailure(f"{label}: history line count {len(lines)} > 257")
        for idx, line in enumerate(lines):
            if len(line) + 1 > 96:
                raise AcceptanceFailure(
                    f"{label}: history line {idx} exceeds 96 bytes: {line!r}"
                )

        if not lines or lines[0] != f"H {tenant} {expected_head}":
            raise AcceptanceFailure(
                f"{label}: bad header line {lines[0] if lines else None!r}, expected 'H {tenant} {expected_head}'"
            )

        t_rows: list[dict[str, Any]] = []
        r_rows: list[dict[str, Any]] = []
        current_n = 0
        last_r_sort_key: tuple[str, str] | None = None
        births_per_n: dict[int, int] = {}

        for line in lines[1:]:
            parts = line.split(" ")
            if parts[0] == "T":
                if len(parts) != 8:
                    raise AcceptanceFailure(f"{label}: malformed T line: {line!r}")
                n = int(parts[1])
                if n != current_n + 1:
                    raise AcceptanceFailure(
                        f"{label}: non-contiguous T ordinal {n}, expected {current_n + 1}"
                    )
                current_n = n
                last_r_sort_key = None
                births_per_n[n] = 0
                t_rows.append(
                    {
                        "n": n,
                        "request": parts[2],
                        "stamp": parts[3],
                        "key": parts[4],
                        "lo": parts[5],
                        "hi": parts[6],
                        "tag": parts[7],
                        "lo_ord": parse_day_ord(parts[5]),
                        "hi_ord": parse_hi_ord(parts[6]),
                        "raw": line,
                    }
                )
            elif parts[0] == "R":
                if len(parts) != 8 or current_n == 0:
                    raise AcceptanceFailure(f"{label}: malformed R line: {line!r}")
                born = int(parts[1])
                dead = None if parts[2] == "inf" else int(parts[2])
                key = parts[3]
                lo = parts[4]
                hi = parts[5]
                tag = parts[6]
                origin = int(parts[7])
                if born != current_n:
                    raise AcceptanceFailure(
                        f"{label}: R born={born} under T {current_n}: {line!r}"
                    )
                sort_key = (key, lo)
                if last_r_sort_key is not None and not (last_r_sort_key < sort_key):
                    raise AcceptanceFailure(
                        f"{label}: R rows out of (key, lo) order under T {current_n}: {last_r_sort_key} vs {sort_key}"
                    )
                last_r_sort_key = sort_key
                births_per_n[born] += 1
                lo_ord = parse_day_ord(lo)
                hi_ord = parse_hi_ord(hi)
                if hi_ord is not None and not (lo_ord < hi_ord):
                    raise AcceptanceFailure(f"{label}: empty/inverted R bounds: {line!r}")
                if not (1 <= origin <= born <= expected_head):
                    raise AcceptanceFailure(f"{label}: invalid origin/born: {line!r}")
                if dead is not None and not (born < dead <= expected_head):
                    raise AcceptanceFailure(f"{label}: invalid dead: {line!r}")
                r_rows.append(
                    {
                        "born": born,
                        "dead": dead,
                        "key": key,
                        "lo": lo,
                        "hi": hi,
                        "lo_ord": lo_ord,
                        "hi_ord": hi_ord,
                        "tag": tag,
                        "origin": origin,
                        "raw": line,
                    }
                )
            else:
                raise AcceptanceFailure(f"{label}: unexpected history line: {line!r}")

        if len(t_rows) != expected_head or len(t_rows) != len(tenant_log):
            raise AcceptanceFailure(
                f"{label}: T count {len(t_rows)} != expected {expected_head} / log {len(tenant_log)}"
            )

        # Verify T rows match independent accepted log exactly
        for idx, (tr, ev) in enumerate(zip(t_rows, tenant_log), start=1):
            if (
                tr["request"] != ev["request"]
                or tr["stamp"] != ev["stamp"]
                or tr["key"] != ev["key"]
                or tr["lo"] != ev["lo"]
                or tr["hi"] != ev["hi"]
                or tr["tag"] != ev["tag"]
            ):
                raise AcceptanceFailure(
                    f"{label}: T {idx} diverged from accepted log: {tr!r} vs {ev!r}"
                )
            if not (1 <= births_per_n[idx] <= 3):
                raise AcceptanceFailure(
                    f"{label}: T {idx} has {births_per_n[idx]} births (expected 1..=3)"
                )

        # Verify every R's origin & born source consistency
        for r in r_rows:
            orig_t = t_rows[r["origin"] - 1]
            born_t = t_rows[r["born"] - 1]
            if r["key"] != orig_t["key"] or r["key"] != born_t["key"]:
                raise AcceptanceFailure(f"{label}: R key mismatch with source T: {r!r}")
            if r["tag"] != orig_t["tag"]:
                raise AcceptanceFailure(f"{label}: R tag mismatch with origin T: {r!r}")
            if r["lo_ord"] < orig_t["lo_ord"]:
                raise AcceptanceFailure(
                    f"{label}: R lo outside origin T bounds: {r!r} vs {orig_t!r}"
                )
            if orig_t["hi_ord"] is not None:
                if r["hi_ord"] is None or r["hi_ord"] > orig_t["hi_ord"]:
                    raise AcceptanceFailure(
                        f"{label}: R hi outside origin T bounds: {r!r} vs {orig_t!r}"
                    )

        # Verify immutability vs previous step (T prefix identical; earlier R unchanged except inf -> new cut)
        if prev_state is not None:
            prev_t = prev_state["t_rows"]
            prev_r = prev_state["r_rows"]
            if len(t_rows) < len(prev_t):
                raise AcceptanceFailure(f"{label}: T shrank from {len(prev_t)} to {len(t_rows)}")
            for pt, ct in zip(prev_t, t_rows):
                if pt["raw"] != ct["raw"]:
                    raise AcceptanceFailure(
                        f"{label}: T prefix mutated: {pt['raw']!r} -> {ct['raw']!r}"
                    )
            if len(r_rows) < len(prev_r):
                raise AcceptanceFailure(f"{label}: R shrank from {len(prev_r)} to {len(r_rows)}")
            for pr, cr in zip(prev_r, r_rows):
                same_static = (
                    pr["born"] == cr["born"]
                    and pr["key"] == cr["key"]
                    and pr["lo"] == cr["lo"]
                    and pr["hi"] == cr["hi"]
                    and pr["tag"] == cr["tag"]
                    and pr["origin"] == cr["origin"]
                )
                if not same_static:
                    raise AcceptanceFailure(
                        f"{label}: earlier R mutated non-dead field: {pr['raw']!r} -> {cr['raw']!r}"
                    )
                if pr["dead"] != cr["dead"]:
                    if not (
                        pr["dead"] is None
                        and cr["dead"] == expected_head
                        and expected_head > len(prev_t)
                    ):
                        raise AcceptanceFailure(
                            f"{label}: illegal dead transition: {pr['raw']!r} -> {cr['raw']!r}"
                        )

        # Pairwise 2D non-overlap check per key
        by_key: dict[str, list[dict[str, Any]]] = {}
        for r in r_rows:
            by_key.setdefault(r["key"], []).append(r)
        for key, segs in by_key.items():
            for i in range(len(segs)):
                a = segs[i]
                for j in range(i + 1, len(segs)):
                    b = segs[j]
                    valid_ov = (
                        (b["hi_ord"] is None or a["lo_ord"] < b["hi_ord"])
                        and (a["hi_ord"] is None or b["lo_ord"] < a["hi_ord"])
                    )
                    tx_ov = (
                        (b["dead"] is None or a["born"] < b["dead"])
                        and (a["dead"] is None or b["born"] < a["dead"])
                    )
                    if valid_ov and tx_ov:
                        raise AcceptanceFailure(
                            f"{label}: 2D overlap on key {key!r}: {a['raw']!r} vs {b['raw']!r}"
                        )

        return {"t_rows": t_rows, "r_rows": r_rows}

    @staticmethod
    def visible_r_at(
        r_rows: list[dict[str, Any]], key: str, day_ord: int, cut: int
    ) -> list[dict[str, Any]]:
        vis = []
        for r in r_rows:
            if r["key"] != key:
                continue
            if r["lo_ord"] <= day_ord and (r["hi_ord"] is None or day_ord < r["hi_ord"]):
                if r["born"] <= cut and (r["dead"] is None or cut < r["dead"]):
                    vis.append(r)
        return vis

    # ------------------------------------------------------------------
    # Case: witness
    # ------------------------------------------------------------------
    def run_witness(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bt-audit-witness-") as td:
            os.chmod(td, 0o700)
            cwd = pathlib.Path(td)
            a3_expected = "\n".join(self.fixture["histories"]["a3"]) + "\n"
            cmds = [
                (["demo.db", "init"], 0, "OK\n", ""),
                (
                    [
                        "demo.db",
                        "put",
                        "a",
                        "r1",
                        "2026-03-10T09:00:00Z",
                        "x",
                        "2026-03-10",
                        "2026-04-01",
                        "BLUE",
                    ],
                    0,
                    "OK 1\n",
                    "",
                ),
                (
                    [
                        "demo.db",
                        "put",
                        "a",
                        "r2",
                        "2026-03-20T12:00:00Z",
                        "x",
                        "2026-04-01",
                        "inf",
                        "GREEN",
                    ],
                    0,
                    "OK 2\n",
                    "",
                ),
                (["demo.db", "get", "a", "x", "2026-03-15", "2"], 0, "VALUE BLUE 1\n", ""),
                (
                    [
                        "demo.db",
                        "put",
                        "a",
                        "r3",
                        "2026-03-28T09:00:00Z",
                        "x",
                        "2026-03-14",
                        "2026-03-18",
                        "RED",
                    ],
                    0,
                    "OK 3\n",
                    "",
                ),
                (["demo.db", "get", "a", "x", "2026-03-15", "2"], 0, "VALUE BLUE 1\n", ""),
                (["demo.db", "get", "a", "x", "2026-03-15", "3"], 0, "VALUE RED 3\n", ""),
                (["demo.db", "history", "a"], 0, a3_expected, ""),
            ]
            for idx, (args, rc, out, err) in enumerate(cmds, start=1):
                self.expect_cli(
                    cwd, args, f"witness.cmd{idx}", exp_rc=rc, exp_out=out, exp_err=err
                )
                self.bump("witness_commands")

    # ------------------------------------------------------------------
    # Case: core fixture walkthrough + oracle + finalProbes + rejectAfterFinal
    # ------------------------------------------------------------------
    def run_fixture_suite(self, demo_dir: pathlib.Path) -> dict[str, list[dict[str, Any]]]:
        fx = self.fixture
        grid_days = build_grid_days(fx["grid"])
        grid_keys: list[str] = list(fx["grid"]["keys"])
        hist_cmds = {
            t: split_fixture_cmd(fx["historyCommands"][t]) for t in ("a", "b", "c")
        }

        accepted_log: dict[str, list[dict[str, Any]]] = {"a": [], "b": [], "c": []}
        prev_heads = [0, 0]
        prev_hist_state: dict[str, dict[str, Any] | None] = {
            "a": None,
            "b": None,
            "c": None,
        }
        saved_answers: dict[tuple[str, str, str, int], str] = {}
        final_grid_answers: dict[tuple[str, str, str, int], str] = {}

        for step_idx, step in enumerate(fx["steps"], start=1):
            args = split_fixture_cmd(step["cmd"])
            fault = step.get("fault")
            db_file = demo_dir / "demo.db"

            if fault == "abort_t5":
                conn = sqlite3.connect(str(db_file), isolation_level=None)
                try:
                    conn.execute(
                        "CREATE TRIGGER fault_abort_t5 "
                        "AFTER INSERT ON segments "
                        "WHEN NEW.tenant = 'a' AND NEW.born = 5 AND NEW.tag = 'HOLE' "
                        "BEGIN SELECT RAISE(ABORT, 'injected abort_t5'); END;"
                    )
                finally:
                    conn.close()

            exp_rc = int(step["rc"])
            exp_out = (step["out"] + "\n") if "out" in step else ""
            exp_err = (step["err"] + "\n") if "err" in step else ""
            self.expect_cli(
                demo_dir,
                args,
                f"fixture.step{step_idx}",
                exp_rc=exp_rc,
                exp_out=exp_out,
                exp_err=exp_err,
            )
            self.bump("fixture_steps")

            if fault == "abort_t5":
                # Verify cut 5 returns ERR FUTURE immediately after aborted T5
                self.expect_cli(
                    demo_dir,
                    ["demo.db", "get", "a", "x", "2026-03-17", "5"],
                    f"fixture.step{step_idx}.post_abort_future",
                    exp_rc=3,
                    exp_err="ERR FUTURE\n",
                )
                self.bump("fault_abort_checks")
                conn = sqlite3.connect(str(db_file), isolation_level=None)
                try:
                    conn.execute("DROP TRIGGER fault_abort_t5;")
                finally:
                    conn.close()

            # Independently update accepted log ONLY from fixture command inputs + expected head increments
            new_heads = step["heads"]
            if new_heads != prev_heads:
                da = new_heads[0] - prev_heads[0]
                db_inc = new_heads[1] - prev_heads[1]
                if not ((da == 1 and db_inc == 0) or (da == 0 and db_inc == 1)):
                    raise HarnessError(
                        f"unexpected head jump at step {step_idx}: {prev_heads} -> {new_heads}"
                    )
                if args[1] != "put" or len(args) != 9:
                    raise HarnessError(f"head increment on non-put step {step_idx}")
                inc_tenant = "a" if da == 1 else "b"
                if args[2] != inc_tenant:
                    raise HarnessError(
                        f"head increment tenant {inc_tenant} != cmd tenant {args[2]}"
                    )
                accepted_log[inc_tenant].append(
                    {
                        "request": args[3],
                        "stamp": args[4],
                        "key": args[5],
                        "lo": args[6],
                        "hi": args[7],
                        "lo_ord": parse_day_ord(args[6]),
                        "hi_ord": parse_hi_ord(args[7]),
                        "tag": args[8],
                    }
                )
                prev_heads = list(new_heads)

            heads_map = {"a": new_heads[0], "b": new_heads[1], "c": 0}
            cur_r_rows: dict[str, list[dict[str, Any]]] = {}

            # Check all 3 histories after every step
            for t in ("a", "b", "c"):
                hkey = f"{t}{heads_map[t]}"
                exp_hist = "\n".join(fx["histories"][hkey]) + "\n"
                _, hout, _ = self.expect_cli(
                    demo_dir,
                    hist_cmds[t],
                    f"fixture.step{step_idx}.history.{t}",
                    exp_rc=0,
                    exp_out=exp_hist,
                )
                self.bump("step_history_checks")
                st = self.verify_history_structure(
                    f"fixture.step{step_idx}.history_struct.{t}",
                    t,
                    heads_map[t],
                    accepted_log[t],
                    hout,
                    prev_hist_state[t],
                )
                prev_hist_state[t] = st
                cur_r_rows[t] = st["r_rows"]

            # Query full grid for 0..=head(tenant) after every step
            for t in ("a", "b", "c"):
                for cut in range(0, heads_map[t] + 1):
                    for key in grid_keys:
                        for day_s, day_ord in grid_days:
                            exp_cell = oracle_cell(accepted_log[t], key, day_ord, cut)
                            _, gout, _ = self.expect_cli(
                                demo_dir,
                                ["demo.db", "get", t, key, day_s, str(cut)],
                                f"fixture.step{step_idx}.grid.{t}.{key}.{day_s}.{cut}",
                                exp_rc=0,
                                exp_out=exp_cell + "\n",
                            )
                            self.bump("step_grid_checks")
                            actual_cell = gout[:-1]
                            tup = (t, key, day_s, cut)
                            if tup in saved_answers and saved_answers[tup] != actual_cell:
                                raise AcceptanceFailure(
                                    f"step {step_idx}: past answer drifted for {tup}: "
                                    f"{saved_answers[tup]!r} -> {actual_cell!r}"
                                )
                            saved_answers[tup] = actual_cell
                            if step_idx == len(fx["steps"]):
                                final_grid_answers[tup] = actual_cell

                            # Cross-check visible R count from history
                            vis = self.visible_r_at(cur_r_rows[t], key, day_ord, cut)
                            if actual_cell == "ABSENT":
                                if len(vis) != 0:
                                    raise AcceptanceFailure(
                                        f"step {step_idx}: ABSENT but {len(vis)} visible R for {tup}"
                                    )
                            else:
                                if len(vis) != 1:
                                    raise AcceptanceFailure(
                                        f"step {step_idx}: expected 1 visible R, got {len(vis)} for {tup}"
                                    )
                                vr = vis[0]
                                r_rendered = (
                                    f"HOLE {vr['origin']}"
                                    if vr["tag"] == "HOLE"
                                    else f"VALUE {vr['tag']} {vr['origin']}"
                                )
                                if r_rendered != actual_cell:
                                    raise AcceptanceFailure(
                                        f"step {step_idx}: history R {r_rendered!r} != get {actual_cell!r} for {tup}"
                                    )

        # Cross-check final grid summary counts against fixtures["grid"]
        if len(final_grid_answers) != fx["grid"]["finalCells"]:
            raise AcceptanceFailure(
                f"final grid cell count {len(final_grid_answers)} != {fx['grid']['finalCells']}"
            )
        ax_cols: list[str] = fx["grid"]["aXColumns"]
        for cut, exp_row in enumerate(fx["grid"]["aXCountsByCut"]):
            obs_row = [0] * len(ax_cols)
            for day_s, _ in grid_days:
                ans = final_grid_answers[("a", "x", day_s, cut)]
                if ans not in ax_cols:
                    raise AcceptanceFailure(f"unexpected a/x cell value: {ans!r}")
                obs_row[ax_cols.index(ans)] += 1
            if obs_row != exp_row:
                raise AcceptanceFailure(
                    f"aXCountsByCut mismatch at cut {cut}: expected {exp_row}, got {obs_row}"
                )

        other_non_absent: dict[tuple[str, str, int, str], int] = {}
        for (t, key, _day_s, cut), ans in final_grid_answers.items():
            if t == "a" and key == "x":
                continue
            if ans != "ABSENT":
                k = (t, key, cut, ans)
                other_non_absent[k] = other_non_absent.get(k, 0) + 1
        exp_other = {
            (e["tenant"], e["key"], e["cut"], e["out"]): e["count"]
            for e in fx["grid"]["otherNonAbsentCounts"]
        }
        if other_non_absent != exp_other:
            raise AcceptanceFailure(
                f"otherNonAbsentCounts mismatch: expected {exp_other}, got {other_non_absent}"
            )

        n_values = sum(1 for v in final_grid_answers.values() if v.startswith("VALUE "))
        n_holes = sum(1 for v in final_grid_answers.values() if v.startswith("HOLE "))
        n_absent = sum(1 for v in final_grid_answers.values() if v == "ABSENT")
        if (n_values, n_holes, n_absent) != (230, 36, 670):
            raise AcceptanceFailure(
                f"final breakdown mismatch: got ({n_values}, {n_holes}, {n_absent}), expected (230, 36, 670)"
            )
        self.counts["final_grid_cells"] = len(final_grid_answers)
        self.counts["final_grid_values"] = n_values
        self.counts["final_grid_holes"] = n_holes
        self.counts["final_grid_absent"] = n_absent

        def assert_final_histories(tag: str) -> None:
            for t, hkey in (("a", "a7"), ("b", "b2"), ("c", "c0")):
                exp_hist = "\n".join(fx["histories"][hkey]) + "\n"
                self.expect_cli(
                    demo_dir,
                    hist_cmds[t],
                    f"{tag}.history.{t}",
                    exp_rc=0,
                    exp_out=exp_hist,
                )
                self.bump("post_final_history_checks")

        # Run finalProbes
        for idx, probe in enumerate(fx["finalProbes"], start=1):
            args = split_fixture_cmd(probe["cmd"])
            self.expect_cli(
                demo_dir,
                args,
                f"finalProbes.{idx}",
                exp_rc=int(probe["rc"]),
                exp_out=(probe["out"] + "\n") if "out" in probe else "",
                exp_err=(probe["err"] + "\n") if "err" in probe else "",
            )
            self.bump("final_probes")
            assert_final_histories(f"finalProbes.{idx}")

        # Run rejectAfterFinal
        for idx, rej in enumerate(fx["rejectAfterFinal"], start=1):
            args = split_fixture_cmd(rej["cmd"])
            self.expect_cli(
                demo_dir,
                args,
                f"rejectAfterFinal.{idx}",
                exp_rc=int(rej["rc"]),
                exp_out=(rej["out"] + "\n") if "out" in rej else "",
                exp_err=(rej["err"] + "\n") if "err" in rej else "",
            )
            self.bump("reject_after_final")
            if (demo_dir / "missing.db").exists() or (demo_dir / "missing.db").is_symlink():
                raise AcceptanceFailure("missing.db was created during rejectAfterFinal")
            assert_final_histories(f"rejectAfterFinal.{idx}")

        # Separate empty SQLite database without v1 marker -> ERR FORMAT / 3
        with tempfile.TemporaryDirectory(prefix="bt-audit-wrong-") as td:
            os.chmod(td, 0o700)
            wdir = pathlib.Path(td)
            wdb = wdir / "wrong.db"
            conn = sqlite3.connect(str(wdb))
            conn.execute("CREATE TABLE other(id INT)")
            conn.commit()
            conn.close()
            before_bytes = wdb.read_bytes()
            self.expect_cli(
                wdir,
                ["wrong.db", "history", "a"],
                "wrong_db.history",
                exp_rc=3,
                exp_err="ERR FORMAT\n",
            )
            self.expect_cli(
                wdir,
                ["wrong.db", "get", "a", "x", "2026-03-15", "0"],
                "wrong_db.get",
                exp_rc=3,
                exp_err="ERR FORMAT\n",
            )
            self.expect_cli(
                wdir,
                [
                    "wrong.db",
                    "put",
                    "a",
                    "r1",
                    "2026-03-10T09:00:00Z",
                    "x",
                    "2026-03-10",
                    "2026-04-01",
                    "BLUE",
                ],
                "wrong_db.put",
                exp_rc=3,
                exp_err="ERR FORMAT\n",
            )
            if wdb.read_bytes() != before_bytes:
                raise AcceptanceFailure("wrong.db was modified by rejected put")
            self.bump("wrong_db_checks", 3)

        return accepted_log

    # ------------------------------------------------------------------
    # Contention and bounds (cap.db)
    # ------------------------------------------------------------------
    def run_contention_and_bounds(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bt-audit-cap-") as td:
            os.chmod(td, 0o700)
            cwd = pathlib.Path(td)
            self.expect_cli(cwd, ["cap.db", "init"], "cap.init", exp_rc=0, exp_out="OK\n")

            # Hold IMMEDIATE writer lock in second connection
            lock_conn = sqlite3.connect(str(cwd / "cap.db"), isolation_level=None)
            try:
                lock_conn.execute("BEGIN IMMEDIATE")
                self.expect_cli(
                    cwd,
                    [
                        "cap.db",
                        "put",
                        "a",
                        "p1",
                        "2024-02-29T00:00:00Z",
                        "x",
                        "2024-02-29",
                        "inf",
                        "BLUE",
                    ],
                    "cap.busy",
                    exp_rc=4,
                    exp_err="ERR BUSY\n",
                )
            finally:
                lock_conn.execute("ROLLBACK")
                lock_conn.close()

            self.expect_cli(
                cwd, ["cap.db", "history", "a"], "cap.post_busy_hist", exp_rc=0, exp_out="H a 0\n"
            )
            self.bump("contention_bounds_checks", 3)

            # p1..p64
            for i in range(1, 65):
                self.expect_cli(
                    cwd,
                    [
                        "cap.db",
                        "put",
                        "a",
                        f"p{i}",
                        "2024-02-29T00:00:00Z",
                        "x",
                        "2024-02-29",
                        "inf",
                        "BLUE",
                    ],
                    f"cap.p{i}",
                    exp_rc=0,
                    exp_out=f"OK {i}\n",
                )
                self.bump("contention_bounds_checks")

            # Verify exactly one live row, origin 64
            rc, hout, herr = self.run_cli(cwd, ["cap.db", "history", "a"], "cap.hist_64")
            if rc != 0 or herr != "" or not hout.startswith("H a 64\n"):
                raise AcceptanceFailure(
                    f"cap.hist_64 failed: rc={rc} err={herr!r} out={hout[:40]!r}"
                )
            r_lines = [ln for ln in hout.splitlines() if ln.startswith("R ")]
            live_r = [ln for ln in r_lines if ln.split(" ")[2] == "inf"]
            if len(live_r) != 1 or live_r[0] != "R 64 inf x 2024-02-29 inf BLUE 64":
                raise AcceptanceFailure(
                    f"cap.hist_64 expected single live row origin 64, got {live_r!r}"
                )
            self.bump("contention_bounds_checks")

            # p65 -> LIMIT
            self.expect_cli(
                cwd,
                [
                    "cap.db",
                    "put",
                    "a",
                    "p65",
                    "2024-02-29T00:00:00Z",
                    "x",
                    "2024-02-29",
                    "inf",
                    "BLUE",
                ],
                "cap.p65_limit",
                exp_rc=3,
                exp_err="ERR LIMIT\n",
            )
            # p1 identical retry at full -> REPLAY 1
            self.expect_cli(
                cwd,
                [
                    "cap.db",
                    "put",
                    "a",
                    "p1",
                    "2024-02-29T00:00:00Z",
                    "x",
                    "2024-02-29",
                    "inf",
                    "BLUE",
                ],
                "cap.p1_replay_full",
                exp_rc=0,
                exp_out="REPLAY 1\n",
            )
            # p1 conflict at full -> REUSE (beats LIMIT)
            self.expect_cli(
                cwd,
                [
                    "cap.db",
                    "put",
                    "a",
                    "p1",
                    "2024-02-29T00:00:00Z",
                    "x",
                    "2024-02-29",
                    "inf",
                    "RED",
                ],
                "cap.p1_reuse_full",
                exp_rc=3,
                exp_err="ERR REUSE\n",
            )
            # Confirm head still 64
            rc2, hout2, herr2 = self.run_cli(cwd, ["cap.db", "history", "a"], "cap.hist_64_unchanged")
            if rc2 != 0 or herr2 != "" or hout2 != hout:
                raise AcceptanceFailure("cap.db tenant a changed after limit/replay/reuse")
            self.bump("contention_bounds_checks", 4)

            # Tenants b..h -> OK 1 each
            for t in ("b", "c", "d", "e", "f", "g", "h"):
                self.expect_cli(
                    cwd,
                    [
                        "cap.db",
                        "put",
                        t,
                        "p1",
                        "2024-02-29T00:00:00Z",
                        "x",
                        "2024-02-29",
                        "inf",
                        "BLUE",
                    ],
                    f"cap.tenant_{t}",
                    exp_rc=0,
                    exp_out="OK 1\n",
                )
                self.bump("contention_bounds_checks")

            # 9th tenant i -> LIMIT
            self.expect_cli(
                cwd,
                [
                    "cap.db",
                    "put",
                    "i",
                    "p1",
                    "2024-02-29T00:00:00Z",
                    "x",
                    "2024-02-29",
                    "inf",
                    "BLUE",
                ],
                "cap.tenant_i_limit",
                exp_rc=3,
                exp_err="ERR LIMIT\n",
            )
            self.expect_cli(
                cwd, ["cap.db", "history", "i"], "cap.tenant_i_hist", exp_rc=0, exp_out="H i 0\n"
            )
            self.bump("contention_bounds_checks", 2)

    # ------------------------------------------------------------------
    # Supplemental gap-spanning corrections on a fresh copy
    # ------------------------------------------------------------------
    def run_f1_gap_spanning(
        self, src_demo_db: pathlib.Path, base_log: dict[str, list[dict[str, Any]]]
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="bt-audit-f1-") as td:
            os.chmod(td, 0o700)
            cwd = pathlib.Path(td)
            dst_db = cwd / "demo.db"
            shutil.copyfile(src_demo_db, dst_db)
            os.chmod(dst_db, 0o600)

            log_a = [dict(ev) for ev in base_log["a"]]
            rc7, h7_out, err7 = self.run_cli(cwd, ["demo.db", "history", "a"], "f1.pre_history")
            if rc7 != 0 or err7 != "":
                raise AcceptanceFailure(f"f1.pre_history failed: rc={rc7} err={err7!r}")
            prev_st = self.verify_history_structure(
                "f1.pre_history_struct", "a", 7, log_a, h7_out, None
            )

            extra_puts = [
                # r8: starts in uncovered Feb 28, closes GRAY [03-01,03-05), crosses uncovered gap 03-05..03-09, clips BLUE [03-10,03-14)
                ("r8", "2026-03-31T13:00:00Z", "x", "2026-02-28", "2026-03-12", "PINK"),
                # r9 + r10: symmetric case -- starts inside live CYAN [03-01,03-05), leaves left remainder, extends into uncovered [03-05,03-10)
                ("r9", "2026-03-31T14:00:00Z", "y", "2026-03-01", "2026-03-05", "CYAN"),
                ("r10", "2026-03-31T15:00:00Z", "y", "2026-03-03", "2026-03-10", "LIME"),
            ]

            for req, stamp, key, lo, hi, tag in extra_puts:
                next_n = len(log_a) + 1
                self.expect_cli(
                    cwd,
                    ["demo.db", "put", "a", req, stamp, key, lo, hi, tag],
                    f"f1.put.{req}",
                    exp_rc=0,
                    exp_out=f"OK {next_n}\n",
                )
                self.bump("f1_checks")
                log_a.append(
                    {
                        "request": req,
                        "stamp": stamp,
                        "key": key,
                        "lo": lo,
                        "hi": hi,
                        "lo_ord": parse_day_ord(lo),
                        "hi_ord": parse_hi_ord(hi),
                        "tag": tag,
                    }
                )
                rc, hout, err = self.run_cli(cwd, ["demo.db", "history", "a"], f"f1.hist.{req}")
                if rc != 0 or err != "":
                    raise AcceptanceFailure(f"f1.hist.{req} failed: rc={rc} err={err!r}")
                prev_st = self.verify_history_structure(
                    f"f1.hist_struct.{req}", "a", next_n, log_a, hout, prev_st
                )
                self.bump("f1_checks")

            # Verify exact births of T8 (gap-spanning PINK + clipped BLUE right remainder)
            r8_rows = [r for r in prev_st["r_rows"] if r["born"] == 8]
            exp_r8 = [
                "R 8 inf x 2026-02-28 2026-03-12 PINK 8",
                "R 8 inf x 2026-03-12 2026-03-14 BLUE 1",
            ]
            if [r["raw"] for r in r8_rows] != exp_r8:
                raise AcceptanceFailure(
                    f"f1 T8 births mismatch: expected {exp_r8!r}, got {[r['raw'] for r in r8_rows]!r}"
                )
            # Verify exact births of T10 (left remainder CYAN + gap-extending LIME)
            r10_rows = [r for r in prev_st["r_rows"] if r["born"] == 10]
            exp_r10 = [
                "R 10 inf y 2026-03-01 2026-03-03 CYAN 9",
                "R 10 inf y 2026-03-03 2026-03-10 LIME 10",
            ]
            if [r["raw"] for r in r10_rows] != exp_r10:
                raise AcceptanceFailure(
                    f"f1 T10 births mismatch: expected {exp_r10!r}, got {[r['raw'] for r in r10_rows]!r}"
                )
            self.bump("f1_checks", 2)

            # Full oracle verification across all 39 days x 2 keys x cuts 0..=10 (858 checks)
            grid_days = build_grid_days(self.fixture["grid"])
            for cut in range(0, 11):
                for key in ("x", "y"):
                    for day_s, day_ord in grid_days:
                        exp_cell = oracle_cell(log_a, key, day_ord, cut)
                        self.expect_cli(
                            cwd,
                            ["demo.db", "get", "a", key, day_s, str(cut)],
                            f"f1.grid.{key}.{day_s}.{cut}",
                            exp_rc=0,
                            exp_out=exp_cell + "\n",
                        )
                        vis = self.visible_r_at(prev_st["r_rows"], key, day_ord, cut)
                        if (exp_cell == "ABSENT" and len(vis) != 0) or (
                            exp_cell != "ABSENT" and len(vis) != 1
                        ):
                            raise AcceptanceFailure(
                                f"f1 visible R mismatch at ({key}, {day_s}, {cut}): {exp_cell!r} vs {vis!r}"
                            )
                        self.bump("f1_grid_checks")

    # ------------------------------------------------------------------
    # Same-request recovery after interrupted writer (hot journal)
    # ------------------------------------------------------------------
    def _spawn_hot_journal_crash(self, db_path: pathlib.Path, next_n: int, req_id: str) -> None:
        child_code = """
import os, sqlite3, sys
db, n_s, req = sys.argv[1], sys.argv[2], sys.argv[3]
n = int(n_s)
c = sqlite3.connect(db, isolation_level=None)
c.execute("PRAGMA journal_mode = DELETE")
c.execute("PRAGMA synchronous = FULL")
c.execute("PRAGMA foreign_keys = ON")
c.execute("PRAGMA cache_size = 1")
c.execute("BEGIN IMMEDIATE")
c.execute(
    "INSERT INTO events VALUES ('a', ?, ?, '2026-03-25T00:00:00Z', 'x', '2026-05-01', NULL, 'PINK')",
    (n, req),
)
c.execute(
    "INSERT INTO segments VALUES ('a', 'x', ?, NULL, '2026-05-01', NULL, 'PINK', ?)",
    (n, n),
)
c.execute(
    "INSERT INTO events VALUES ('b', 1, 'tmp', '2026-03-25T00:00:00Z', 'y', '2026-05-01', NULL, 'CYAN')"
)
c.execute(
    "INSERT INTO segments VALUES ('b', 'y', 1, NULL, '2026-05-01', NULL, 'CYAN', 1)"
)
j = db + "-journal"
if not (os.path.exists(j) and os.path.getsize(j) > 0):
    sys.stderr.write("hot journal not materialized\\n")
    os._exit(2)
os._exit(99)
"""
        proc = subprocess.run(
            [sys.executable, "-B", "-c", child_code, str(db_path), str(next_n), req_id],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        jpath = pathlib.Path(str(db_path) + "-journal")
        if proc.returncode != 99 or not jpath.exists() or jpath.stat().st_size == 0:
            raise HarnessError(
                f"failed to create hot rollback journal: rc={proc.returncode} err={proc.stderr!r}"
            )

    def run_f2_recovery(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bt-audit-f2-") as td:
            os.chmod(td, 0o700)
            cwd = pathlib.Path(td)
            db = cwd / "rec.db"
            jpath = cwd / "rec.db-journal"

            self.expect_cli(cwd, ["rec.db", "init"], "f2.init", exp_rc=0, exp_out="OK\n")
            self.expect_cli(
                cwd,
                [
                    "rec.db",
                    "put",
                    "a",
                    "r1",
                    "2026-03-10T09:00:00Z",
                    "x",
                    "2026-03-10",
                    "2026-04-01",
                    "BLUE",
                ],
                "f2.put_r1",
                exp_rc=0,
                exp_out="OK 1\n",
            )

            # 1) Simulate interrupted writer leaving hot rollback journal for uncommitted r2
            self._spawn_hot_journal_crash(db, 2, "r2")

            # Read-only commands MUST fail with ERR STORE / 4 while hot journal is present
            self.expect_cli(
                cwd, ["rec.db", "history", "a"], "f2.ro_history_hot", exp_rc=4, exp_err="ERR STORE\n"
            )
            self.expect_cli(
                cwd,
                ["rec.db", "get", "a", "x", "2026-03-15", "1"],
                "f2.ro_get_hot",
                exp_rc=4,
                exp_err="ERR STORE\n",
            )

            # Same-request writable put recovers hot journal and commits r2 cleanly
            self.expect_cli(
                cwd,
                [
                    "rec.db",
                    "put",
                    "a",
                    "r2",
                    "2026-03-20T12:00:00Z",
                    "x",
                    "2026-04-01",
                    "inf",
                    "GREEN",
                ],
                "f2.recover_uncommitted_r2",
                exp_rc=0,
                exp_out="OK 2\n",
            )
            if jpath.exists():
                raise AcceptanceFailure("f2: hot journal still exists after writable recovery")
            self.expect_cli(
                cwd,
                ["rec.db", "get", "a", "x", "2026-04-02", "2"],
                "f2.post_recover_get",
                exp_rc=0,
                exp_out="VALUE GREEN 2\n",
            )
            self.expect_cli(
                cwd,
                ["rec.db", "history", "b"],
                "f2.post_recover_b_empty",
                exp_rc=0,
                exp_out="H b 0\n",
            )

            # 2) Simulate another interrupted writer; reconcile with ALREADY-COMMITTED same-request r2 -> REPLAY 2
            self._spawn_hot_journal_crash(db, 3, "r3")
            self.expect_cli(
                cwd, ["rec.db", "history", "a"], "f2.ro_history_hot2", exp_rc=4, exp_err="ERR STORE\n"
            )
            self.expect_cli(
                cwd,
                [
                    "rec.db",
                    "put",
                    "a",
                    "r2",
                    "2026-03-20T12:00:00Z",
                    "x",
                    "2026-04-01",
                    "inf",
                    "GREEN",
                ],
                "f2.recover_committed_replay_r2",
                exp_rc=0,
                exp_out="REPLAY 2\n",
            )
            if jpath.exists():
                raise AcceptanceFailure("f2: hot journal still exists after replay recovery")
            a2_expected = "\n".join(self.fixture["histories"]["a2"]) + "\n"
            self.expect_cli(
                cwd, ["rec.db", "history", "a"], "f2.final_history_a2", exp_rc=0, exp_out=a2_expected
            )
            self.bump("f2_recovery_checks", 10)

    # ------------------------------------------------------------------
    # Core schema tolerance & trusted_schema = OFF
    # ------------------------------------------------------------------
    def run_f3_schema_tolerance(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bt-audit-f3-") as td:
            os.chmod(td, 0o700)
            cwd = pathlib.Path(td)
            base_db = cwd / "base.db"
            self.expect_cli(cwd, ["base.db", "init"], "f3.init_base", exp_rc=0, exp_out="OK\n")

            # Verify v1 header markers & STRICT tables directly on fresh init DB
            conn = sqlite3.connect(str(base_db))
            try:
                app_id = conn.execute("PRAGMA application_id").fetchone()[0]
                user_ver = conn.execute("PRAGMA user_version").fetchone()[0]
                pg_sz = conn.execute("PRAGMA page_size").fetchone()[0]
                jmode = conn.execute("PRAGMA journal_mode").fetchone()[0].lower()
                ev_strict = conn.execute("PRAGMA table_list('events')").fetchone()[5]
                sg_strict = conn.execute("PRAGMA table_list('segments')").fetchone()[5]
                core_triggers = [
                    r[0]
                    for r in conn.execute(
                        "SELECT name FROM sqlite_schema WHERE type='trigger' ORDER BY name"
                    ).fetchall()
                ]
            finally:
                conn.close()
            if (app_id, user_ver, pg_sz, jmode, ev_strict, sg_strict) != (
                APP_ID_V1,
                1,
                4096,
                "delete",
                1,
                1,
            ):
                raise AcceptanceFailure(
                    f"f3: fresh init PRAGMAs/STRICT mismatch: {(app_id, user_ver, pg_sz, jmode, ev_strict, sg_strict)!r}"
                )
            self.bump("f3_schema_checks")

            def clone_and_mutate(name: str, sql_stmts: list[str]) -> pathlib.Path:
                sub = cwd / name
                sub.mkdir(mode=0o700)
                db = sub / "t.db"
                shutil.copyfile(base_db, db)
                os.chmod(db, 0o600)
                c = sqlite3.connect(str(db), isolation_level=None)
                try:
                    for s in sql_stmts:
                        c.execute(s)
                finally:
                    c.close()
                return sub

            format_cases: list[tuple[str, list[str]]] = [
                ("extra_table", ["CREATE TABLE extra(id INTEGER PRIMARY KEY) STRICT"]),
                ("extra_view", ["CREATE VIEW v_extra AS SELECT 1 AS k"]),
                ("extra_index", ["CREATE INDEX idx_extra ON segments(tag)"]),
                (
                    "extra_events_trigger",
                    ["CREATE TRIGGER trig_ev AFTER INSERT ON events BEGIN SELECT 1; END;"],
                ),
                ("bad_user_version", ["PRAGMA user_version = 2"]),
                ("bad_app_id", ["PRAGMA application_id = 12345"]),
                ("wal_mode", ["PRAGMA journal_mode = WAL"]),
            ]
            if core_triggers:
                format_cases.append(
                    ("dropped_core_trigger", [f'DROP TRIGGER "{core_triggers[0]}"'])
                )

            for case_name, stmts in format_cases:
                sub = clone_and_mutate(case_name, stmts)
                self.expect_cli(
                    sub,
                    ["t.db", "history", "a"],
                    f"f3.{case_name}.history",
                    exp_rc=3,
                    exp_err="ERR FORMAT\n",
                )
                self.expect_cli(
                    sub,
                    [
                        "t.db",
                        "put",
                        "a",
                        "r1",
                        "2026-03-10T09:00:00Z",
                        "x",
                        "2026-03-10",
                        "2026-04-01",
                        "BLUE",
                    ],
                    f"f3.{case_name}.put",
                    exp_rc=3,
                    exp_err="ERR FORMAT\n",
                )
                self.bump("f3_schema_checks", 2)

            # Wrong page size (8192) with v1 markers -> FORMAT
            ps_sub = cwd / "bad_pagesize"
            ps_sub.mkdir(mode=0o700)
            ps_db = ps_sub / "t.db"
            c = sqlite3.connect(str(ps_db), isolation_level=None)
            try:
                c.execute("PRAGMA page_size = 8192")
                c.execute("PRAGMA journal_mode = DELETE")
                c.execute(f"PRAGMA application_id = {APP_ID_V1}")
                c.execute("PRAGMA user_version = 1")
                c.execute("CREATE TABLE dummy(x INT)")
            finally:
                c.close()
            self.expect_cli(
                ps_sub, ["t.db", "history", "a"], "f3.bad_pagesize", exp_rc=3, exp_err="ERR FORMAT\n"
            )
            self.bump("f3_schema_checks")

            # Runtime proof of trusted_schema = OFF:
            # A segments trigger querying pragma_table_list is accepted by schema check
            # (it's a trigger on segments) but BLOCKED by SQLite when trusted_schema=OFF!
            ts_sub = clone_and_mutate(
                "trusted_schema_off",
                [
                    "CREATE TRIGGER trig_untrusted AFTER INSERT ON segments "
                    "BEGIN SELECT count(*) FROM pragma_table_list; END;"
                ],
            )
            self.expect_cli(
                ts_sub,
                [
                    "t.db",
                    "put",
                    "a",
                    "r1",
                    "2026-03-10T09:00:00Z",
                    "x",
                    "2026-03-10",
                    "2026-04-01",
                    "BLUE",
                ],
                "f3.trusted_schema_off.put",
                exp_rc=4,
                exp_err="ERR STORE\n",
            )
            self.expect_cli(
                ts_sub,
                ["t.db", "history", "a"],
                "f3.trusted_schema_off.post_hist",
                exp_rc=0,
                exp_out="H a 0\n",
            )
            self.bump("f3_schema_checks", 2)

            # Stray segments trigger inserting an extra segment -> caught by pre-commit invariants -> ERR STATE / 4 + rollback
            inv_sub = clone_and_mutate(
                "stray_trigger_state",
                [
                    "CREATE TRIGGER trig_rogue AFTER INSERT ON segments "
                    "WHEN NEW.lo != '2026-01-01' "
                    "BEGIN "
                    "  INSERT INTO segments(tenant,key,born,dead,lo,hi,tag,origin) "
                    "  VALUES (NEW.tenant, NEW.key, NEW.born, NULL, '2026-01-01', '2026-01-02', NEW.tag, NEW.origin); "
                    "END;"
                ],
            )
            self.expect_cli(
                inv_sub,
                [
                    "t.db",
                    "put",
                    "a",
                    "r1",
                    "2026-03-10T09:00:00Z",
                    "x",
                    "2026-03-10",
                    "2026-04-01",
                    "BLUE",
                ],
                "f3.stray_trigger_state.put",
                exp_rc=4,
                exp_err="ERR STATE\n",
            )
            self.expect_cli(
                inv_sub,
                ["t.db", "history", "a"],
                "f3.stray_trigger_state.post_hist",
                exp_rc=0,
                exp_out="H a 0\n",
            )
            self.bump("f3_schema_checks", 2)

    # ------------------------------------------------------------------
    # Exclusive 0600 file creation, no symlink following, EXISTS/MISSING/FORMAT
    # ------------------------------------------------------------------
    def run_f4_file_policy(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bt-audit-f4-") as td:
            os.chmod(td, 0o700)
            cwd = pathlib.Path(td)

            # Init under relaxed umask 0022 must still create exact 0600 regular single-link file
            self.expect_cli(
                cwd,
                ["fresh.db", "init"],
                "f4.init_0600",
                exp_rc=0,
                exp_out="OK\n",
                umask_override=0o022,
            )
            st = os.lstat(cwd / "fresh.db")
            if (
                not stat.S_ISREG(st.st_mode)
                or stat.S_IMODE(st.st_mode) != 0o600
                or st.st_nlink != 1
            ):
                raise AcceptanceFailure(
                    f"f4: fresh.db bad stat: mode={oct(st.st_mode)} nlink={st.st_nlink}"
                )
            self.bump("f4_file_policy_checks")

            # Existing regular file on init -> EXISTS
            self.expect_cli(
                cwd, ["fresh.db", "init"], "f4.init_existing_regular", exp_rc=3, exp_err="ERR EXISTS\n"
            )
            self.bump("f4_file_policy_checks")

            # Sidecars on init -> EXISTS and main DB NOT created
            for idx, suffix in enumerate(("-journal", "-wal", "-shm"), start=1):
                base = f"side{idx}.db"
                (cwd / (base + suffix)).write_bytes(b"sidecar")
                self.expect_cli(
                    cwd, [base, "init"], f"f4.init_sidecar_{suffix}", exp_rc=3, exp_err="ERR EXISTS\n"
                )
                if (cwd / base).exists() or (cwd / base).is_symlink():
                    raise AcceptanceFailure(f"f4: {base} was created despite {suffix} sidecar")
                self.bump("f4_file_policy_checks")

            # Dangling symlink sidecar on init -> EXISTS and main DB NOT created
            os.symlink("nonexistent_sidecar_target", cwd / "side4.db-journal")
            self.expect_cli(
                cwd, ["side4.db", "init"], "f4.init_dangling_sidecar", exp_rc=3, exp_err="ERR EXISTS\n"
            )
            if (cwd / "side4.db").exists() or (cwd / "side4.db").is_symlink():
                raise AcceptanceFailure("f4: side4.db created despite dangling sidecar symlink")
            self.bump("f4_file_policy_checks")

            # Symlink to existing DB on init -> EXISTS
            os.symlink("fresh.db", cwd / "sym_live.db")
            self.expect_cli(
                cwd, ["sym_live.db", "init"], "f4.init_symlink_live", exp_rc=3, exp_err="ERR EXISTS\n"
            )
            # Dangling symlink on init -> EXISTS and target MUST NOT be created
            os.symlink("never_created.db", cwd / "sym_dead.db")
            self.expect_cli(
                cwd, ["sym_dead.db", "init"], "f4.init_symlink_dangling", exp_rc=3, exp_err="ERR EXISTS\n"
            )
            if (cwd / "never_created.db").exists():
                raise AcceptanceFailure("f4: init followed dangling symlink and created target")
            self.bump("f4_file_policy_checks", 2)

            # Non-init on live symlink AND dangling symlink -> FORMAT (never follow symlinks, never MISSING)
            for sym_name in ("sym_live.db", "sym_dead.db"):
                self.expect_cli(
                    cwd, [sym_name, "history", "a"], f"f4.{sym_name}.history", exp_rc=3, exp_err="ERR FORMAT\n"
                )
                self.expect_cli(
                    cwd,
                    [sym_name, "get", "a", "x", "2026-03-15", "0"],
                    f"f4.{sym_name}.get",
                    exp_rc=3,
                    exp_err="ERR FORMAT\n",
                )
                self.expect_cli(
                    cwd,
                    [
                        sym_name,
                        "put",
                        "a",
                        "r1",
                        "2026-03-10T09:00:00Z",
                        "x",
                        "2026-03-10",
                        "2026-04-01",
                        "BLUE",
                    ],
                    f"f4.{sym_name}.put",
                    exp_rc=3,
                    exp_err="ERR FORMAT\n",
                )
                self.bump("f4_file_policy_checks", 3)

            # Hard link (nlink == 2) -> FORMAT
            os.link(cwd / "fresh.db", cwd / "hard.db")
            try:
                self.expect_cli(
                    cwd, ["hard.db", "history", "a"], "f4.hardlink.history", exp_rc=3, exp_err="ERR FORMAT\n"
                )
                self.expect_cli(
                    cwd, ["fresh.db", "history", "a"], "f4.hardlink_orig.history", exp_rc=3, exp_err="ERR FORMAT\n"
                )
            finally:
                os.unlink(cwd / "hard.db")
            self.expect_cli(
                cwd, ["fresh.db", "history", "a"], "f4.after_unlink_hard", exp_rc=0, exp_out="H a 0\n"
            )
            self.bump("f4_file_policy_checks", 3)

            # Directory named dir.db -> init EXISTS, non-init FORMAT
            (cwd / "dir.db").mkdir(mode=0o700)
            self.expect_cli(cwd, ["dir.db", "init"], "f4.dir.init", exp_rc=3, exp_err="ERR EXISTS\n")
            self.expect_cli(
                cwd, ["dir.db", "history", "a"], "f4.dir.history", exp_rc=3, exp_err="ERR FORMAT\n"
            )
            self.bump("f4_file_policy_checks", 2)

            # Missing DB -> non-init MISSING and NOT created
            for verb_args in (
                ["nofile.db", "history", "a"],
                ["nofile.db", "get", "a", "x", "2026-03-15", "0"],
                [
                    "nofile.db",
                    "put",
                    "a",
                    "r1",
                    "2026-03-10T09:00:00Z",
                    "x",
                    "2026-03-10",
                    "2026-04-01",
                    "BLUE",
                ],
            ):
                self.expect_cli(
                    cwd, verb_args, f"f4.missing.{verb_args[1]}", exp_rc=3, exp_err="ERR MISSING\n"
                )
                if (cwd / "nofile.db").exists():
                    raise AcceptanceFailure("f4: non-init created missing nofile.db")
                self.bump("f4_file_policy_checks")

            # Non-SQLite text file & 0-byte file -> init EXISTS, non-init FORMAT (and unchanged)
            (cwd / "junk.db").write_bytes(b"definitely not sqlite3\n")
            (cwd / "empty.db").write_bytes(b"")
            for fname in ("junk.db", "empty.db"):
                before = (cwd / fname).read_bytes()
                self.expect_cli(cwd, [fname, "init"], f"f4.{fname}.init", exp_rc=3, exp_err="ERR EXISTS\n")
                self.expect_cli(
                    cwd, [fname, "history", "a"], f"f4.{fname}.history", exp_rc=3, exp_err="ERR FORMAT\n"
                )
                self.expect_cli(
                    cwd,
                    [
                        fname,
                        "put",
                        "a",
                        "r1",
                        "2026-03-10T09:00:00Z",
                        "x",
                        "2026-03-10",
                        "2026-04-01",
                        "BLUE",
                    ],
                    f"f4.{fname}.put",
                    exp_rc=3,
                    exp_err="ERR FORMAT\n",
                )
                if (cwd / fname).read_bytes() != before:
                    raise AcceptanceFailure(f"f4: {fname} modified on rejected FORMAT")
                self.bump("f4_file_policy_checks", 3)

    # ------------------------------------------------------------------
    # No retraction to unknown, HOLE vs ABSENT, 9999-12-31 & calendar/envelope bounds
    # ------------------------------------------------------------------
    def run_f5_semantics_and_grammar(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bt-audit-f5-") as td:
            os.chmod(td, 0o700)
            cwd = pathlib.Path(td)
            self.expect_cli(cwd, ["f5.db", "init"], "f5.init", exp_rc=0, exp_out="OK\n")

            # HOLE asserts no plan, never retracts back to ABSENT
            self.expect_cli(
                cwd,
                ["f5.db", "put", "a", "r1", "2026-01-01T00:00:00Z", "x", "2026-01-10", "2026-01-20", "BLUE"],
                "f5.put_blue",
                exp_rc=0,
                exp_out="OK 1\n",
            )
            self.expect_cli(
                cwd,
                ["f5.db", "put", "a", "r2", "2026-01-02T00:00:00Z", "x", "2026-01-10", "2026-01-20", "HOLE"],
                "f5.put_hole",
                exp_rc=0,
                exp_out="OK 2\n",
            )
            self.expect_cli(
                cwd, ["f5.db", "get", "a", "x", "2026-01-15", "1"], "f5.get_cut1", exp_rc=0, exp_out="VALUE BLUE 1\n"
            )
            self.expect_cli(
                cwd, ["f5.db", "get", "a", "x", "2026-01-15", "2"], "f5.get_cut2_hole", exp_rc=0, exp_out="HOLE 2\n"
            )
            self.expect_cli(
                cwd, ["f5.db", "get", "a", "x", "2026-01-09", "2"], "f5.get_uncovered", exp_rc=0, exp_out="ABSENT\n"
            )

            # 9999-12-31 is exclusive as finite HI; only inf covers 9999-12-31
            self.expect_cli(
                cwd,
                ["f5.db", "put", "a", "r3", "2026-01-03T00:00:00Z", "y", "9999-12-30", "9999-12-31", "BLUE"],
                "f5.put_finite_max",
                exp_rc=0,
                exp_out="OK 3\n",
            )
            self.expect_cli(
                cwd, ["f5.db", "get", "a", "y", "9999-12-30", "3"], "f5.get_max_minus_1", exp_rc=0, exp_out="VALUE BLUE 3\n"
            )
            self.expect_cli(
                cwd, ["f5.db", "get", "a", "y", "9999-12-31", "3"], "f5.get_max_excluded", exp_rc=0, exp_out="ABSENT\n"
            )
            self.expect_cli(
                cwd,
                ["f5.db", "put", "a", "r4", "2026-01-04T00:00:00Z", "y", "9999-12-31", "9999-12-31", "RED"],
                "f5.put_max_empty_range",
                exp_rc=2,
                exp_err="ERR RANGE\n",
            )
            self.expect_cli(
                cwd,
                ["f5.db", "put", "a", "r4", "2026-01-04T00:00:00Z", "y", "9999-12-31", "inf", "RED"],
                "f5.put_max_inf",
                exp_rc=0,
                exp_out="OK 4\n",
            )
            self.expect_cli(
                cwd, ["f5.db", "get", "a", "y", "9999-12-31", "3"], "f5.get_max_cut3_stable", exp_rc=0, exp_out="ABSENT\n"
            )
            self.expect_cli(
                cwd, ["f5.db", "get", "a", "y", "9999-12-31", "4"], "f5.get_max_cut4_inf", exp_rc=0, exp_out="VALUE RED 4\n"
            )

            # Calendar boundaries: 0001-01-01, leap years 2000-02-29 vs 1900-02-29, year 0000
            self.expect_cli(
                cwd,
                ["f5.db", "put", "a", "r5", "2026-01-05T00:00:00Z", "z", "0001-01-01", "2000-02-29", "BLUE"],
                "f5.put_min_date_leap",
                exp_rc=0,
                exp_out="OK 5\n",
            )
            self.expect_cli(
                cwd, ["f5.db", "get", "a", "z", "0001-01-01", "5"], "f5.get_min_date", exp_rc=0, exp_out="VALUE BLUE 5\n"
            )
            self.expect_cli(
                cwd, ["f5.db", "get", "a", "z", "2000-02-29", "5"], "f5.get_leap_excl", exp_rc=0, exp_out="ABSENT\n"
            )
            self.expect_cli(
                cwd, ["f5.db", "get", "a", "z", "1900-02-29", "5"], "f5.get_1900_not_leap", exp_rc=2, exp_err="ERR DATE\n"
            )
            self.expect_cli(
                cwd, ["f5.db", "get", "a", "z", "0000-01-01", "5"], "f5.get_year_zero", exp_rc=2, exp_err="ERR DATE\n"
            )

            # Envelope & DB grammar USAGE checks (path traversal, URI, spaces, >64 bytes, empty arg, control/DEL)
            usage_bad = [
                [],
                ["f5.db"],
                ["f5.db", "bogus"],
                ["./f5.db", "history", "a"],
                ["../f5.db", "history", "a"],
                ["file:f5.db", "history", "a"],
                ["F5.db", "history", "a"],
                [".db", "history", "a"],
                ["f5.db", "history", ""],
                ["f5.db", "history", "a" * 65],
                ["f5.db", "history", "a b"],
                ["f5.db", "history", "a\x7f"],
                ["f5.db", "history", "a\x01"],
                ["f5.db", "init", "extra"],
            ]
            for idx, bad_args in enumerate(usage_bad, start=1):
                self.expect_cli(
                    cwd, bad_args, f"f5.usage.{idx}", exp_rc=2, exp_err="ERR USAGE\n"
                )
            # Grammar boundary checks inside 1..=64 envelope
            self.expect_cli(
                cwd, ["f5.db", "history", "a" * 17], "f5.id_too_long", exp_rc=2, exp_err="ERR ID\n"
            )
            self.expect_cli(
                cwd,
                ["f5.db", "put", "a", "r9", "2026-01-05T00:00:00Z", "z", "2026-01-01", "2026-01-02", "ABCDEFGHI"],
                "f5.tag_too_long",
                exp_rc=2,
                exp_err="ERR TAG\n",
            )
            self.bump("f5_checks", 19 + len(usage_bad))

    # ------------------------------------------------------------------
    # Case: all
    # ------------------------------------------------------------------
    def run_all(self) -> None:
        self.run_witness()
        with tempfile.TemporaryDirectory(prefix="bt-audit-demo-") as td:
            os.chmod(td, 0o700)
            demo_dir = pathlib.Path(td)
            accepted_log = self.run_fixture_suite(demo_dir)
            self.run_f1_gap_spanning(demo_dir / "demo.db", accepted_log)
        self.run_contention_and_bounds()
        self.run_f2_recovery()
        self.run_f3_schema_tolerance()
        self.run_f4_file_policy()
        self.run_f5_semantics_and_grammar()


def load_fixture(path: pathlib.Path) -> dict[str, Any]:
    if not path.is_file():
        raise HarnessError(f"fixture file missing: {path}")
    raw = path.read_bytes()
    data = json.loads(raw.decode("utf-8"))
    if data.get("format") != "bt-audit/plan-1":
        raise HarnessError(f"unexpected fixture format: {data.get('format')!r}")
    return data


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Black-box acceptance driver for bt-audit")
    parser.add_argument("--bin", required=True, help="Path to bt-audit executable")
    parser.add_argument(
        "--fixture",
        default=str(pathlib.Path(__file__).with_name("fixtures.json")),
        help="Path to frozen fixtures.json",
    )
    parser.add_argument(
        "--case",
        required=True,
        choices=("witness", "all"),
        help="Acceptance case to execute",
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
        fixture_path = pathlib.Path(ns.fixture).resolve(strict=True)
        fixture_sha256 = hashlib.sha256(fixture_path.read_bytes()).hexdigest()
        fixture = load_fixture(fixture_path)
    except Exception as exc:
        sys.stderr.write(f"HARNESS ERROR: {exc}\n")
        return 2

    driver = Driver(bin_path, fixture)
    try:
        if ns.case == "witness":
            driver.run_witness()
        else:
            driver.run_all()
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
        "case": ns.case,
        "fixture_sha256": fixture_sha256,
        "counts": driver.counts,
        "transcript_entries": len(driver.transcript),
        "transcript_sha256": driver.transcript_sha256(),
    }
    sys.stdout.write(json.dumps(summary, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
