#!/usr/bin/env bash
set -euo pipefail
umask 077

export LC_ALL=C
export LANG=C
export TZ=UTC
export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0
export PYTHONDONTWRITEBYTECODE=1
export GIT_ALLOW_PROTOCOL=''
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES
unset CARGO_BUILD_TARGET CARGO_BUILD_TARGET_DIR

die() {
  printf 'FAIL: verify.sh: %s\n' "$*" >&2
  exit 1
}

is_hex64() {
  [[ "$1" =~ ^[0-9a-f]{64}$ ]]
}

sha256_file() {
  sha256sum -- "$1" | awk '{print $1}'
}

is_inside_dir() {
  local child="$1"
  local parent="$2"
  [ "$child" = "$parent" ] || [[ "$child" == "$parent/"* ]]
}

require_abs_dir() {
  local var="$1"
  local val="${!var-}"
  [ -n "$val" ] || die "required env var $var is unset or empty"
  [[ "$val" == /* ]] || die "$var must be an absolute path"
  [[ "$val" != *:* ]] || die "$var must be a single directory path"
  [ -d "$val" ] || die "$var is not an existing directory"
}

for cmd in cargo rustc pkg-config ldd nm python3 readlink sha256sum cmp mktemp awk chmod; do
  command -v "$cmd" >/dev/null 2>&1 || die "missing required tool on PATH: $cmd"
done

cargo fmt --version >/dev/null 2>&1 || die "cargo fmt is required on PATH"
cargo clippy --version >/dev/null 2>&1 || die "cargo clippy is required on PATH"
python3 -I -B -c 'import sqlite3, sys; sys.exit(0 if sqlite3.sqlite_version_info >= (3, 37, 0) else 1)' \
  || die "Python sqlite3 runtime version must be >= 3.37.0"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(readlink -f "$SCRIPT_DIR/..")"

if [ -L "$REPO_ROOT/.git" ] && [ ! -e "$REPO_ROOT/.git" ]; then
  die "broken .git symlink inside repository root"
fi

IS_GIT_REPO=0
PRE_HEAD=""
if [ -e "$REPO_ROOT/.git" ]; then
  IS_GIT_REPO=1
  command -v git >/dev/null 2>&1 || die "missing required tool on PATH: git"
  GIT_TOP="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" rev-parse --show-toplevel)" \
    || die "repository root is not a valid git worktree"
  [ "$(readlink -f "$GIT_TOP")" = "$REPO_ROOT" ] \
    || die "verify.sh must reside inside <repo>/scripts"

  PRE_STATUS="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" status --porcelain=v1 --untracked-files=all --ignored)"
  [ -z "$PRE_STATUS" ] || die "repository working tree is not spotless before verification"
  PRE_HEAD="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" rev-parse --verify 'HEAD^{commit}')"
else
  [ -f "$REPO_ROOT/Cargo.toml" ] || die "verify.sh must reside inside <repo>/scripts (missing Cargo.toml)"
fi

[ ! -e "$REPO_ROOT/target" ] && [ ! -L "$REPO_ROOT/target" ] \
  || die "pre-existing target/ found inside repository"

[ -f "$REPO_ROOT/Cargo.lock" ] || die "missing Cargo.lock"
[ -f "$REPO_ROOT/tests/fixtures.json" ] || die "missing tests/fixtures.json"
PRE_LOCK_SHA256="$(sha256_file "$REPO_ROOT/Cargo.lock")"
PRE_FIXTURE_SHA256="$(sha256_file "$REPO_ROOT/tests/fixtures.json")"

# Validate TMPDIR before creating WORKDIR so a hostile TMPDIR never writes into REPO_ROOT.
BASE_TMP="${TMPDIR:-/tmp}"
[[ "$BASE_TMP" == /* ]] || die "TMPDIR must be an absolute path"
[ -d "$BASE_TMP" ] || die "TMPDIR is not an existing directory"
CANON_TMP="$(readlink -f "$BASE_TMP")"
[ -d "$CANON_TMP" ] || die "canonical TMPDIR is not a directory"
if is_inside_dir "$CANON_TMP" "$REPO_ROOT"; then
  die "TMPDIR must reside outside repository root"
fi

WORKDIR=""
cleanup() {
  if [ -n "$WORKDIR" ] && [ -d "$WORKDIR" ]; then
    rm -rf -- "$WORKDIR"
  fi
}
trap cleanup EXIT

WORKDIR="$(mktemp -d "$CANON_TMP/bt-audit-verify.XXXXXX")"
chmod 0700 "$WORKDIR"
WORKDIR="$(readlink -f "$WORKDIR")"
if is_inside_dir "$WORKDIR" "$REPO_ROOT"; then
  die "WORKDIR resolved inside repository root"
fi

export CARGO_TARGET_DIR="$WORKDIR/target"
if is_inside_dir "$CARGO_TARGET_DIR" "$REPO_ROOT"; then
  die "CARGO_TARGET_DIR resolved inside repository root"
fi

snapshot_tree() {
  python3 -I -B - "$REPO_ROOT" <<'PY'
import hashlib, os, sys
root = sys.argv[1]
entries = []
for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
    dirnames.sort()
    filenames.sort()
    if dirpath == root and ".git" in dirnames:
        dirnames.remove(".git")
    if dirpath == root and ".git" in filenames:
        filenames.remove(".git")
    for d in dirnames:
        full = os.path.join(dirpath, d)
        rel = os.path.relpath(full, root).replace(os.sep, "/")
        if os.path.islink(full):
            sys.stderr.write(f"unexpected symlink directory in source tree: {rel}\n")
            sys.exit(1)
        if d == "__pycache__":
            sys.stderr.write(f"found __pycache__ in source tree: {rel}\n")
            sys.exit(1)
        entries.append(f"D\t{rel}")
    for f in filenames:
        full = os.path.join(dirpath, f)
        rel = os.path.relpath(full, root).replace(os.sep, "/")
        if os.path.islink(full):
            sys.stderr.write(f"unexpected symlink file in source tree: {rel}\n")
            sys.exit(1)
        if f.endswith(".pyc"):
            sys.stderr.write(f"found .pyc file in source tree: {rel}\n")
            sys.exit(1)
        h = hashlib.sha256(open(full, "rb").read()).hexdigest()
        entries.append(f"F\t{rel}\t{h}")
print("\n".join(entries))
PY
}

if [ "$IS_GIT_REPO" -eq 0 ]; then
  snapshot_tree >"$WORKDIR/pre-tree.txt" || die "pre-check source archive tree validation failed"
fi

# Required fail-closed SQLite dev prefix contract.
require_abs_dir SQLITE3_INCLUDE_DIR
require_abs_dir SQLITE3_LIB_DIR
require_abs_dir PKG_CONFIG_LIBDIR
require_abs_dir PKG_CONFIG_PATH
[ "${LIBSQLITE3_SYS_USE_PKG_CONFIG-}" = "1" ] \
  || die "LIBSQLITE3_SYS_USE_PKG_CONFIG must be exactly 1"

CANON_INC="$(readlink -f "$SQLITE3_INCLUDE_DIR")"
CANON_LIB="$(readlink -f "$SQLITE3_LIB_DIR")"
CANON_PC_LIBDIR="$(readlink -f "$PKG_CONFIG_LIBDIR")"
CANON_PC_PATH="$(readlink -f "$PKG_CONFIG_PATH")"
[ "$CANON_PC_PATH" = "$CANON_PC_LIBDIR" ] \
  || die "PKG_CONFIG_PATH must resolve to the same directory as PKG_CONFIG_LIBDIR"

HEADER_FILE="$SQLITE3_INCLUDE_DIR/sqlite3.h"
[ -f "$HEADER_FILE" ] && [ -r "$HEADER_FILE" ] \
  || die "SQLITE3_INCLUDE_DIR must contain readable regular file sqlite3.h"
CANON_HEADER="$(readlink -f "$HEADER_FILE")"
[ -f "$CANON_HEADER" ] && [ -r "$CANON_HEADER" ] \
  || die "sqlite3.h must resolve to a readable regular file"

PC_FILE="$PKG_CONFIG_LIBDIR/sqlite3.pc"
[ -f "$PC_FILE" ] && [ -r "$PC_FILE" ] \
  || die "PKG_CONFIG_LIBDIR must contain readable regular file sqlite3.pc"
CANON_PC="$(readlink -f "$PC_FILE")"
[ -f "$CANON_PC" ] && [ -r "$CANON_PC" ] \
  || die "sqlite3.pc must resolve to a readable regular file"

LIB_LINK="$SQLITE3_LIB_DIR/libsqlite3.so"
[ -r "$LIB_LINK" ] || die "SQLITE3_LIB_DIR must contain readable libsqlite3.so"
CANON_LIB_SO="$(readlink -f "$LIB_LINK")"
[ -f "$CANON_LIB_SO" ] && [ -r "$CANON_LIB_SO" ] \
  || die "SQLITE3_LIB_DIR/libsqlite3.so must resolve to a readable regular shared library"

export SQLITE3_INCLUDE_DIR SQLITE3_LIB_DIR PKG_CONFIG_LIBDIR PKG_CONFIG_PATH LIBSQLITE3_SYS_USE_PKG_CONFIG

# Mandatory live SQLite prefix consistency checks.
HEADER_INFO="$(python3 -I -B - "$CANON_HEADER" <<'PY'
import re, sys
text = open(sys.argv[1], "r", encoding="utf-8", errors="strict").read()
m_ver = re.search(r'^#define\s+SQLITE_VERSION\s+"([^"]+)"', text, re.MULTILINE)
m_num = re.search(r'^#define\s+SQLITE_VERSION_NUMBER\s+([0-9]+)\b', text, re.MULTILINE)
if not m_ver or not m_num:
    sys.stderr.write("missing SQLITE_VERSION or SQLITE_VERSION_NUMBER in sqlite3.h\n")
    sys.exit(1)
ver = m_ver.group(1)
num = int(m_num.group(1))
if num < 3037000:
    sys.stderr.write(f"SQLITE_VERSION_NUMBER {num} < 3037000\n")
    sys.exit(1)
m_parts = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", ver)
if m_parts:
    expected_num = int(m_parts.group(1)) * 1000000 + int(m_parts.group(2)) * 1000 + int(m_parts.group(3))
    if expected_num != num:
        sys.stderr.write(f"SQLITE_VERSION {ver} inconsistent with SQLITE_VERSION_NUMBER {num}\n")
        sys.exit(1)
print(f"{ver}\t{num}")
PY
)" || die "sqlite3.h version validation failed"

IFS=$'\t' read -r HEADER_VERSION HEADER_VERSION_NUM <<< "$HEADER_INFO"
[ -n "$HEADER_VERSION" ] && [ -n "$HEADER_VERSION_NUM" ] || die "failed parsing sqlite3.h version info"

PC_VERSION="$(pkg-config --modversion sqlite3)" || die "pkg-config --modversion sqlite3 failed"
[ "$PC_VERSION" = "$HEADER_VERSION" ] \
  || die "pkg-config sqlite3 version ($PC_VERSION) != sqlite3.h SQLITE_VERSION ($HEADER_VERSION)"

PC_INC="$(pkg-config --variable=includedir sqlite3)" || die "pkg-config --variable=includedir sqlite3 failed"
PC_LIB="$(pkg-config --variable=libdir sqlite3)" || die "pkg-config --variable=libdir sqlite3 failed"
[ -n "$PC_INC" ] && [ -d "$PC_INC" ] || die "pkg-config includedir is not a directory"
[ -n "$PC_LIB" ] && [ -d "$PC_LIB" ] || die "pkg-config libdir is not a directory"
[ "$(readlink -f "$PC_INC")" = "$CANON_INC" ] \
  || die "pkg-config includedir does not match SQLITE3_INCLUDE_DIR"
[ "$(readlink -f "$PC_LIB")" = "$CANON_LIB" ] \
  || die "pkg-config libdir does not match SQLITE3_LIB_DIR"

# Optional strict pin env vars (fail closed on malformed, incomplete pair, missing, or mismatch).
if [ "${SQLITE3_EXPECTED_VERSION+x}" = "x" ]; then
  [[ "$SQLITE3_EXPECTED_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] \
    || die "SQLITE3_EXPECTED_VERSION is malformed"
  [ "$HEADER_VERSION" = "$SQLITE3_EXPECTED_VERSION" ] \
    || die "sqlite3.h version ($HEADER_VERSION) != SQLITE3_EXPECTED_VERSION ($SQLITE3_EXPECTED_VERSION)"
  [ "$PC_VERSION" = "$SQLITE3_EXPECTED_VERSION" ] \
    || die "sqlite3.pc version ($PC_VERSION) != SQLITE3_EXPECTED_VERSION ($SQLITE3_EXPECTED_VERSION)"
fi

if [ "${SQLITE3_HEADER_SHA256+x}" = "x" ]; then
  is_hex64 "$SQLITE3_HEADER_SHA256" || die "SQLITE3_HEADER_SHA256 must be 64 lowercase hex chars"
  ACTUAL_HEADER_SHA256="$(sha256_file "$CANON_HEADER")"
  [ "$ACTUAL_HEADER_SHA256" = "$SQLITE3_HEADER_SHA256" ] \
    || die "sqlite3.h SHA-256 mismatch"
fi

if [ "${SQLITE3_PC_SHA256+x}" = "x" ]; then
  is_hex64 "$SQLITE3_PC_SHA256" || die "SQLITE3_PC_SHA256 must be 64 lowercase hex chars"
  ACTUAL_PC_SHA256="$(sha256_file "$CANON_PC")"
  [ "$ACTUAL_PC_SHA256" = "$SQLITE3_PC_SHA256" ] \
    || die "sqlite3.pc SHA-256 mismatch"
fi

if [ "${SQLITE3_RUNTIME_SHA256+x}" = "x" ]; then
  is_hex64 "$SQLITE3_RUNTIME_SHA256" || die "SQLITE3_RUNTIME_SHA256 must be 64 lowercase hex chars"
  ACTUAL_LIB_SO_SHA256="$(sha256_file "$CANON_LIB_SO")"
  [ "$ACTUAL_LIB_SO_SHA256" = "$SQLITE3_RUNTIME_SHA256" ] \
    || die "SQLITE3_LIB_DIR/libsqlite3.so runtime SHA-256 mismatch"
fi

if [ "${SQLITE3_PREFIX_RECEIPT+x}" = "x" ] || [ "${SQLITE3_PREFIX_RECEIPT_SHA256+x}" = "x" ]; then
  [ "${SQLITE3_PREFIX_RECEIPT+x}" = "x" ] && [ -n "$SQLITE3_PREFIX_RECEIPT" ] \
    || die "incomplete receipt pin pair: SQLITE3_PREFIX_RECEIPT is missing or empty"
  [ "${SQLITE3_PREFIX_RECEIPT_SHA256+x}" = "x" ] && [ -n "$SQLITE3_PREFIX_RECEIPT_SHA256" ] \
    || die "incomplete receipt pin pair: SQLITE3_PREFIX_RECEIPT_SHA256 is missing or empty"
  [[ "$SQLITE3_PREFIX_RECEIPT" == /* ]] \
    || die "SQLITE3_PREFIX_RECEIPT must be an absolute path"
  [ -f "$SQLITE3_PREFIX_RECEIPT" ] && [ -r "$SQLITE3_PREFIX_RECEIPT" ] \
    || die "SQLITE3_PREFIX_RECEIPT is not a readable regular file"
  CANON_RECEIPT="$(readlink -f "$SQLITE3_PREFIX_RECEIPT")"
  [ -f "$CANON_RECEIPT" ] && [ -r "$CANON_RECEIPT" ] \
    || die "SQLITE3_PREFIX_RECEIPT must resolve to a readable regular file"
  is_hex64 "$SQLITE3_PREFIX_RECEIPT_SHA256" \
    || die "SQLITE3_PREFIX_RECEIPT_SHA256 must be 64 lowercase hex chars"
  ACTUAL_RECEIPT_SHA256="$(sha256_file "$CANON_RECEIPT")"
  [ "$ACTUAL_RECEIPT_SHA256" = "$SQLITE3_PREFIX_RECEIPT_SHA256" ] \
    || die "SQLITE3_PREFIX_RECEIPT SHA-256 mismatch"
fi

# Fixture pin.
EXPECTED_FIXTURE_SHA256="3a0c5a3493d3519b1c332983067e615c90d53f75d3cd9b160990e8b562c326a3"
[ "$PRE_FIXTURE_SHA256" = "$EXPECTED_FIXTURE_SHA256" ] \
  || die "tests/fixtures.json SHA-256 mismatch: got $PRE_FIXTURE_SHA256"

# Offline formatting, locked clippy lint, and unit/fuzz test suite.
(cd "$REPO_ROOT" && cargo fmt -- --check)
(cd "$REPO_ROOT" && cargo clippy --offline --locked --all-targets -- -D warnings)

TEST_TMP="$WORKDIR/test-tmp"
mkdir -p "$TEST_TMP"
chmod 0700 "$TEST_TMP"
(cd "$REPO_ROOT" && TMPDIR="$TEST_TMP" cargo test --offline --locked)

# Offline locked release build.
(cd "$REPO_ROOT" && cargo build --offline --locked --release --bin bt-audit)
BIN="$CARGO_TARGET_DIR/release/bt-audit"
[ -f "$BIN" ] && [ -x "$BIN" ] || die "expected release binary missing or non-executable: $BIN"

# Dynamic link proof (ldd) & zero-bundled-SQLite check (nm).
env -u LD_LIBRARY_PATH ldd "$BIN" >"$WORKDIR/ldd.txt"

LIB_PATH="$(python3 -I -B - "$WORKDIR/ldd.txt" <<'PY'
import re, sys
lines = open(sys.argv[1], "r", encoding="utf-8", errors="replace").read().splitlines()
for line in lines:
    if "not found" in line:
        sys.stderr.write(f"unresolved shared library in ldd output: {line}\n")
        sys.exit(1)
matches = []
for line in lines:
    m = re.match(r"^\s*libsqlite3\.so\.0\s*=>\s*(\S+)\s*\(", line)
    if m:
        matches.append(m.group(1))
if len(matches) != 1 or not matches[0].startswith("/"):
    sys.stderr.write(f"expected single absolute libsqlite3.so.0 entry in ldd output, got {matches!r}\n")
    sys.exit(1)
print(matches[0])
PY
)" || die "ldd validation failed"

RESOLVED_SO="$(readlink -f "$LIB_PATH")"
[ -f "$RESOLVED_SO" ] && [ -r "$RESOLVED_SO" ] \
  || die "resolved libsqlite3 runtime is not a readable regular file"
if is_inside_dir "$RESOLVED_SO" "$REPO_ROOT" || is_inside_dir "$RESOLVED_SO" "$WORKDIR"; then
  die "resolved libsqlite3 runtime must reside outside repository and workdir"
fi
[[ "$RESOLVED_SO" =~ ^/(usr/)?lib/.*libsqlite3\.so\.0(\.[0-9]+)*$ ]] \
  || die "resolved libsqlite3 runtime path does not match system library pattern: $RESOLVED_SO"
[ "$RESOLVED_SO" = "$CANON_LIB_SO" ] \
  || die "ldd resolved libsqlite3 ($RESOLVED_SO) != SQLITE3_LIB_DIR/libsqlite3.so ($CANON_LIB_SO)"

RESOLVED_SO_SHA256="$(sha256_file "$RESOLVED_SO")"
if [ "${SQLITE3_RUNTIME_SHA256+x}" = "x" ]; then
  [ "$RESOLVED_SO_SHA256" = "$SQLITE3_RUNTIME_SHA256" ] \
    || die "ldd resolved libsqlite3 SHA-256 mismatch"
fi

RUNTIME_SQLITE_INFO="$(python3 -I -B - "$RESOLVED_SO" <<'PY'
import ctypes, re, sys

so_path = sys.argv[1]
lib = ctypes.CDLL(so_path)
lib.sqlite3_libversion.argtypes = []
lib.sqlite3_libversion.restype = ctypes.c_char_p
lib.sqlite3_libversion_number.argtypes = []
lib.sqlite3_libversion_number.restype = ctypes.c_int

raw_ver = lib.sqlite3_libversion()
if not raw_ver:
    sys.stderr.write("sqlite3_libversion() returned NULL\n")
    sys.exit(1)
ver = raw_ver.decode("ascii", errors="strict")
num = int(lib.sqlite3_libversion_number())
if num < 3037000:
    sys.stderr.write(f"runtime libsqlite3 version {ver} ({num}) < 3.37.0 (3037000)\n")
    sys.exit(1)
m_parts = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", ver)
if not m_parts:
    sys.stderr.write(f"malformed runtime sqlite3_libversion(): {ver!r}\n")
    sys.exit(1)
expected_num = int(m_parts.group(1)) * 1000000 + int(m_parts.group(2)) * 1000 + int(m_parts.group(3))
if expected_num != num:
    sys.stderr.write(f"runtime libsqlite3 version {ver} inconsistent with number {num}\n")
    sys.exit(1)
print(f"{ver}\t{num}")
PY
)" || die "runtime libsqlite3 version validation failed"

IFS=$'\t' read -r RUNTIME_SQLITE_VERSION RUNTIME_SQLITE_VERSION_NUM <<< "$RUNTIME_SQLITE_INFO"
[ -n "$RUNTIME_SQLITE_VERSION" ] && [ -n "$RUNTIME_SQLITE_VERSION_NUM" ] \
  || die "failed parsing runtime libsqlite3 version info"

nm --defined-only "$BIN" >"$WORKDIR/nm-defined.txt"
nm -u "$BIN" >"$WORKDIR/nm-undef.txt"

NM_COUNTS="$(python3 -I -B - "$WORKDIR/nm-defined.txt" "$WORKDIR/nm-undef.txt" <<'PY'
import re, sys
def_lines = open(sys.argv[1], "r", encoding="utf-8", errors="replace").read().splitlines()
und_lines = open(sys.argv[2], "r", encoding="utf-8", errors="replace").read().splitlines()
defined_sqlite = sum(1 for ln in def_lines if re.search(r" [TtWw] sqlite3_", ln))
undef_sqlite = sum(1 for ln in und_lines if re.search(r" U sqlite3_", ln))
if defined_sqlite != 0:
    sys.stderr.write(f"found {defined_sqlite} defined sqlite3_ symbols (bundled SQLite forbidden)\n")
    sys.exit(1)
if undef_sqlite < 1:
    sys.stderr.write("expected >= 1 dynamic undefined sqlite3_ symbols\n")
    sys.exit(1)
print(f"{defined_sqlite}\t{undef_sqlite}")
PY
)" || die "nm SQLite symbol check failed"

IFS=$'\t' read -r DEFINED_SQLITE UNDEF_SQLITE <<< "$NM_COUNTS"

# Two clean tests/accept.py --case all runs with byte-identical transcripts.
for run in 1 2; do
  RUN_TMP="$WORKDIR/run-$run-tmp"
  mkdir -p "$RUN_TMP"
  chmod 0700 "$RUN_TMP"
  env -u LD_LIBRARY_PATH TMPDIR="$RUN_TMP" PYTHONDONTWRITEBYTECODE=1 \
    python3 -I -B "$REPO_ROOT/tests/accept.py" --bin "$BIN" \
      --fixture "$REPO_ROOT/tests/fixtures.json" --case all \
      --transcript-out "$WORKDIR/transcript-$run.jsonl" >"$WORKDIR/summary-$run.json"

  python3 -I -B - "$WORKDIR/summary-$run.json" "$WORKDIR/transcript-$run.jsonl" "$EXPECTED_FIXTURE_SHA256" <<'PY'
import hashlib, json, sys

summary_path, transcript_path, expected_fixture_sha = sys.argv[1:4]
summary = json.load(open(summary_path, "r", encoding="utf-8"))

expected_counts = {
    "witness_commands": 8,
    "fixture_steps": 15,
    "fault_abort_checks": 1,
    "step_history_checks": 45,
    "step_grid_checks": 9282,
    "final_grid_cells": 936,
    "final_grid_values": 230,
    "final_grid_holes": 36,
    "final_grid_absent": 670,
    "final_probes": 29,
    "reject_after_final": 14,
    "post_final_history_checks": 129,
    "wrong_db_checks": 3,
    "contention_bounds_checks": 81,
    "f1_checks": 8,
    "f1_grid_checks": 858,
    "f2_recovery_checks": 10,
    "f3_schema_checks": 22,
    "f4_file_policy_checks": 28,
    "f5_checks": 33,
}

if summary.get("status") != "PASS":
    sys.stderr.write(f"unexpected status: {summary.get('status')!r}\n")
    sys.exit(1)
if summary.get("case") != "all":
    sys.stderr.write(f"unexpected case: {summary.get('case')!r}\n")
    sys.exit(1)
if summary.get("fixture_sha256") != expected_fixture_sha:
    sys.stderr.write(f"unexpected fixture_sha256: {summary.get('fixture_sha256')!r}\n")
    sys.exit(1)
if summary.get("transcript_entries") != 10566:
    sys.stderr.write(f"unexpected transcript_entries: {summary.get('transcript_entries')!r}\n")
    sys.exit(1)
if summary.get("counts") != expected_counts:
    sys.stderr.write(f"counts mismatch: got {summary.get('counts')!r}\n")
    sys.exit(1)

raw = open(transcript_path, "rb").read()
lines = raw.splitlines()
if len(lines) != 10566:
    sys.stderr.write(f"transcript line count {len(lines)} != 10566\n")
    sys.exit(1)
actual_sha = hashlib.sha256(raw).hexdigest()
if actual_sha != summary.get("transcript_sha256"):
    sys.stderr.write(f"transcript sha256 mismatch: {actual_sha} != {summary.get('transcript_sha256')}\n")
    sys.exit(1)
PY
done

cmp -s "$WORKDIR/transcript-1.jsonl" "$WORKDIR/transcript-2.jsonl" \
  || die "transcript-1.jsonl and transcript-2.jsonl are not byte-identical"

TRANSCRIPT_SHA256="$(sha256_file "$WORKDIR/transcript-1.jsonl")"

# Two clean tests/accept_v2.py --suite all runs with byte-identical transcripts.
for run in 1 2; do
  V2_TMP="$WORKDIR/v2-$run-tmp"
  mkdir -p "$V2_TMP"
  chmod 0700 "$V2_TMP"
  env -u LD_LIBRARY_PATH TMPDIR="$V2_TMP" PYTHONDONTWRITEBYTECODE=1 \
    python3 -I -B "$REPO_ROOT/tests/accept_v2.py" --bin "$BIN" --suite all \
      --transcript-out "$WORKDIR/v2-transcript-$run.jsonl" >"$WORKDIR/v2-summary-$run.json"
  python3 -I -B - "$WORKDIR/v2-summary-$run.json" "$WORKDIR/v2-transcript-$run.jsonl" <<'PY'
import hashlib, json, sys
s = json.load(open(sys.argv[1], "r", encoding="utf-8"))
raw = open(sys.argv[2], "rb").read()
if s.get("status") != "PASS":
    sys.stderr.write(f"accept_v2 unexpected status: {s.get('status')!r}\n")
    sys.exit(1)
if hashlib.sha256(raw).hexdigest() != s.get("transcript_sha256"):
    sys.stderr.write("accept_v2 transcript sha256 mismatch\n")
    sys.exit(1)
PY
done
cmp -s "$WORKDIR/v2-transcript-1.jsonl" "$WORKDIR/v2-transcript-2.jsonl" \
  || die "v2-transcript-1.jsonl and v2-transcript-2.jsonl are not byte-identical"
V2_SHA256="$(sha256_file "$WORKDIR/v2-transcript-1.jsonl")"

# Two clean tests/fuzz_cli.py runs with byte-identical transcripts.
for run in 1 2; do
  FZ_TMP="$WORKDIR/fuzz-$run-tmp"
  mkdir -p "$FZ_TMP"
  chmod 0700 "$FZ_TMP"
  env -u LD_LIBRARY_PATH TMPDIR="$FZ_TMP" PYTHONDONTWRITEBYTECODE=1 \
    python3 -I -B "$REPO_ROOT/tests/fuzz_cli.py" --bin "$BIN" --seed 20261230 --campaigns 24 \
      --transcript-out "$WORKDIR/fuzz-transcript-$run.jsonl" >"$WORKDIR/fuzz-summary-$run.json"
  python3 -I -B - "$WORKDIR/fuzz-summary-$run.json" "$WORKDIR/fuzz-transcript-$run.jsonl" <<'PY'
import hashlib, json, sys
s = json.load(open(sys.argv[1], "r", encoding="utf-8"))
raw = open(sys.argv[2], "rb").read()
if s.get("status") != "PASS":
    sys.stderr.write(f"fuzz_cli unexpected status: {s.get('status')!r}\n")
    sys.exit(1)
if hashlib.sha256(raw).hexdigest() != s.get("transcript_sha256"):
    sys.stderr.write("fuzz_cli transcript sha256 mismatch\n")
    sys.exit(1)
PY
done
cmp -s "$WORKDIR/fuzz-transcript-1.jsonl" "$WORKDIR/fuzz-transcript-2.jsonl" \
  || die "fuzz-transcript-1.jsonl and fuzz-transcript-2.jsonl are not byte-identical"
FUZZ_SHA256="$(sha256_file "$WORKDIR/fuzz-transcript-1.jsonl")"

# Offline CPU-only latency benchmark (reports JSON without enforcing flaky default wall-clock ceilings).
BENCH_TMP="$WORKDIR/bench-tmp"
mkdir -p "$BENCH_TMP"
chmod 0700 "$BENCH_TMP"
env -u LD_LIBRARY_PATH TMPDIR="$BENCH_TMP" PYTHONDONTWRITEBYTECODE=1 \
  python3 -I -B "$REPO_ROOT/tests/bench.py" --bin "$BIN" --iters 15 \
    --out "$WORKDIR/bench.json" >/dev/null
python3 -I -B - "$WORKDIR/bench.json" <<'PY'
import json, sys
b = json.load(open(sys.argv[1], "r", encoding="utf-8"))
if b.get("status") != "PASS" or not b.get("eqp_index_verified"):
    sys.stderr.write(f"bench.py failed verification: {b!r}\n")
    sys.exit(1)
PY

# Spotless clone post-check.
[ ! -e "$REPO_ROOT/target" ] && [ ! -L "$REPO_ROOT/target" ] \
  || die "target/ was created inside repository"

python3 -I -B - "$REPO_ROOT" <<'PY'
import os, sys
root = sys.argv[1]
for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
    if dirpath == root and ".git" in dirnames:
        dirnames.remove(".git")
    if dirpath == root and ".git" in filenames:
        filenames.remove(".git")
    for d in dirnames:
        if d == "__pycache__":
            sys.stderr.write(f"found __pycache__ in repo: {os.path.join(dirpath, d)}\n")
            sys.exit(1)
    for f in filenames:
        if f.endswith(".pyc"):
            sys.stderr.write(f"found .pyc file in repo: {os.path.join(dirpath, f)}\n")
            sys.exit(1)
PY

if [ "$IS_GIT_REPO" -eq 1 ]; then
  POST_STATUS="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" status --porcelain=v1 --untracked-files=all --ignored)"
  [ -z "$POST_STATUS" ] || die "repository working tree is dirty after verification"

  POST_HEAD="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" rev-parse --verify 'HEAD^{commit}')"
  [ "$POST_HEAD" = "$PRE_HEAD" ] || die "HEAD changed during verification"
  HEAD_LABEL="${POST_HEAD:0:12}"
else
  snapshot_tree >"$WORKDIR/post-tree.txt" || die "post-check source archive tree validation failed"
  cmp -s "$WORKDIR/pre-tree.txt" "$WORKDIR/post-tree.txt" \
    || die "source archive tree changed during verification"
  HEAD_LABEL="archive"
fi

POST_LOCK_SHA256="$(sha256_file "$REPO_ROOT/Cargo.lock")"
POST_FIXTURE_SHA256="$(sha256_file "$REPO_ROOT/tests/fixtures.json")"

[ "$POST_LOCK_SHA256" = "$PRE_LOCK_SHA256" ] || die "Cargo.lock changed during verification"
[ "$POST_FIXTURE_SHA256" = "$PRE_FIXTURE_SHA256" ] || die "tests/fixtures.json changed during verification"

printf 'PASS: verify.sh head=%s sqlite_header=%s sqlite_runtime=%s runtime_sha256=%s nm_defined=%s nm_undef=%s runs=2x10566 v1_sha256=%s v2_sha256=%s fuzz_sha256=%s bench=ok spotless=true\n' \
  "$HEAD_LABEL" "$HEADER_VERSION" "$RUNTIME_SQLITE_VERSION" "${RESOLVED_SO_SHA256:0:12}" "$DEFINED_SQLITE" "$UNDEF_SQLITE" "${TRANSCRIPT_SHA256:0:12}" "${V2_SHA256:0:12}" "${FUZZ_SHA256:0:12}"
