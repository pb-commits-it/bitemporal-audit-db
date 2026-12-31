#!/usr/bin/env bash
set -euo pipefail
umask 077

export LC_ALL=C
export LANG=C
export TZ=UTC
export CARGO_NET_OFFLINE=true
export PYTHONDONTWRITEBYTECODE=1
export GIT_ALLOW_PROTOCOL=''
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES

die() {
  printf 'FAIL: security.sh: %s\n' "$*" >&2
  exit 1
}

is_hex64() {
  [[ "$1" =~ ^[0-9a-f]{64}$ ]]
}

is_hex40() {
  [[ "$1" =~ ^[0-9a-f]{40}$ ]]
}

sha256_file() {
  sha256sum -- "$1" | awk '{print $1}'
}

is_inside_dir() {
  local child="$1"
  local parent="$2"
  [ "$child" = "$parent" ] || [[ "$child" == "$parent/"* ]]
}

require_abs_exec_file() {
  local var="$1"
  local val="${!var-}"
  [ -n "$val" ] || die "required env var $var is unset or empty"
  [[ "$val" == /* ]] || die "$var must be an absolute path"
  [ -f "$val" ] && [ -x "$val" ] || die "$var must be an executable regular file"
  local canon
  canon="$(readlink -f "$val")"
  [ -f "$canon" ] && [ -x "$canon" ] || die "$var must resolve to an executable regular file"
}

require_abs_dir() {
  local var="$1"
  local val="${!var-}"
  [ -n "$val" ] || die "required env var $var is unset or empty"
  [[ "$val" == /* ]] || die "$var must be an absolute path"
  [ -d "$val" ] || die "$var must be an existing directory"
}

for cmd in git python3 readlink sha256sum mktemp awk chmod; do
  command -v "$cmd" >/dev/null 2>&1 || die "missing required tool on PATH: $cmd"
done

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(readlink -f "$SCRIPT_DIR/..")"

GIT_TOP="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" rev-parse --show-toplevel)" \
  || die "repository root is not a valid git worktree"
[ "$(readlink -f "$GIT_TOP")" = "$REPO_ROOT" ] \
  || die "security.sh must reside inside <repo>/scripts"

IS_SHALLOW="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" rev-parse --is-shallow-repository)"
[ "$IS_SHALLOW" = "false" ] || die "shallow git repositories are rejected"

PRE_STATUS="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" status --porcelain=v1 --untracked-files=all --ignored)"
[ -z "$PRE_STATUS" ] || die "repository working tree is not spotless before security audit"
[ ! -e "$REPO_ROOT/target" ] && [ ! -L "$REPO_ROOT/target" ] \
  || die "pre-existing target/ found inside repository"

PRE_HEAD="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" rev-parse --verify 'HEAD^{commit}')"
[ -f "$REPO_ROOT/Cargo.lock" ] || die "missing Cargo.lock"
[ -f "$REPO_ROOT/Cargo.toml" ] || die "missing Cargo.toml"
PRE_LOCK_SHA256="$(sha256_file "$REPO_ROOT/Cargo.lock")"
PRE_TOML_SHA256="$(sha256_file "$REPO_ROOT/Cargo.toml")"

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

WORKDIR="$(mktemp -d "$CANON_TMP/bt-audit-security.XXXXXX")"
chmod 0700 "$WORKDIR"
WORKDIR="$(readlink -f "$WORKDIR")"
if is_inside_dir "$WORKDIR" "$REPO_ROOT"; then
  die "WORKDIR resolved inside repository root"
fi

# Verify all 7 required fail-closed env vars and binary SHA-256 pins BEFORE invoking any tool.
require_abs_exec_file GITLEAKS_BIN
CANON_GITLEAKS_BIN="$(readlink -f "$GITLEAKS_BIN")"
[ -n "${GITLEAKS_SHA256-}" ] || die "required env var GITLEAKS_SHA256 is unset or empty"
is_hex64 "$GITLEAKS_SHA256" || die "GITLEAKS_SHA256 must be 64 lowercase hex chars"
ACTUAL_GITLEAKS_SHA256="$(sha256_file "$CANON_GITLEAKS_BIN")"
[ "$ACTUAL_GITLEAKS_SHA256" = "$GITLEAKS_SHA256" ] \
  || die "GITLEAKS_BIN SHA-256 mismatch"

require_abs_exec_file CARGO_AUDIT_BIN
CANON_CARGO_AUDIT_BIN="$(readlink -f "$CARGO_AUDIT_BIN")"
[ -n "${CARGO_AUDIT_SHA256-}" ] || die "required env var CARGO_AUDIT_SHA256 is unset or empty"
is_hex64 "$CARGO_AUDIT_SHA256" || die "CARGO_AUDIT_SHA256 must be 64 lowercase hex chars"
ACTUAL_CARGO_AUDIT_SHA256="$(sha256_file "$CANON_CARGO_AUDIT_BIN")"
[ "$ACTUAL_CARGO_AUDIT_SHA256" = "$CARGO_AUDIT_SHA256" ] \
  || die "CARGO_AUDIT_BIN SHA-256 mismatch"

require_abs_dir RUSTSEC_ADVISORY_DB
CANON_ADVISORY_DB="$(readlink -f "$RUSTSEC_ADVISORY_DB")"
[ -n "${RUSTSEC_ADVISORY_DB_HEAD-}" ] || die "required env var RUSTSEC_ADVISORY_DB_HEAD is unset or empty"
is_hex40 "$RUSTSEC_ADVISORY_DB_HEAD" || die "RUSTSEC_ADVISORY_DB_HEAD must be 40 lowercase hex chars"
[ -n "${RUSTSEC_ADVISORY_DB_TREE-}" ] || die "required env var RUSTSEC_ADVISORY_DB_TREE is unset or empty"
is_hex40 "$RUSTSEC_ADVISORY_DB_TREE" || die "RUSTSEC_ADVISORY_DB_TREE must be 40 lowercase hex chars"

verify_advisory_db() {
  local phase="$1"
  local canon_db
  canon_db="$(readlink -f "$RUSTSEC_ADVISORY_DB")"
  [ -d "$canon_db" ] || die "advisory-db ($phase) is not a directory"
  python3 -I -B - "$canon_db" "$phase" <<'PY'
import os, stat, sys
db_path, phase = sys.argv[1], sys.argv[2]
st = os.stat(db_path)
if (stat.S_IMODE(st.st_mode) & 0o222) != 0:
    sys.stderr.write(f"advisory-db ({phase}) must be read-only (mode has write bits)\n")
    sys.exit(1)
if os.geteuid() != 0 and os.access(db_path, os.W_OK):
    sys.stderr.write(f"advisory-db ({phase}) must not be writable\n")
    sys.exit(1)
git_dir = os.path.join(db_path, ".git")
if not os.path.isdir(git_dir):
    sys.stderr.write(f"advisory-db ({phase}) missing .git directory\n")
    sys.exit(1)
if (stat.S_IMODE(os.stat(git_dir).st_mode) & 0o222) != 0:
    sys.stderr.write(f"advisory-db .git ({phase}) must be read-only\n")
    sys.exit(1)
PY
  local db_top
  db_top="$(git --no-optional-locks --no-replace-objects -C "$canon_db" rev-parse --show-toplevel)" \
    || die "advisory-db ($phase) is not a valid git repository"
  [ "$(readlink -f "$db_top")" = "$canon_db" ] \
    || die "advisory-db ($phase) path is not repository root"
  local db_status
  db_status="$(git --no-optional-locks --no-replace-objects -C "$canon_db" status --porcelain=v1 --untracked-files=all --ignored)"
  [ -z "$db_status" ] || die "advisory-db ($phase) working tree is not clean"
  local db_head db_tree
  db_head="$(git --no-optional-locks --no-replace-objects -C "$canon_db" rev-parse --verify 'HEAD^{commit}')"
  db_tree="$(git --no-optional-locks --no-replace-objects -C "$canon_db" rev-parse --verify 'HEAD^{tree}')"
  [ "$db_head" = "$RUSTSEC_ADVISORY_DB_HEAD" ] \
    || die "advisory-db ($phase) HEAD mismatch: got $db_head"
  [ "$db_tree" = "$RUSTSEC_ADVISORY_DB_TREE" ] \
    || die "advisory-db ($phase) HEAD^{tree} mismatch: got $db_tree"
}

verify_advisory_db "pre-flight"

# Stage 1: Anti-suppression & redacted gitleaks (git --all + dir).
if [ "${GITLEAKS_CONFIG+x}" = "x" ]; then
  die "GITLEAKS_CONFIG override is forbidden"
fi
if [ "${GITLEAKS_CONFIG_TOML+x}" = "x" ]; then
  die "GITLEAKS_CONFIG_TOML override is forbidden"
fi

python3 -I -B - "$REPO_ROOT" <<'PY'
import os, pathlib, re, subprocess, sys

repo = sys.argv[1]
forbidden_names = {".gitleaks.toml", ".gitleaksignore"}
allow_pat = re.compile(rb"gitleaks" rb":" rb"allow", re.IGNORECASE)

# 1. Working tree anti-suppression checks (excluding top-level .git).
for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
    if dirpath == repo and ".git" in dirnames:
        dirnames.remove(".git")
    if dirpath == repo and ".git" in filenames:
        filenames.remove(".git")
    for name in list(dirnames) + list(filenames):
        if name.lower() in forbidden_names:
            rel = os.path.relpath(os.path.join(dirpath, name), repo)
            sys.stderr.write(f"forbidden gitleaks override in working tree: {rel}\n")
            sys.exit(1)
    for fn in filenames:
        full = os.path.join(dirpath, fn)
        if os.path.islink(full):
            rel = os.path.relpath(full, repo)
            sys.stderr.write(f"unexpected symlink in repository working tree: {rel}\n")
            sys.exit(1)
        data = open(full, "rb").read()
        if allow_pat.search(data):
            rel = os.path.relpath(full, repo)
            sys.stderr.write(f"forbidden inline gitleaks allow suppression in working tree: {rel}\n")
            sys.exit(1)

# 2. Full git history (--all) anti-suppression checks.
git_base = ["git", "--no-optional-locks", "--no-replace-objects", "-C", repo]
commits_raw = subprocess.run(
    git_base + ["rev-list", "--all"],
    check=True, capture_output=True, text=True,
).stdout.splitlines()
if not commits_raw:
    sys.stderr.write("git rev-list --all returned zero commits\n")
    sys.exit(1)

for commit in commits_raw:
    tree_out = subprocess.run(
        git_base + ["ls-tree", "-r", "--full-tree", "--name-only", "-z", commit],
        check=True, capture_output=True,
    ).stdout
    for raw_path in tree_out.split(b"\x00"):
        if not raw_path:
            continue
        path_str = raw_path.decode("utf-8", errors="surrogateescape")
        for part in pathlib.PurePosixPath(path_str).parts:
            if part.lower() in forbidden_names:
                sys.stderr.write(f"forbidden gitleaks override in git history ({commit[:12]}): {path_str}\n")
                sys.exit(1)

objs_raw = subprocess.run(
    git_base + ["rev-list", "--all", "--objects"],
    check=True, capture_output=True, text=True,
).stdout.splitlines()
oids = []
seen = set()
for line in objs_raw:
    oid = line.split(" ", 1)[0].strip()
    if oid and oid not in seen:
        seen.add(oid)
        oids.append(oid)

type_proc = subprocess.run(
    git_base + ["cat-file", "--batch-check=%(objecttype) %(objectname)"],
    input="\n".join(oids) + "\n",
    check=True, capture_output=True, text=True,
)
blob_oids = []
for line in type_proc.stdout.splitlines():
    parts = line.split(" ", 1)
    if len(parts) == 2 and parts[0] == "blob":
        blob_oids.append(parts[1])

for oid in blob_oids:
    blob_data = subprocess.run(
        git_base + ["cat-file", "blob", oid],
        check=True, capture_output=True,
    ).stdout
    if allow_pat.search(blob_data):
        sys.stderr.write(f"forbidden inline gitleaks allow suppression in git blob {oid[:12]}\n")
        sys.exit(1)
PY

: > "$WORKDIR/empty-ignore"
chmod 0600 "$WORKDIR/empty-ignore"

TOTAL_COMMITS="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" rev-list --all --count)"
[ "$TOTAL_COMMITS" -ge 1 ] || die "expected >= 1 commit in repository"

git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" -c core.quotePath=true \
  log --all --numstat --format='COMMIT %H' >"$WORKDIR/git-numstat.txt"

EXPECTED_COMMITS="$(python3 -I -B - "$WORKDIR/git-numstat.txt" "$TOTAL_COMMITS" <<'PY'
import re, sys

lines = open(sys.argv[1], "r", encoding="utf-8", errors="replace").read().splitlines()
total_expected = int(sys.argv[2])
commit_re = re.compile(r"^COMMIT ([0-9a-f]{40})$")
seen = set()
current = None
has_text_diff = False
diff_commits = 0

for line in lines:
    m_commit = commit_re.match(line)
    if m_commit:
        if current is not None and has_text_diff:
            diff_commits += 1
        current = m_commit.group(1)
        seen.add(current)
        has_text_diff = False
        continue
    if not line.strip():
        continue
    parts = line.split("\t", 2)
    if len(parts) == 3:
        added, deleted, _ = parts
        if added != "-" and deleted != "-":
            if int(added) > 0 or int(deleted) > 0:
                has_text_diff = True

if current is not None and has_text_diff:
    diff_commits += 1

if len(seen) != total_expected:
    sys.stderr.write(f"commit count mismatch between rev-list ({total_expected}) and log ({len(seen)})\n")
    sys.exit(1)
if diff_commits < 1:
    sys.stderr.write("expected >= 1 diff-bearing commit\n")
    sys.exit(1)
print(diff_commits)
PY
)" || die "failed computing diff-bearing commit count"

emit_redacted_gitleaks_failure() {
  local mode="$1"
  local rc="$2"
  local report="$3"
  python3 -I -B - "$mode" "$rc" "$report" <<'PY' >&2
import json, os, sys
mode, rc, report = sys.argv[1], sys.argv[2], sys.argv[3]
findings = []
if os.path.isfile(report):
    try:
        parsed = json.load(open(report, "r", encoding="utf-8"))
        if isinstance(parsed, list):
            findings = parsed
    except Exception:
        findings = []
sys.stderr.write(f"FAIL: security.sh: gitleaks {mode} failed (rc={rc}, findings={len(findings)}, raw output redacted)\n")
for idx, item in enumerate(findings[:10], 1):
    if isinstance(item, dict):
        rule = str(item.get("RuleID", "unknown"))
        file_p = str(item.get("File", ""))
        line_no = str(item.get("StartLine", ""))
        commit = str(item.get("Commit", ""))[:12]
        sys.stderr.write(f"  finding[{idx}]: rule={rule} file={file_p} line={line_no} commit={commit} secret=REDACTED\n")
PY
  exit 1
}

set +e
"$CANON_GITLEAKS_BIN" git --log-opts="--all" --redact=100 \
  --ignore-gitleaks-allow --gitleaks-ignore-path "$WORKDIR/empty-ignore" \
  --no-banner --no-color --log-level info --exit-code 1 \
  --report-format json --report-path "$WORKDIR/gl-git.json" \
  "$REPO_ROOT" >"$WORKDIR/gl-git.log" 2>&1
GL_GIT_RC=$?
set -e

if [ "$GL_GIT_RC" -ne 0 ]; then
  emit_redacted_gitleaks_failure "git" "$GL_GIT_RC" "$WORKDIR/gl-git.json"
fi

GL_GIT_INFO="$(python3 -I -B - "$WORKDIR/gl-git.log" "$WORKDIR/gl-git.json" "$EXPECTED_COMMITS" <<'PY'
import json, re, sys

log_text = open(sys.argv[1], "r", encoding="utf-8", errors="replace").read()
report = json.load(open(sys.argv[2], "r", encoding="utf-8"))
expected_commits = int(sys.argv[3])

if report != []:
    sys.stderr.write(f"gitleaks git report is non-empty ({len(report)} entries, redacted)\n")
    sys.exit(1)

m_commits = re.search(r"INF\s+(\d+)\s+commits scanned\.", log_text)
m_bytes = re.search(r"INF\s+scanned\s+~(\d+)\s+bytes", log_text)
m_clean = re.search(r"INF\s+no leaks found\b", log_text)

if not m_commits or not m_bytes or not m_clean:
    sys.stderr.write("gitleaks git log missing expected INF summary lines\n")
    sys.exit(1)

scanned_commits = int(m_commits.group(1))
scanned_bytes = int(m_bytes.group(1))

if scanned_commits < 1 or scanned_commits != expected_commits:
    sys.stderr.write(f"gitleaks git scanned {scanned_commits} commits, expected {expected_commits}\n")
    sys.exit(1)
if scanned_bytes < 1:
    sys.stderr.write(f"gitleaks git scanned {scanned_bytes} bytes (< 1)\n")
    sys.exit(1)

print(f"{scanned_commits}\t{scanned_bytes}")
PY
)" || die "gitleaks git verification failed"

IFS=$'\t' read -r SCANNED_COMMITS GIT_SCANNED_BYTES <<< "$GL_GIT_INFO"

# Copy non-.git working tree into WORKDIR/wt and compute exact file & byte counts.
mkdir -p "$WORKDIR/wt"
chmod 0700 "$WORKDIR/wt"

WT_INFO="$(python3 -I -B - "$REPO_ROOT" "$WORKDIR/wt" <<'PY'
import os, shutil, sys

src_root, dst_root = sys.argv[1], sys.argv[2]
wt_files = 0
wt_bytes = 0

for dirpath, dirnames, filenames in os.walk(src_root, followlinks=False):
    if dirpath == src_root and ".git" in dirnames:
        dirnames.remove(".git")
    if dirpath == src_root and ".git" in filenames:
        filenames.remove(".git")
    rel_dir = os.path.relpath(dirpath, src_root)
    target_dir = dst_root if rel_dir == "." else os.path.join(dst_root, rel_dir)
    os.makedirs(target_dir, exist_ok=True)
    for fn in filenames:
        src = os.path.join(dirpath, fn)
        dst = os.path.join(target_dir, fn)
        if os.path.islink(src):
            sys.stderr.write(f"unexpected symlink in repository working tree: {os.path.relpath(src, src_root)}\n")
            sys.exit(1)
        shutil.copy2(src, dst)
        wt_files += 1
        wt_bytes += os.path.getsize(dst)

if wt_files < 1 or wt_bytes < 1:
    sys.stderr.write(f"unexpected empty working tree: files={wt_files} bytes={wt_bytes}\n")
    sys.exit(1)
print(f"{wt_files}\t{wt_bytes}")
PY
)" || die "failed staging working tree copy for gitleaks dir"

IFS=$'\t' read -r WT_FILES WT_BYTES <<< "$WT_INFO"

set +e
"$CANON_GITLEAKS_BIN" dir --redact=100 \
  --ignore-gitleaks-allow --gitleaks-ignore-path "$WORKDIR/empty-ignore" \
  --no-banner --no-color --log-level info --exit-code 1 \
  --report-format json --report-path "$WORKDIR/gl-dir.json" \
  "$WORKDIR/wt" >"$WORKDIR/gl-dir.log" 2>&1
GL_DIR_RC=$?
set -e

if [ "$GL_DIR_RC" -ne 0 ]; then
  emit_redacted_gitleaks_failure "dir" "$GL_DIR_RC" "$WORKDIR/gl-dir.json"
fi

DIR_SCANNED_BYTES="$(python3 -I -B - "$WORKDIR/gl-dir.log" "$WORKDIR/gl-dir.json" "$WT_BYTES" <<'PY'
import json, re, sys

log_text = open(sys.argv[1], "r", encoding="utf-8", errors="replace").read()
report = json.load(open(sys.argv[2], "r", encoding="utf-8"))
expected_bytes = int(sys.argv[3])

if report != []:
    sys.stderr.write(f"gitleaks dir report is non-empty ({len(report)} entries, redacted)\n")
    sys.exit(1)

m_bytes = re.search(r"INF\s+scanned\s+~(\d+)\s+bytes", log_text)
m_clean = re.search(r"INF\s+no leaks found\b", log_text)
if not m_bytes or not m_clean:
    sys.stderr.write("gitleaks dir log missing expected INF summary lines\n")
    sys.exit(1)

scanned_bytes = int(m_bytes.group(1))
if scanned_bytes != expected_bytes:
    sys.stderr.write(f"gitleaks dir scanned {scanned_bytes} bytes, expected {expected_bytes}\n")
    sys.exit(1)

print(scanned_bytes)
PY
)" || die "gitleaks dir verification failed"

# Stage 2: Locked 8-crate Cargo.lock, non-bundled rusqlite 0.44.0, no build.rs, zero unsafe in src/.
python3 -I -B - "$REPO_ROOT" <<'PY'
import hashlib, os, re, sys, tomllib

repo = sys.argv[1]
expected_lock_sha = "e7a88ca60decd986688b7d069f40769c9b7882548d878d555792685d5497e565"
expected_toml_sha = "c6c818f0242201e3b90b4001074601f134dd2ec28517743a428c9f0314ffdbc2"

# 1. Cargo.lock exact pin & structure.
lock_path = os.path.join(repo, "Cargo.lock")
lock_bytes = open(lock_path, "rb").read()
lock_sha = hashlib.sha256(lock_bytes).hexdigest()
if lock_sha != expected_lock_sha:
    sys.stderr.write(f"Cargo.lock SHA-256 mismatch: {lock_sha}\n")
    sys.exit(1)

lock_text = lock_bytes.decode("utf-8", errors="strict")
lock_data = tomllib.loads(lock_text)
pkgs = lock_data.get("package")
if not isinstance(pkgs, list) or len(pkgs) != 9:
    sys.stderr.write(f"expected exactly 9 [[package]] stanzas in Cargo.lock, got {len(pkgs) if isinstance(pkgs, list) else type(pkgs)}\n")
    sys.exit(1)

expected_pkgs = {
    ("bitemporal-audit-db", "0.2.0"),
    ("bitflags", "2.13.2"),
    ("fallible-iterator", "0.3.0"),
    ("fallible-streaming-iterator", "0.1.9"),
    ("libsqlite3-sys", "0.41.0"),
    ("pkg-config", "0.3.34"),
    ("rusqlite", "0.44.0"),
    ("smallvec", "1.16.7"),
    ("vcpkg", "0.2.15"),
}
actual_pkgs = {(p.get("name"), p.get("version")) for p in pkgs}
if actual_pkgs != expected_pkgs:
    sys.stderr.write(f"Cargo.lock package set mismatch: {sorted(actual_pkgs)!r}\n")
    sys.exit(1)

for forbidden in ("cc", "bindgen", "sqlite3-src", "bundled"):
    if any(p.get("name") == forbidden for p in pkgs) or re.search(rf"\b{re.escape(forbidden)}\b", lock_text):
        sys.stderr.write(f"forbidden entry {forbidden!r} in Cargo.lock\n")
        sys.exit(1)

# 2. Cargo.toml exact pin & non-bundled check.
toml_path = os.path.join(repo, "Cargo.toml")
toml_bytes = open(toml_path, "rb").read()
toml_sha = hashlib.sha256(toml_bytes).hexdigest()
if toml_sha != expected_toml_sha:
    sys.stderr.write(f"Cargo.toml SHA-256 mismatch: {toml_sha}\n")
    sys.exit(1)

toml_text = toml_bytes.decode("utf-8", errors="strict")
toml_data = tomllib.loads(toml_text)
deps = toml_data.get("dependencies")
if deps != {"rusqlite": {"version": "0.44.0", "default-features": False}}:
    sys.stderr.write(f"unexpected Cargo.toml dependencies: {deps!r}\n")
    sys.exit(1)
pkg_license = toml_data.get("package", {}).get("license")
if pkg_license != "MIT":
    sys.stderr.write(f"unexpected Cargo.toml package.license: {pkg_license!r}\n")
    sys.exit(1)
pkg_msrv = toml_data.get("package", {}).get("rust-version")
if pkg_msrv != "1.89.0":
    sys.stderr.write(f"unexpected Cargo.toml package.rust-version: {pkg_msrv!r}\n")
    sys.exit(1)

for forbidden_key in ("dev-dependencies", "build-dependencies", "patch", "replace", "workspace"):
    if forbidden_key in toml_data:
        sys.stderr.write(f"forbidden section [{forbidden_key}] in Cargo.toml\n")
        sys.exit(1)
if "build" in toml_data.get("package", {}):
    sys.stderr.write("forbidden package.build in Cargo.toml\n")
    sys.exit(1)

for raw_pat in ("bundled", "loadable_extension", "dev-dependencies", "build-dependencies", "[patch", "build ="):
    if raw_pat in toml_text:
        sys.stderr.write(f"forbidden pattern {raw_pat!r} in Cargo.toml\n")
        sys.exit(1)

# 2b. Top-level MIT LICENSE file check.
license_path = os.path.join(repo, "LICENSE")
if not os.path.exists(license_path) or os.path.islink(license_path) or not os.path.isfile(license_path):
    sys.stderr.write("missing or non-regular top-level LICENSE file\n")
    sys.exit(1)
license_bytes = open(license_path, "rb").read()
try:
    license_text = license_bytes.decode("ascii")
except UnicodeDecodeError:
    sys.stderr.write("LICENSE must be pure ASCII\n")
    sys.exit(1)
if "\r" in license_text or not license_text.endswith("\n"):
    sys.stderr.write("LICENSE must use LF line endings and end with a newline\n")
    sys.exit(1)
if not license_text.startswith("MIT License\n") or "Permission is hereby granted, free of charge" not in license_text:
    sys.stderr.write("LICENSE does not contain expected MIT License text\n")
    sys.exit(1)

# 3. No build.rs anywhere in REPO_ROOT (excluding .git), and exact 3 Rust files in src/.
found_rs = []
for dirpath, dirnames, filenames in os.walk(repo, followlinks=False):
    if dirpath == repo and ".git" in dirnames:
        dirnames.remove(".git")
    if dirpath == repo and ".git" in filenames:
        filenames.remove(".git")
    for name in list(dirnames) + list(filenames):
        if name == "build.rs":
            rel = os.path.relpath(os.path.join(dirpath, name), repo)
            sys.stderr.write(f"forbidden build.rs found: {rel}\n")
            sys.exit(1)
    for fn in filenames:
        if fn.endswith(".rs"):
            rel = os.path.relpath(os.path.join(dirpath, fn), repo).replace(os.sep, "/")
            found_rs.append(rel)

expected_rs = ["src/domain.rs", "src/fuzz.rs", "src/hash.rs", "src/main.rs", "src/query.rs", "src/snapshot.rs", "src/store.rs"]
if sorted(found_rs) != expected_rs:
    sys.stderr.write(f"expected exact Rust files {expected_rs!r}, found {sorted(found_rs)!r}\n")
    sys.exit(1)

# 4. Require #![forbid(unsafe_code)] in src/main.rs and zero unsafe across src/**/*.rs.
main_src = open(os.path.join(repo, "src/main.rs"), "r", encoding="utf-8", errors="strict").read()
if "#![forbid(unsafe_code)]" not in main_src:
    sys.stderr.write("missing #![forbid(unsafe_code)] in src/main.rs\n")
    sys.exit(1)
unsafe_re = re.compile(r"\bunsafe\b|(?:allow|warn)\s*\([^)]*\bunsafe_code\b")
for rel in expected_rs:
    src_text = open(os.path.join(repo, rel), "r", encoding="utf-8", errors="strict").read()
    m = unsafe_re.search(src_text)
    if m:
        sys.stderr.write(f"forbidden unsafe match {m.group(0)!r} in {rel}\n")
        sys.exit(1)
PY

# Stage 3: Pinned offline cargo-audit.
verify_advisory_db "pre-audit"

set +e
"$CANON_CARGO_AUDIT_BIN" audit --no-fetch --no-yanked --db "$CANON_ADVISORY_DB" \
  --file "$REPO_ROOT/Cargo.lock" --deny warnings --color never >"$WORKDIR/cargo-audit.log" 2>&1
AUDIT_RC=$?
set -e

if [ "$AUDIT_RC" -ne 0 ]; then
  cat "$WORKDIR/cargo-audit.log" >&2
  die "cargo-audit failed with exit code $AUDIT_RC"
fi

AUDIT_INFO="$(python3 -I -B - "$WORKDIR/cargo-audit.log" <<'PY'
import re, sys

text = open(sys.argv[1], "r", encoding="utf-8", errors="replace").read()
m_loaded = re.search(r"Loaded\s+(\d+)\s+security advisories\b", text)
m_scan = re.search(r"Scanning\s+.*Cargo\.lock\s+for vulnerabilities\s+\((\d+)\s+crate dependencies\)", text)
if not m_loaded or not m_scan:
    sys.stderr.write("cargo-audit output missing expected Loaded/Scanning summary lines\n")
    sys.exit(1)

advisories = int(m_loaded.group(1))
scanned = int(m_scan.group(1))
if advisories < 1:
    sys.stderr.write(f"expected > 0 advisories loaded, got {advisories}\n")
    sys.exit(1)
if scanned != 9:
    sys.stderr.write(f"expected 9 lockfile package entries scanned, got {scanned}\n")
    sys.exit(1)

for bad in ("error:", "warning:", "Vulnerability", "Crate:"):
    if bad in text:
        sys.stderr.write(f"unexpected diagnostic {bad!r} in cargo-audit output\n")
        sys.exit(1)

print(f"{advisories}\t{scanned}")
PY
)" || die "cargo-audit output validation failed"

IFS=$'\t' read -r ADVISORIES_LOADED AUDIT_SCANNED <<< "$AUDIT_INFO"

verify_advisory_db "post-audit"

# Stage 4: Pre-public repository hygiene check.
python3 -I -B "$REPO_ROOT/tests/hygiene.py" --repo "$REPO_ROOT" --mode security-sh >/dev/null \
  || die "Stage 4 repository hygiene check failed"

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

POST_STATUS="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" status --porcelain=v1 --untracked-files=all --ignored)"
[ -z "$POST_STATUS" ] || die "repository working tree is dirty after security audit"

POST_HEAD="$(git --no-optional-locks --no-replace-objects -C "$REPO_ROOT" rev-parse --verify 'HEAD^{commit}')"
POST_LOCK_SHA256="$(sha256_file "$REPO_ROOT/Cargo.lock")"
POST_TOML_SHA256="$(sha256_file "$REPO_ROOT/Cargo.toml")"

[ "$POST_HEAD" = "$PRE_HEAD" ] || die "HEAD changed during security audit"
[ "$POST_LOCK_SHA256" = "$PRE_LOCK_SHA256" ] || die "Cargo.lock changed during security audit"
[ "$POST_TOML_SHA256" = "$PRE_TOML_SHA256" ] || die "Cargo.toml changed during security audit"

printf 'PASS: security.sh head=%s commits_scanned=%s/%s total_commits=%s git_bytes=%s dir_files=%s dir_bytes=%s/%s crates=8(lock_entries=%s) advisories=%s vulnerabilities=0 spotless=true\n' \
  "${POST_HEAD:0:12}" "$SCANNED_COMMITS" "$EXPECTED_COMMITS" "$TOTAL_COMMITS" "$GIT_SCANNED_BYTES" "$WT_FILES" "$DIR_SCANNED_BYTES" "$WT_BYTES" "$AUDIT_SCANNED" "$ADVISORIES_LOADED"
