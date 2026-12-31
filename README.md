# `bt-audit` (`bitemporal-audit-db` v0.2.0)

Offline local Rust CLI (`#![forbid(unsafe_code)]`, MSRV `1.89.0`) storing synthetic civil-day plan labels over half-open proleptic Gregorian intervals `[lo, hi)` (`0001-01-01`..`9999-12-31`, or open-ended `inf`) indexed by per-tenant committed knowledge cut (`0..=64`) in a local SQLite `STRICT` file (`application_id = 0x42544131`, `user_version = 1` or additive `user_version = 2`). Synthetic identifiers only; no server, network, billing logic, or implicit latest cut.

![2D Bitemporal Plane](docs/bitemporal-plane.svg)

![v0.2.0 Architecture](docs/architecture-v02.svg)

## CLI Grammar & Exit Codes

One positional command per process; every argument must be `1..=64` visible ASCII bytes (`0x21..=0x7E`, no whitespace):

```text
bt-audit <DB> init
bt-audit <DB> put <TENANT> <REQUEST> <STAMP> <KEY> <LO> <HI> <TAG>
bt-audit <DB> get <TENANT> <KEY> <DAY> <CUT>
bt-audit <DB> history <TENANT>
bt-audit <DB> coalesce <TENANT> <KEY> <CUT>
bt-audit <DB> fk-check <TENANT> <CHILD_KEY> <PARENT_KEY> <CUT>
bt-audit <DB> put-fk <TENANT> <REQUEST> <STAMP> <KEY> <LO> <HI> <TAG> <PARENT_KEY>
bt-audit <DB> journal <TENANT> <MODE>
bt-audit <DB> verify-chain <TENANT> [<CUT>] <EXPECTED_HASH>
bt-audit <DB> diff <TENANT> <KEY> <CUT_A> <CUT_B>
bt-audit <DB> query <TENANT> <KEY_SPEC> <FROM_DAY> <TO_DAY> <TAG_SPEC> <CUT> <FORMAT>
bt-audit <DB> export <SNAP>
bt-audit <DB> import <SNAP> [--expect-sha256 <HEX64>]
bt-audit <DB> compact
```

- **Tokens:**
  - `DB` = `<ID>.db` basename (no path separators); `SNAP` = `<ID>.snap` basename (no path separators).
  - `ID` (`TENANT`, `REQUEST`, `KEY`, `CHILD_KEY`, `PARENT_KEY`, file stems) = `[a-z][a-z0-9_]{0,15}`.
  - `TAG` = `[A-Z]{1,8}` (reserved `HOLE` asserts explicit absence of a plan, distinct from unknown `ABSENT`).
  - `KEY_SPEC` = `ALL` (shell-safe wildcard outside `ID`) or `<ID>`; `TAG_SPEC` = `all` | `nohole` (shell-safe lowercase tokens outside `TAG`) or `<TAG>`.
  - `STAMP` = `YYYY-MM-DDThh:mm:ssZ` (valid proleptic Gregorian UTC timestamp, nondecreasing per tenant).
  - `LO`, `DAY`, `FROM_DAY` = `YYYY-MM-DD` (`0001-01-01`..`9999-12-31`); `HI`, `TO_DAY` = `YYYY-MM-DD` (`LO < HI`) or `inf`.
  - `CUT`, `CUT_A`, `CUT_B` = canonical decimal integer `0..=64` (no leading zeros except `0`).
  - `HEX64`, `EXPECTED_HASH` = exact 64 lowercase hexadecimal characters `[0-9a-f]{64}`.
  - `MODE` = `all` | `backdates`; `FORMAT` = `text` | `json` | `plan`.
- **Stdout protocol:**
  - `init` -> `OK`
  - `put` / `put-fk` -> `OK <n>` (new commit) or `REPLAY <n>` (exact idempotent replay of `REQUEST`, including `put` vs `put-fk` and `PARENT_KEY`)
  - `get` -> `VALUE <TAG> <origin>`, `HOLE <origin>`, or `ABSENT`
  - `history` -> `H <tenant> <head>`, event lines `T <n> <request> <stamp> <key> <lo> <hi> <tag>`, and segment lines `R <born> <dead|inf> <key> <lo> <hi> <tag> <origin>`
  - `coalesce` -> `COALESCE <tenant> <key> <cut> <count>` + merged lines `M <lo> <hi> <tag> <min_origin> <max_origin> <seg_count>` (merges touching equal-tag spans across distinct origins while keeping `HOLE` distinct from `ABSENT`)
  - `fk-check` -> `OK` or `VIOLATIONS <k>` + minimal disjoint `V <lo> <hi> <child_tag> <ABSENT|HOLE>` lines
  - `journal` -> `J <tenant> <head> <head_hash>` + `E <n> <class> <stamp> <key> <lo> <hi> <tag> <closed> <born> <entry_hash>` (`BACKDATE_CORRECTION`, `BACKDATE_INSERT`, `PROSPECTIVE_CORRECTION`, `FORWARD_INSERT`)
  - `verify-chain` -> `OK <target_cut> <target_hash>` (4-arg verifies current head; 5-arg verifies any immutable prefix anchor `0 <= cut <= head`)
  - `diff` -> `DIFF <tenant> <key> <cut_a> <cut_b> <count>` + `D <lo> <hi> <old_state> -> <new_state>` (`ABSENT`, `HOLE:<o>`, `VALUE:<tag>:<o>`; compares full `(tag, origin)` provenance)
  - `query` -> `text`: `Q ...` + `S <key> <born> <dead|inf> <lo> <hi|inf> <tag> <origin>`; `json`: canonical sorted-key RFC 8259 ASCII JSON (`schema = "bt-audit/query/v2"`); `plan`: `PLAN <strategy> <index>` + `EQP <detail>`
  - `export` / `import` -> `OK <tenants> <events> <segments> <body_sha256>`
  - `compact` -> `OK <pre_pages> <post_pages> <freelist_reclaimed> <state_digest>`
- **Exit codes & stderr (`ERR <CODE>`):**
  - `0`: success
  - `2`: CLI/field validation (`USAGE`, `ID`, `STAMP`, `DATE`, `TAG`, `CUT`, `RANGE`, `HASH`)
  - `3`: file/format/semantic refusal (`EXISTS`, `MISSING`, `FORMAT`, `FUTURE`, `REUSE`, `CLOCK`, `LIMIT`, `REFINT`)
  - `4`: invariant/tamper/contention/storage error (`STATE`, `TAMPER`, `BUSY`, `STORE`)

## Additive `v2` Preventive Temporal Foreign Keys

- Databases stay at `user_version = 1` (`events`, `segments`) until the first committed `put-fk`.
- On the first committed `put-fk`, `bt-audit` atomically applies `src/v2.sql` (`STRICT` tables `temporal_fks` and `event_fks` plus four immutability triggers) and sets `PRAGMA user_version = 2` inside `BEGIN IMMEDIATE`. If the first `put-fk` fails (`ERR REFINT` or any other error), both the write and schema upgrade roll back cleanly to `user_version = 1`.
- **Temporal FK edges are permanent:** Registered `temporal_fks` rows are append-only and immutable (they can never be dropped or modified). On every subsequent `put` or `put-fk` in a `user_version = 2` database, every registered edge referencing the written key as either child or parent is re-verified before `COMMIT` (`ERR REFINT` on violation). To truncate or end coverage on a parent interval, assert `HOLE` over the dependent child interval(s) first, then assert `HOLE` on the parent.

## Synthetic Worked Example

Run inside an owner-only working directory (`0700`):

```sh
bt-audit demo.db init
# OK
bt-audit demo.db put a r1 2026-03-10T09:00:00Z p 2026-03-01 2026-04-01 PLAN
# OK 1
bt-audit demo.db put-fk a r2 2026-03-12T09:00:00Z c 2026-03-10 2026-03-20 SUB p
# OK 2
bt-audit demo.db put a r3 2026-03-15T09:00:00Z c 2026-03-20 2026-03-25 SUB
# OK 3
bt-audit demo.db coalesce a c 3
# COALESCE a c 3 1
# M 2026-03-10 2026-03-25 SUB 2 3 2

# Preventive FK rejects parent HOLE while child is active:
bt-audit demo.db put a r4 2026-03-16T09:00:00Z p 2026-03-14 2026-03-18 HOLE
# stderr: ERR REFINT (exit 3)

# Releasing child coverage with HOLE allows parent HOLE:
bt-audit demo.db put a r4 2026-03-16T09:00:00Z c 2026-03-14 2026-03-18 HOLE
# OK 4
bt-audit demo.db put a r5 2026-03-17T09:00:00Z p 2026-03-14 2026-03-18 HOLE
# OK 5

# Retroactive journal, prefix-immutable SHA-256 chain, diff, and indexed query:
bt-audit demo.db journal a backdates
bt-audit demo.db diff a c 2 4
bt-audit demo.db query a ALL 2026-03-01 inf nohole 5 json

# Deterministic snapshot export, out-of-band pinned import, and in-place VACUUM compact:
bt-audit demo.db export backup.snap
bt-audit restored.db import backup.snap --expect-sha256 <body_sha256>
bt-audit restored.db compact
```

## Storage Policy, Durability & Recovery

- **File policy:** Run in an owner-only local directory (`0700`). `init`, `export`, and `import` reject pre-existing targets, `.tmp` files, symlinks, and SQLite sidecars (`-journal`/`-wal`/`-shm`) with `ERR EXISTS` (exit `3`), create files atomically via `O_CREAT | O_EXCL | O_NOFOLLOW` mode `0600`, and flush file + parent directory metadata (`fsync`). Non-`init` DB opens verify `lstat` single-link regular non-symlink (`nlink == 1`) and open with `SQLITE_OPEN_NOFOLLOW` (without `SQLITE_OPEN_CREATE` or `SQLITE_OPEN_URI`). Untrusted `.snap` reads use `lstat` -> `O_NOFOLLOW | O_NONBLOCK` -> `fstat` regular single-link `<= 262,144` bytes -> bounded `take(262,145)`.
- **SQLite settings & linkage:** `DELETE` journal mode, `synchronous = FULL`, `foreign_keys = ON`, `busy_timeout = 0`, `trusted_schema = OFF`, `defensive = ON`, `page_size = 4096`, `max_page_count = 4096` (16 MiB main-file cap), no loadable extensions, dynamically linked system `libsqlite3.so.0` (`>= 3.37.0`, non-bundled `rusqlite 0.44.0`). `compact` runs crash-safe in-place `VACUUM` on the same inode (zero `SQLITE_READONLY_DBMOVED` on pre-opened connections) and returns retryable `ERR BUSY` (exit `4`) if a valid concurrent commit advanced tenant heads while preserving every pre-existing tenant's chain prefix.
- **Durability note:** `DELETE` journal mode with `synchronous = FULL` guarantees SQLite consistency on crash/power loss, but a power loss immediately after journal unlink (before parent-directory metadata reaches non-volatile storage) can revert the last acknowledged commit. Callers publishing an out-of-band hash-chain anchor immediately after `OK <n>` should `fsync` the parent directory first.
- **Snapshot corruption vs tamper:** Embedded `SHA256` and per-tenant `chain_hash` inside `.snap` files detect accidental corruption (`ERR FORMAT`, exit `3`); cryptographic tamper detection requires pinning an out-of-band digest via `import <SNAP> --expect-sha256 <HEX64>` (`ERR TAMPER`, exit `4` on mismatch).
- **Hot-journal recovery vs `ERR EXISTS` cleanup (CRITICAL):**
  - If a writer crashes leaving a `-journal` next to an **existing live `<DB>`**, that file is a **hot rollback journal** and must **NEVER** be deleted. Read-only commands (`get`, `history`, `journal`, `verify-chain`, `diff`, `query`, `export`) and `compact` return `ERR STORE` (exit `4`) until a writable **same-request `put` or `put-fk`** reconciles the journal (`OK <n>` or `REPLAY <n>`).
  - Leftover `<DB>-journal`, `<DB>-wal`, `<DB>-shm`, and `<DB>.tmp` (with its own sidecars such as `<DB>.tmp-journal`) may be deleted **ONLY when `<DB>` itself is gone** (for example, after removing a damaged `<DB>` before running `import`, or cleaning up an interrupted `import`/`export` before retrying).
  - If a crash occurs during `export` or `import` in the narrow window between `hard_link("<target>.tmp", "<target>")` and `unlink("<target>.tmp")`, `<target>` temporarily has `nlink == 2` and `bt-audit` fails closed with `ERR FORMAT`. Remove the duplicate `<target>.tmp` to restore `nlink == 1` on the complete `fsync`ed `<target>`.
- **Schema compatibility & rollback policy:** `user_version = 1` databases remain 100% compatible with `v0.1.0`. `user_version = 2` databases (created by `put-fk`) fail closed on `v0.1.0` with `ERR FORMAT` and must be recovered via forward-fix rather than downgrading binaries. Any forward-only git rollback on `main` keeps `v0.2.0`'s linear-history `tests/hygiene.py` so `--publish-clone` continues validating linear history, UTC `+0000` timestamps, SSH signatures, and full historical blobs without waiving checks.
- **Hard bounds:** `<= 8` tenants, `<= 64` puts/tenant, `<= 512` events, `<= 1,536` segments, `<= 128` live segments/tenant, `<= 32 KiB` CLI stdout, `<= 256 KiB` snapshot size. Tenant IDs scope data only and do not provide authorization.

## Offline Verification, Benchmarks & Security

Both scripts require a spotless checkout with no pre-existing `target/` (`scripts/verify.sh` also supports clean `.git`-less archive exports; `scripts/security.sh` requires a non-shallow git repository), fail closed on missing/relative/mismatched env vars, write build/temp artifacts strictly outside the repo, and leave the checkout clean.

**Prerequisites:** `git`, `cargo`/`rustc` (`>= 1.89.0`, `rustfmt`, `clippy`, offline crate cache), `pkg-config`, `ldd`, `nm`, `python3` (`>= 3.11`, `sqlite3 >= 3.37.0`), a local SQLite dev prefix (`sqlite3.h`, `sqlite3.pc`, `libsqlite3.so` -> system `libsqlite3.so.0`), and offline `gitleaks`, `cargo-audit`, and a clean read-only RustSec `advisory-db` checkout.

```sh
# 1. Offline fmt, clippy, cargo test, release build, ldd/nm proof,
#    2x v0.1 oracle, 2x v0.2 oracle, 2x CLI fuzz, and latency benchmark
export SQLITE3_INCLUDE_DIR="<path-to-sqlite-prefix>/include"
export SQLITE3_LIB_DIR="<path-to-sqlite-prefix>/lib"
export PKG_CONFIG_LIBDIR="<path-to-sqlite-prefix>/lib/pkgconfig"
export PKG_CONFIG_PATH="$PKG_CONFIG_LIBDIR"
export LIBSQLITE3_SYS_USE_PKG_CONFIG="1"
./scripts/verify.sh

# Optional opt-in p95 latency ceiling check (not enforced by default verify.sh):
python3 -I -B tests/bench.py --bin "<path-to-bt-audit>" --iters 25 --max-p95-ms 250.0

# 2. Anti-suppression gitleaks (git --all + dir), Cargo.lock/Cargo.toml/LICENSE/src checks,
#    offline cargo-audit, and repository hygiene check
export GITLEAKS_BIN="<path-to-gitleaks>"
export GITLEAKS_SHA256="<64-hex-sha256>"
export CARGO_AUDIT_BIN="<path-to-cargo-audit>"
export CARGO_AUDIT_SHA256="<64-hex-sha256>"
export RUSTSEC_ADVISORY_DB="<path-to-readonly-advisory-db>"
export RUSTSEC_ADVISORY_DB_HEAD="<40-hex-commit>"
export RUSTSEC_ADVISORY_DB_TREE="<40-hex-tree>"
./scripts/security.sh

# 3. Standalone repository hygiene check (safe under python3 -O) and self-test
python3 -O -I -B tests/hygiene.py --repo . --tip-only --strict-tree
python3 -O -I -B tests/hygiene.py --self-test
```

## License

MIT; see [LICENSE](LICENSE).
