# `bt-audit` (`bitemporal-audit-db` v0.1.0)

Offline local Rust CLI storing synthetic civil-day plan labels over half-open proleptic Gregorian intervals `[lo, hi)` (`0001-01-01`..`9999-12-31`, or open-ended `inf`) indexed by per-tenant committed knowledge cut (`0..=64`) in a local SQLite v1 `STRICT` file (`application_id = 0x42544131`, `user_version = 1`). Synthetic identifiers only; no server, network, billing logic, or implicit latest cut.

## CLI Grammar & Exit Codes

One positional command per process; every argument must be 1..=64 visible ASCII bytes (`0x21..=0x7E`, no whitespace):

```text
bt-audit <DB> init
bt-audit <DB> put <TENANT> <REQUEST> <STAMP> <KEY> <LO> <HI> <TAG>
bt-audit <DB> get <TENANT> <KEY> <DAY> <CUT>
bt-audit <DB> history <TENANT>
```

- **Tokens:** `DB` = `<ID>.db` basename (no path separators); `ID` (`TENANT`, `REQUEST`, `KEY`, `DB` stem) = `[a-z][a-z0-9_]{0,15}`; `TAG` = `[A-Z]{1,8}` (reserved `HOLE` asserts explicit absence of a plan); `STAMP` = `YYYY-MM-DDThh:mm:ssZ` (valid proleptic Gregorian UTC timestamp, nondecreasing per tenant); `LO` and `DAY` = `YYYY-MM-DD` (`0001-01-01`..`9999-12-31`); `HI` = `YYYY-MM-DD` (`LO < HI`) or `inf`; `CUT` = canonical decimal integer `0..=64` (no leading zeros except `0`).
- **Stdout protocol:**
  - `init` -> `OK`
  - `put` -> `OK <n>` (new commit) or `REPLAY <n>` (exact idempotent replay of `REQUEST`)
  - `get` -> `VALUE <TAG> <origin>`, `HOLE <origin>`, or `ABSENT`
  - `history` -> header `H <tenant> <head>`, event lines `T <n> <request> <stamp> <key> <lo> <hi> <tag>`, and segment lines `R <born> <dead|inf> <key> <lo> <hi> <tag> <origin>`
- **Exit codes & stderr (`ERR <CODE>`):**
  - `0`: success
  - `2`: CLI/field validation (`USAGE`, `ID`, `STAMP`, `DATE`, `TAG`, `CUT`, `RANGE`)
  - `3`: file/format/semantic refusal (`EXISTS`, `MISSING`, `FORMAT`, `FUTURE`, `REUSE`, `CLOCK`, `LIMIT`)
  - `4`: invariant/contention/storage error (`STATE`, `BUSY`, `STORE`)

## Synthetic Worked Example

Run inside an owner-only working directory (`0700`):

```sh
bt-audit demo.db init
# OK
bt-audit demo.db put a r1 2026-03-10T09:00:00Z x 2026-03-10 2026-04-01 BLUE
# OK 1
bt-audit demo.db put a r2 2026-03-20T12:00:00Z x 2026-04-01 inf GREEN
# OK 2
bt-audit demo.db put a r3 2026-03-28T09:00:00Z x 2026-03-14 2026-03-18 RED
# OK 3

# Immutable past cuts: cut 2 still reports BLUE; cut 3 reflects retroactive RED.
bt-audit demo.db get a x 2026-03-15 2
# VALUE BLUE 1
bt-audit demo.db get a x 2026-03-15 3
# VALUE RED 3

# HOLE vs ABSENT (no retraction to unknown): HOLE is an explicit assertion, distinct from ABSENT.
bt-audit demo.db put a r4 2026-03-29T00:00:00Z x 2026-03-16 2026-03-20 HOLE
# OK 4
bt-audit demo.db get a x 2026-03-09 4
# ABSENT
bt-audit demo.db get a x 2026-03-17 4
# HOLE 4
bt-audit demo.db get a x 2026-03-17 3
# VALUE RED 3

# Finite HI is exclusive; only infinite end (inf) covers 9999-12-31.
bt-audit demo.db put a r5 2026-03-30T00:00:00Z y 2026-03-01 9999-12-31 GRAY
# OK 5
bt-audit demo.db get a y 9999-12-30 5
# VALUE GRAY 5
bt-audit demo.db get a y 9999-12-31 5
# ABSENT
bt-audit demo.db get a x 9999-12-31 5
# VALUE GREEN 2

# Idempotent replay and full tenant history:
bt-audit demo.db put a r1 2026-03-10T09:00:00Z x 2026-03-10 2026-04-01 BLUE
# REPLAY 1
bt-audit demo.db history a
```

Exact `history a` stdout:

```text
H a 5
T 1 r1 2026-03-10T09:00:00Z x 2026-03-10 2026-04-01 BLUE
R 1 3 x 2026-03-10 2026-04-01 BLUE 1
T 2 r2 2026-03-20T12:00:00Z x 2026-04-01 inf GREEN
R 2 inf x 2026-04-01 inf GREEN 2
T 3 r3 2026-03-28T09:00:00Z x 2026-03-14 2026-03-18 RED
R 3 inf x 2026-03-10 2026-03-14 BLUE 1
R 3 4 x 2026-03-14 2026-03-18 RED 3
R 3 4 x 2026-03-18 2026-04-01 BLUE 1
T 4 r4 2026-03-29T00:00:00Z x 2026-03-16 2026-03-20 HOLE
R 4 inf x 2026-03-14 2026-03-16 RED 3
R 4 inf x 2026-03-16 2026-03-20 HOLE 4
R 4 inf x 2026-03-20 2026-04-01 BLUE 1
T 5 r5 2026-03-30T00:00:00Z y 2026-03-01 9999-12-31 GRAY
R 5 inf y 2026-03-01 9999-12-31 GRAY 5
```

## Local SQLite Sole-Writer Boundary & Bounds

- **File policy:** Run in an owner-only local directory (`0700`). `init` rejects pre-existing DB files or `-journal`/`-wal`/`-shm` sidecars (`ERR EXISTS`, exit `3`) and creates a `0600` regular file atomically via `O_CREAT | O_EXCL | O_NOFOLLOW`. All reads and writes verify `lstat` single-link regular non-symlink (`nlink == 1`) and open with `SQLITE_OPEN_NOFOLLOW` and without `SQLITE_OPEN_CREATE` or `SQLITE_OPEN_URI`.
- **SQLite settings & linkage:** `DELETE` journal mode, `synchronous = FULL`, `foreign_keys = ON`, `busy_timeout = 0`, `trusted_schema = OFF`, `defensive = ON`, `page_size = 4096`, `max_page_count = 4096` (16 MiB main-file cap), no loadable extensions, dynamically linked system `libsqlite3.so.0` (`>= 3.37.0`, non-bundled `rusqlite 0.44.0`).
- **Hot-journal recovery:** If a writer crashes leaving a hot rollback journal, read-only `get` and `history` return `ERR STORE` (exit `4`) until a writable **same-request `put`** reconciles the journal (`OK n` or `REPLAY n`).
- **Hard bounds:** `<= 8` tenants, `<= 64` puts/tenant, `<= 512` events, `<= 1,536` segments, `<= 128` live segments/tenant, `<= 257` history lines and `<= 32 KiB` stdout. Tenant IDs scope data only and do not provide authorization.

## Offline Verification & Security

Both scripts require a spotless checkout with no pre-existing `target/` (`scripts/verify.sh` also supports clean `.git`-less archive exports; `scripts/security.sh` requires a non-shallow git repository), fail closed on missing/relative/mismatched env vars, write build/temp artifacts strictly outside the repo, and leave the checkout clean.

**Prerequisites:** `git`, `cargo`/`rustc` (`rustfmt`, `clippy`, offline crate cache), `pkg-config`, `ldd`, `nm`, `python3` (`>= 3.11`, `sqlite3 >= 3.37.0`), a local SQLite dev prefix (`sqlite3.h`, `sqlite3.pc`, `libsqlite3.so` -> system `libsqlite3.so.0`), and offline `gitleaks`, `cargo-audit`, and a clean read-only RustSec `advisory-db` checkout.

```sh
# 1. Offline clippy, release build, ldd/nm dynamic-link proof, and 2x oracle verification
export SQLITE3_INCLUDE_DIR="<path-to-sqlite-prefix>/include"
export SQLITE3_LIB_DIR="<path-to-sqlite-prefix>/lib"
export PKG_CONFIG_LIBDIR="<path-to-sqlite-prefix>/lib/pkgconfig"
export PKG_CONFIG_PATH="$PKG_CONFIG_LIBDIR"
export LIBSQLITE3_SYS_USE_PKG_CONFIG="1"
# Optional strict pins: SQLITE3_EXPECTED_VERSION, SQLITE3_HEADER_SHA256,
# SQLITE3_PC_SHA256, SQLITE3_RUNTIME_SHA256, and paired
# SQLITE3_PREFIX_RECEIPT + SQLITE3_PREFIX_RECEIPT_SHA256.
./scripts/verify.sh

# 2. Anti-suppression gitleaks (git --all + dir), Cargo.lock/Cargo.toml/LICENSE/src checks, offline cargo-audit, and repository hygiene check
export GITLEAKS_BIN="<path-to-gitleaks>"
export GITLEAKS_SHA256="<64-hex-sha256>"
export CARGO_AUDIT_BIN="<path-to-cargo-audit>"
export CARGO_AUDIT_SHA256="<64-hex-sha256>"
export RUSTSEC_ADVISORY_DB="<path-to-readonly-advisory-db>"
export RUSTSEC_ADVISORY_DB_HEAD="<40-hex-commit>"
export RUSTSEC_ADVISORY_DB_TREE="<40-hex-tree>"
./scripts/security.sh

# 3. Standalone repository hygiene check and negative self-test
python3 -B tests/hygiene.py --repo . --tip-only
python3 -B tests/hygiene.py --self-test
```

## License

MIT; see [LICENSE](LICENSE).
