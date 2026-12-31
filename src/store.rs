//! SQLite v1 storage policy, transactions, schema validation, and query engine.
//!
//! Operational and security notes:
//! - Interrupted writer recovery: `get` and `history` open read-only. If an
//!   abruptly interrupted writer leaves a hot rollback journal (`<db>-journal`),
//!   read-only opens receive `SQLITE_READONLY_ROLLBACK`, mapped to `ERR STORE`
//!   (exit 4). Reconcile by reopening with a writable **same-request `put`**,
//!   which triggers SQLite hot-journal recovery under `BEGIN IMMEDIATE` and then
//!   either commits the previously uncommitted request (`OK n`) or replays the
//!   already-committed request (`REPLAY n`). Subsequent read-only `history`/`get`
//!   calls succeed normally once recovery completes.
//! - Core schema tolerance & `trusted_schema = OFF`: Every connection sets
//!   `SQLITE_DBCONFIG_TRUSTED_SCHEMA = false` (`OFF`) and `SQLITE_DBCONFIG_DEFENSIVE = true`
//!   before executing SQL. Schema verification requires exact matches for the
//!   two STRICT core tables (`events`, `segments`), their four autoindexes, zero
//!   views, and all four core immutability triggers. Extra objects are tolerated
//!   ONLY if `type = 'trigger'` AND `tbl_name = 'segments'` (compatible with the
//!   black-box fault-injection `AFTER INSERT ON segments` trigger); pre-commit
//!   invariant checks bound any state mutation caused by a tolerated trigger.
//! - Exclusive `0600` regular file creation & no symlink following: `init`
//!   rejects any existing DB path or SQLite sidecar (`-journal`, `-wal`, `-shm`)
//!   with `ERR EXISTS` (exit 3), creates a fresh regular file atomically via
//!   `O_CREAT | O_EXCL` (+ `O_NOFOLLOW` on Linux) with explicit mode `0600`, and
//!   opens SQLite with `SQLITE_OPEN_NOFOLLOW` and without `SQLITE_OPEN_CREATE` or
//!   `SQLITE_OPEN_URI`. Non-`init` commands check `lstat` first (`MISSING` if
//!   absent; `FORMAT` if symlink, non-regular, or `nlink != 1`) and open with
//!   `SQLITE_OPEN_NOFOLLOW` and without `SQLITE_OPEN_CREATE` or `SQLITE_OPEN_URI`.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use rusqlite::config::DbConfig;
use rusqlite::types::Value as SqlValue;
use rusqlite::{
    params, params_from_iter, Connection, Error as SqlError, ErrorCode, OpenFlags,
    OptionalExtension,
};

use crate::domain::{
    check_live_disjoint, check_temporal_fk, coalesce_segments, format_coalesce, format_fk_check,
    format_get_response, is_valid_date, is_valid_id, is_valid_stamp, is_valid_tag, plan_patch,
    validate_and_format_history, validate_event_fk_row, validate_range, validate_temporal_fk_row,
    validate_visible_segments, verify_replay_derivation, Command, ErrCode, EventFkRow, EventRow,
    JournalMode, KeySpec, LiveSeg, NewBirth, QueryFormat, SegmentRow, TagSpec, TemporalFkRow,
    VisibleSeg, MAX_EVENTS_TOTAL, MAX_LIVE_PER_TENANT, MAX_PUTS_PER_TENANT, MAX_SEGMENTS_TOTAL,
    MAX_TENANTS,
};
use crate::hash::{build_journal, ct_eq_hex64, format_journal};
use crate::query::{
    compute_timeline_diff, format_diff, format_query_json, format_query_plan, format_query_text,
    select_query_sql, validate_query_rows, QueryRow,
};
use crate::snapshot::{
    classify_compact_postflight, compute_state_digest, parse_and_verify_snapshot,
    serialize_snapshot, DbSnapshot, TenantSnapshot, MAX_SNAP_BYTES,
};

const APP_ID_V1: i64 = 0x4254_4131;
const USER_VERSION_V1: i64 = 1;
const USER_VERSION_V2: i64 = 2;
const PAGE_SIZE_V1: i64 = 4096;
const MAX_PAGE_COUNT_V1: i64 = 4096;
const MIN_SQLITE_VERSION_STRICT: i32 = 3_037_000;
const SQLITE_READONLY_DBMOVED: i32 = 1032;

const V1_SQL: &str = include_str!("v1.sql");
const V2_SQL: &str = include_str!("v2.sql");

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
const O_NOFOLLOW: i32 = 0o400_000;

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0o100_000;

#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")
)))]
const O_NOFOLLOW: i32 = 0;

#[cfg(target_os = "linux")]
const O_NONBLOCK: i32 = 0o4_000;

#[cfg(not(target_os = "linux"))]
const O_NONBLOCK: i32 = 0;

struct ExpectedSchema {
    tables: BTreeMap<&'static str, &'static str>,
    triggers: BTreeMap<&'static str, (&'static str, &'static str)>,
}

fn parse_schema_sql(
    sql_block: &'static str,
    tables: &mut BTreeMap<&'static str, &'static str>,
    triggers: &mut BTreeMap<&'static str, (&'static str, &'static str)>,
) -> Result<(), ErrCode> {
    for raw_stmt in sql_block.trim().split("\n\n") {
        let stmt = raw_stmt.trim().trim_end_matches(';');
        if let Some(rest) = stmt.strip_prefix("CREATE TABLE ") {
            let name = rest.split_whitespace().next().ok_or(ErrCode::State)?;
            tables.insert(name, stmt);
        } else if let Some(rest) = stmt.strip_prefix("CREATE TRIGGER ") {
            let name = rest.split_whitespace().next().ok_or(ErrCode::State)?;
            let on_pos = stmt.find(" ON ").ok_or(ErrCode::State)?;
            let tbl = stmt[(on_pos + 4)..]
                .split_whitespace()
                .next()
                .ok_or(ErrCode::State)?;
            triggers.insert(name, (tbl, stmt));
        } else {
            return Err(ErrCode::State);
        }
    }
    Ok(())
}

fn expected_schema(user_version: i64) -> Result<ExpectedSchema, ErrCode> {
    let mut tables = BTreeMap::new();
    let mut triggers = BTreeMap::new();

    parse_schema_sql(V1_SQL, &mut tables, &mut triggers)?;
    match user_version {
        USER_VERSION_V1 => {
            if tables.len() != 2 || triggers.len() != 4 {
                return Err(ErrCode::State);
            }
        }
        USER_VERSION_V2 => {
            parse_schema_sql(V2_SQL, &mut tables, &mut triggers)?;
            if tables.len() != 4 || triggers.len() != 8 {
                return Err(ErrCode::State);
            }
        }
        _ => return Err(ErrCode::Format),
    }
    Ok(ExpectedSchema { tables, triggers })
}

fn map_sqlite_err(err: &SqlError, open_phase: bool) -> ErrCode {
    if let Some(raw_err) = err.sqlite_error() {
        if raw_err.extended_code.get() == SQLITE_READONLY_DBMOVED {
            return ErrCode::Busy;
        }
    }
    if let Some(code) = err.sqlite_error_code() {
        match code {
            ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked => return ErrCode::Busy,
            ErrorCode::NotADatabase => return ErrCode::Format,
            ErrorCode::DatabaseCorrupt if open_phase => return ErrCode::Format,
            _ => return ErrCode::Store,
        }
    }
    ErrCode::Store
}

struct TxGuard<'a> {
    conn: &'a Connection,
    active: bool,
}

impl<'a> TxGuard<'a> {
    fn begin(conn: &'a Connection, sql: &str, open_phase: bool) -> Result<Self, ErrCode> {
        conn.execute_batch(sql)
            .map_err(|e| map_sqlite_err(&e, open_phase))?;
        Ok(Self { conn, active: true })
    }

    fn commit(mut self) -> Result<(), ErrCode> {
        let res = self.conn.execute_batch("COMMIT;");
        self.active = false;
        match res {
            Ok(()) => Ok(()),
            Err(e) => {
                if !self.conn.is_autocommit() {
                    let _ = self.conn.execute_batch("ROLLBACK;");
                }
                Err(map_sqlite_err(&e, false))
            }
        }
    }

    fn rollback(mut self) {
        self.active = false;
        if !self.conn.is_autocommit() {
            let _ = self.conn.execute_batch("ROLLBACK;");
        }
    }
}

impl Drop for TxGuard<'_> {
    fn drop(&mut self) {
        if self.active && !self.conn.is_autocommit() {
            let _ = self.conn.execute_batch("ROLLBACK;");
        }
    }
}

fn query_pragma_i64(conn: &Connection, sql: &str, open_phase: bool) -> Result<i64, ErrCode> {
    conn.query_row(sql, [], |r| r.get::<_, i64>(0))
        .map_err(|e| map_sqlite_err(&e, open_phase))
}

fn query_pragma_string(conn: &Connection, sql: &str, open_phase: bool) -> Result<String, ErrCode> {
    conn.query_row(sql, [], |r| r.get::<_, String>(0))
        .map_err(|e| map_sqlite_err(&e, open_phase))
}

fn configure_connection(conn: &Connection, is_writer: bool) -> Result<(), ErrCode> {
    if rusqlite::version_number() < MIN_SQLITE_VERSION_STRICT {
        return Err(ErrCode::Store);
    }
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)
        .map_err(|e| map_sqlite_err(&e, true))?;
    if conn
        .db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA)
        .map_err(|e| map_sqlite_err(&e, true))?
    {
        return Err(ErrCode::Store);
    }
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
        .map_err(|e| map_sqlite_err(&e, true))?;
    conn.busy_timeout(Duration::ZERO)
        .map_err(|e| map_sqlite_err(&e, true))?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")
        .map_err(|e| map_sqlite_err(&e, true))?;
    if query_pragma_i64(conn, "PRAGMA foreign_keys;", true)? != 1 {
        return Err(ErrCode::Store);
    }
    if is_writer {
        conn.execute_batch("PRAGMA synchronous = FULL;")
            .map_err(|e| map_sqlite_err(&e, true))?;
        if query_pragma_i64(conn, "PRAGMA synchronous;", true)? != 2 {
            return Err(ErrCode::Store);
        }
    } else {
        conn.execute_batch("PRAGMA query_only = ON;")
            .map_err(|e| map_sqlite_err(&e, true))?;
    }
    Ok(())
}

fn check_no_sidecars(db: &str) -> Result<(), ErrCode> {
    for suffix in ["-journal", "-wal", "-shm"] {
        let sidecar = format!("{db}{suffix}");
        match fs::symlink_metadata(&sidecar) {
            Ok(_) => return Err(ErrCode::Exists),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(ErrCode::Store),
        }
    }
    Ok(())
}

fn check_no_sidecars_store(db: &str) -> Result<(), ErrCode> {
    for suffix in ["-journal", "-wal", "-shm"] {
        let sidecar = format!("{db}{suffix}");
        match fs::symlink_metadata(&sidecar) {
            Ok(_) => return Err(ErrCode::Store),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(ErrCode::Store),
        }
    }
    Ok(())
}

fn check_path_absent(path: &str) -> Result<(), ErrCode> {
    match fs::symlink_metadata(path) {
        Ok(_) => Err(ErrCode::Exists),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(_) => Err(ErrCode::Store),
    }
}

fn fsync_parent_dir(path: &str) -> Result<(), ErrCode> {
    let p = Path::new(path);
    let parent = match p.parent() {
        None => Path::new("."),
        Some(dir) if dir.as_os_str().is_empty() => Path::new("."),
        Some(dir) => dir,
    };
    let dir_file = File::open(parent).map_err(|_| ErrCode::Store)?;
    dir_file.sync_all().map_err(|_| ErrCode::Store)
}

fn read_regular_single_link_bounded(path: &str, max_bytes: usize) -> Result<Vec<u8>, ErrCode> {
    check_existing_regular_single_link(path)?;

    let mut opts = OpenOptions::new();
    opts.read(true);
    let flags = O_NOFOLLOW | O_NONBLOCK;
    if flags != 0 {
        opts.custom_flags(flags);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(ErrCode::Missing),
        Err(e) if e.raw_os_error() == Some(40) => return Err(ErrCode::Format),
        Err(_) => return Err(ErrCode::Store),
    };
    let meta = file.metadata().map_err(|_| ErrCode::Store)?;
    if !meta.file_type().is_file() || meta.nlink() != 1 || meta.len() > max_bytes as u64 {
        return Err(ErrCode::Format);
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    file.take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|_| ErrCode::Store)?;
    if buf.len() > max_bytes {
        return Err(ErrCode::Format);
    }
    Ok(buf)
}

fn create_exclusive_0600_file(path: &str) -> Result<File, ErrCode> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true).mode(0o600);
    if O_NOFOLLOW != 0 {
        opts.custom_flags(O_NOFOLLOW);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::AlreadyExists || e.raw_os_error() == Some(40) => {
            return Err(ErrCode::Exists);
        }
        Err(_) => return Err(ErrCode::Store),
    };
    file.set_permissions(Permissions::from_mode(0o600))
        .map_err(|_| ErrCode::Store)?;
    let meta = file.metadata().map_err(|_| ErrCode::Store)?;
    if !meta.file_type().is_file() || meta.nlink() != 1 || (meta.mode() & 0o7777) != 0o600 {
        let _ = fs::remove_file(path);
        return Err(ErrCode::Store);
    }
    Ok(file)
}

fn write_new_file_atomic(target: &str, data: &[u8]) -> Result<(), ErrCode> {
    let tmp = format!("{target}.tmp");
    check_path_absent(target)?;
    check_path_absent(&tmp)?;

    let mut file = create_exclusive_0600_file(&tmp)?;
    if file.write_all(data).is_err() || file.sync_all().is_err() {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(ErrCode::Store);
    }
    drop(file);

    if let Err(e) = fs::hard_link(&tmp, target) {
        let _ = fs::remove_file(&tmp);
        return if e.kind() == ErrorKind::AlreadyExists {
            Err(ErrCode::Exists)
        } else {
            Err(ErrCode::Store)
        };
    }
    fs::remove_file(&tmp).map_err(|_| ErrCode::Store)?;
    fsync_parent_dir(target)?;
    Ok(())
}

fn check_existing_regular_single_link(db: &str) -> Result<(), ErrCode> {
    let meta = match fs::symlink_metadata(db) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(ErrCode::Missing),
        Err(_) => return Err(ErrCode::Store),
    };
    let ft = meta.file_type();
    if ft.is_symlink() || !ft.is_file() || meta.nlink() != 1 {
        return Err(ErrCode::Format);
    }
    Ok(())
}

fn verify_format_and_schema(conn: &Connection, is_writer: bool) -> Result<i64, ErrCode> {
    if query_pragma_i64(conn, "PRAGMA application_id;", true)? != APP_ID_V1 {
        return Err(ErrCode::Format);
    }
    let user_version = query_pragma_i64(conn, "PRAGMA user_version;", true)?;
    if user_version != USER_VERSION_V1 && user_version != USER_VERSION_V2 {
        return Err(ErrCode::Format);
    }
    if query_pragma_i64(conn, "PRAGMA page_size;", true)? != PAGE_SIZE_V1 {
        return Err(ErrCode::Format);
    }
    let jmode = query_pragma_string(conn, "PRAGMA journal_mode;", true)?;
    if !jmode.eq_ignore_ascii_case("delete") {
        return Err(ErrCode::Format);
    }
    if query_pragma_i64(conn, "PRAGMA foreign_keys;", true)? != 1 {
        return Err(ErrCode::Store);
    }
    if is_writer {
        if query_pragma_i64(conn, "PRAGMA synchronous;", true)? != 2 {
            return Err(ErrCode::Store);
        }
        let mpc = query_pragma_i64(
            conn,
            &format!("PRAGMA max_page_count = {MAX_PAGE_COUNT_V1};"),
            true,
        )?;
        if mpc != MAX_PAGE_COUNT_V1 {
            return Err(ErrCode::Store);
        }
    }

    let expected = expected_schema(user_version)?;
    let mut stmt = conn
        .prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name")
        .map_err(|e| map_sqlite_err(&e, true))?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })
        .map_err(|e| map_sqlite_err(&e, true))?;

    let mut seen_tables = BTreeMap::new();
    let mut seen_core_triggers = BTreeMap::new();
    let mut autoindex_events = 0usize;
    let mut autoindex_segments = 0usize;
    let mut autoindex_temporal_fks = 0usize;
    let mut autoindex_event_fks = 0usize;

    for row in rows {
        let (obj_type, name, tbl_name, sql) = row.map_err(|e| map_sqlite_err(&e, true))?;
        match obj_type.as_str() {
            "table" => {
                let Some(&exp_sql) = expected.tables.get(name.as_str()) else {
                    return Err(ErrCode::Format);
                };
                if tbl_name != name || sql.as_deref().map(str::trim) != Some(exp_sql) {
                    return Err(ErrCode::Format);
                }
                seen_tables.insert(name, ());
            }
            "index" => {
                // Only exact SQLite-generated autoindexes on core tables are allowed.
                if sql.is_some() {
                    return Err(ErrCode::Format);
                }
                if tbl_name == "events" && name.starts_with("sqlite_autoindex_events_") {
                    autoindex_events += 1;
                } else if tbl_name == "segments" && name.starts_with("sqlite_autoindex_segments_") {
                    autoindex_segments += 1;
                } else if user_version == USER_VERSION_V2
                    && tbl_name == "temporal_fks"
                    && name.starts_with("sqlite_autoindex_temporal_fks_")
                {
                    autoindex_temporal_fks += 1;
                } else if user_version == USER_VERSION_V2
                    && tbl_name == "event_fks"
                    && name.starts_with("sqlite_autoindex_event_fks_")
                {
                    autoindex_event_fks += 1;
                } else {
                    return Err(ErrCode::Format);
                }
            }
            "trigger" => {
                if let Some(&(exp_tbl, exp_sql)) = expected.triggers.get(name.as_str()) {
                    if tbl_name != exp_tbl || sql.as_deref().map(str::trim) != Some(exp_sql) {
                        return Err(ErrCode::Format);
                    }
                    seen_core_triggers.insert(name, ());
                } else if tbl_name == "segments" {
                    // Core schema tolerance: extra triggers are accepted ONLY on `segments`.
                    // `trusted_schema = OFF` + pre-commit invariant checks bound their effect.
                } else {
                    return Err(ErrCode::Format);
                }
            }
            _ => {
                // Views, virtual tables, or unrecognized schema object types are rejected.
                return Err(ErrCode::Format);
            }
        }
    }

    let expected_fk_indexes = usize::from(user_version == USER_VERSION_V2);
    if seen_tables.len() != expected.tables.len()
        || seen_core_triggers.len() != expected.triggers.len()
        || autoindex_events != 3
        || autoindex_segments != 1
        || autoindex_temporal_fks != expected_fk_indexes
        || autoindex_event_fks != expected_fk_indexes
    {
        return Err(ErrCode::Format);
    }

    // Confirm STRICT flag on all core tables via PRAGMA table_list.
    for &tbl in expected.tables.keys() {
        let pragma = format!("PRAGMA table_list('{tbl}');");
        let strict: i64 = conn
            .query_row(&pragma, [], |r| r.get::<_, i64>(5))
            .map_err(|e| map_sqlite_err(&e, true))?;
        if strict != 1 {
            return Err(ErrCode::Format);
        }
    }

    Ok(user_version)
}

fn check_tenant_head(conn: &Connection, tenant: &str) -> Result<i64, ErrCode> {
    let total_tenants: i64 = conn
        .query_row("SELECT COUNT(DISTINCT tenant) FROM events", [], |r| {
            r.get(0)
        })
        .map_err(|e| map_sqlite_err(&e, false))?;
    if total_tenants < 0 || total_tenants as usize > MAX_TENANTS {
        return Err(ErrCode::State);
    }

    let (count, max_n, min_n): (i64, i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(MAX(n), 0), COALESCE(MIN(n), 0) FROM events WHERE tenant = ?1",
            params![tenant],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(|e| map_sqlite_err(&e, false))?;

    if !(0..=MAX_PUTS_PER_TENANT).contains(&count) || count != max_n {
        return Err(ErrCode::State);
    }
    if count > 0 && min_n != 1 {
        return Err(ErrCode::State);
    }
    Ok(count)
}

fn cmd_init(db: &str) -> Result<String, ErrCode> {
    check_no_sidecars(db)?;

    // Exclusively create a fresh regular 0600 file without following symlinks.
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true).mode(0o600);
    if O_NOFOLLOW != 0 {
        opts.custom_flags(O_NOFOLLOW);
    }
    let file = match opts.open(db) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::AlreadyExists || e.raw_os_error() == Some(40) => {
            return Err(ErrCode::Exists);
        }
        Err(_) => return Err(ErrCode::Store),
    };
    file.set_permissions(Permissions::from_mode(0o600))
        .map_err(|_| ErrCode::Store)?;
    let meta = file.metadata().map_err(|_| ErrCode::Store)?;
    if !meta.file_type().is_file() || meta.nlink() != 1 || (meta.mode() & 0o7777) != 0o600 {
        return Err(ErrCode::Store);
    }
    drop(file);

    check_no_sidecars(db)?;

    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(db, flags).map_err(|e| map_sqlite_err(&e, true))?;
    configure_connection(&conn, true)?;

    conn.execute_batch(&format!("PRAGMA page_size = {PAGE_SIZE_V1};"))
        .map_err(|e| map_sqlite_err(&e, false))?;
    let jmode = query_pragma_string(&conn, "PRAGMA journal_mode = DELETE;", false)?;
    if !jmode.eq_ignore_ascii_case("delete") {
        return Err(ErrCode::Store);
    }
    if query_pragma_i64(
        &conn,
        &format!("PRAGMA max_page_count = {MAX_PAGE_COUNT_V1};"),
        false,
    )? != MAX_PAGE_COUNT_V1
    {
        return Err(ErrCode::Store);
    }

    let tx = TxGuard::begin(&conn, "BEGIN IMMEDIATE;", false)?;
    conn.execute_batch(&format!(
        "PRAGMA application_id = {APP_ID_V1};\nPRAGMA user_version = {USER_VERSION_V1};\n"
    ))
    .map_err(|e| map_sqlite_err(&e, false))?;
    conn.execute_batch(V1_SQL)
        .map_err(|e| map_sqlite_err(&e, false))?;
    tx.commit()?;

    // Re-verify persisted format and schema on the committed database.
    let vtx = TxGuard::begin(&conn, "BEGIN DEFERRED;", true)?;
    verify_format_and_schema(&conn, true)?;
    vtx.rollback();
    drop(conn);
    fsync_parent_dir(db)?;

    Ok("OK\n".to_owned())
}

#[allow(clippy::too_many_arguments)]
fn put_inner(
    db: &str,
    tenant: &str,
    request: &str,
    stamp: &str,
    key: &str,
    lo: &str,
    hi: Option<&str>,
    tag: &str,
    parent_key: Option<&str>,
) -> Result<String, ErrCode> {
    check_existing_regular_single_link(db)?;

    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(db, flags).map_err(|e| {
        if check_existing_regular_single_link(db) == Err(ErrCode::Format) {
            ErrCode::Format
        } else {
            map_sqlite_err(&e, true)
        }
    })?;
    configure_connection(&conn, true)?;

    let tx = TxGuard::begin(&conn, "BEGIN IMMEDIATE;", true)?;
    let mut user_version = verify_format_and_schema(&conn, true)?;

    let head = check_tenant_head(&conn, tenant)?;

    // Look up (tenant, request) idempotency key FIRST under the writer lock.
    type ExistingPut = (
        i64,
        String,
        String,
        String,
        Option<String>,
        String,
        Option<String>,
    );
    let existing: Option<ExistingPut> = if user_version == USER_VERSION_V2 {
        conn.query_row(
            "SELECT e.n, e.stamp, e.key, e.lo, e.hi, e.tag, ef.parent_key \
             FROM events e \
             LEFT JOIN event_fks ef ON e.tenant = ef.tenant AND e.n = ef.n \
             WHERE e.tenant = ?1 AND e.request = ?2",
            params![tenant, request],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )
        .optional()
        .map_err(|e| map_sqlite_err(&e, false))?
    } else {
        conn.query_row(
            "SELECT n, stamp, key, lo, hi, tag FROM events WHERE tenant = ?1 AND request = ?2",
            params![tenant, request],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    None,
                ))
            },
        )
        .optional()
        .map_err(|e| map_sqlite_err(&e, false))?
    };

    if let Some((orig_n, orig_stamp, orig_key, orig_lo, orig_hi, orig_tag, orig_parent)) = existing
    {
        if orig_n < 1
            || orig_n > head
            || !is_valid_stamp(&orig_stamp)
            || !is_valid_id(&orig_key)
            || !is_valid_date(&orig_lo)
            || !orig_hi.as_deref().is_none_or(is_valid_date)
            || !is_valid_tag(&orig_tag)
            || validate_range(&orig_lo, orig_hi.as_deref()).is_err()
        {
            return Err(ErrCode::State);
        }
        let orig_fk = orig_parent.map(|parent_key| EventFkRow {
            n: orig_n,
            parent_key,
        });
        if let Some(ref efk) = orig_fk {
            validate_event_fk_row(efk, &orig_key, head)?;
        }
        let same = orig_stamp == stamp
            && orig_key == key
            && orig_lo == lo
            && orig_hi.as_deref() == hi
            && orig_tag == tag
            && orig_fk.as_ref().map(|e| e.parent_key.as_str()) == parent_key;
        if same {
            // Commit clean read/recovery transaction (releases any recovered hot journal cleanly).
            tx.commit()?;
            return Ok(format!("REPLAY {orig_n}\n"));
        } else {
            tx.rollback();
            return Err(ErrCode::Reuse);
        }
    }

    // Enforce nondecreasing per-tenant CLOCK before capacity limits.
    if head > 0 {
        let last_stamp: String = conn
            .query_row(
                "SELECT stamp FROM events WHERE tenant = ?1 AND n = ?2",
                params![tenant, head],
                |r| r.get(0),
            )
            .map_err(|e| map_sqlite_err(&e, false))?;
        if !is_valid_stamp(&last_stamp) {
            return Err(ErrCode::State);
        }
        if stamp < last_stamp.as_str() {
            tx.rollback();
            return Err(ErrCode::Clock);
        }
    }

    // Enforce tenant and per-tenant put LIMIT bounds.
    let total_tenants: i64 = conn
        .query_row("SELECT COUNT(DISTINCT tenant) FROM events", [], |r| {
            r.get(0)
        })
        .map_err(|e| map_sqlite_err(&e, false))?;
    if head == 0 && total_tenants as usize >= MAX_TENANTS {
        tx.rollback();
        return Err(ErrCode::Limit);
    }
    if head >= MAX_PUTS_PER_TENANT {
        tx.rollback();
        return Err(ErrCode::Limit);
    }

    // Check pre-write row bounds.
    let total_events: i64 = conn
        .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
        .map_err(|e| map_sqlite_err(&e, false))?;
    let total_segments: i64 = conn
        .query_row("SELECT COUNT(*) FROM segments", [], |r| r.get(0))
        .map_err(|e| map_sqlite_err(&e, false))?;
    if total_events < 0
        || total_events as usize >= MAX_EVENTS_TOTAL
        || total_segments < 0
        || total_segments as usize > MAX_SEGMENTS_TOTAL
    {
        return Err(ErrCode::State);
    }

    // Fetch current live rows for (tenant, key) before mutating.
    let old_live = fetch_live_segments(&conn, tenant, key)?;
    let n = head + 1;
    let (hits, births) = plan_patch(&old_live, lo, hi, tag, n)?;

    // 0) On first put-fk against a v1 DB, atomically upgrade schema to v2 inside BEGIN IMMEDIATE.
    if parent_key.is_some() && user_version == USER_VERSION_V1 {
        conn.execute_batch(V2_SQL)
            .map_err(|e| map_sqlite_err(&e, false))?;
        conn.execute_batch(&format!("PRAGMA user_version = {USER_VERSION_V2};"))
            .map_err(|e| map_sqlite_err(&e, false))?;
        if verify_format_and_schema(&conn, true)? != USER_VERSION_V2 {
            return Err(ErrCode::State);
        }
        user_version = USER_VERSION_V2;
    }

    // 1) Append event T.
    let ev_inserted = conn
        .execute(
            "INSERT INTO events (tenant, n, request, stamp, key, lo, hi, tag) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![tenant, n, request, stamp, key, lo, hi, tag],
        )
        .map_err(|e| map_sqlite_err(&e, false))?;
    if ev_inserted != 1 {
        return Err(ErrCode::State);
    }

    // 2) Close each hit row once at dead = n.
    {
        let mut close_stmt = conn
            .prepare(
                "UPDATE segments SET dead = ?1 \
                 WHERE tenant = ?2 AND key = ?3 AND born = ?4 AND lo = ?5 AND dead IS NULL",
            )
            .map_err(|e| map_sqlite_err(&e, false))?;
        for hit in &hits {
            let updated = close_stmt
                .execute(params![n, tenant, key, hit.born, hit.lo])
                .map_err(|e| map_sqlite_err(&e, false))?;
            if updated != 1 {
                return Err(ErrCode::State);
            }
        }
    }

    // 3) Insert replacement and remainder births at born = n.
    {
        let mut ins_stmt = conn
            .prepare(
                "INSERT INTO segments (tenant, key, born, dead, lo, hi, tag, origin) \
                 VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6, ?7)",
            )
            .map_err(|e| map_sqlite_err(&e, false))?;
        for b in &births {
            let inserted = ins_stmt
                .execute(params![
                    tenant,
                    key,
                    n,
                    b.lo,
                    b.hi.as_deref(),
                    b.tag,
                    b.origin
                ])
                .map_err(|e| map_sqlite_err(&e, false))?;
            if inserted != 1 {
                return Err(ErrCode::State);
            }
        }
    }

    // 4) Pre-commit invariant checks (also bounds any stray tolerated trigger on segments).
    verify_post_write_invariants(&conn, tenant, key, n, &old_live, &hits, &births)?;

    // 5) Persist put-fk bindings and enforce preventive temporal FKs on v2 DBs.
    if let Some(pk) = parent_key {
        let efk_ins = conn
            .execute(
                "INSERT INTO event_fks (tenant, n, parent_key) VALUES (?1, ?2, ?3)",
                params![tenant, n, pk],
            )
            .map_err(|e| map_sqlite_err(&e, false))?;
        if efk_ins != 1 {
            return Err(ErrCode::State);
        }

        let existing_edge: Option<i64> = conn
            .query_row(
                "SELECT created_at FROM temporal_fks \
                 WHERE tenant = ?1 AND child_key = ?2 AND parent_key = ?3",
                params![tenant, key, pk],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| map_sqlite_err(&e, false))?;
        match existing_edge {
            None => {
                let fk_ins = conn
                    .execute(
                        "INSERT INTO temporal_fks (tenant, child_key, parent_key, created_at) \
                         VALUES (?1, ?2, ?3, ?4)",
                        params![tenant, key, pk, n],
                    )
                    .map_err(|e| map_sqlite_err(&e, false))?;
                if fk_ins != 1 {
                    return Err(ErrCode::State);
                }
            }
            Some(created_at) => {
                if created_at < 1 || created_at >= n {
                    return Err(ErrCode::State);
                }
            }
        }
    }

    if user_version == USER_VERSION_V2 {
        let efk_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM event_fks WHERE tenant = ?1 AND n = ?2",
                params![tenant, n],
                |r| r.get(0),
            )
            .map_err(|e| map_sqlite_err(&e, false))?;
        let expected_efk = i64::from(parent_key.is_some());
        if efk_count != expected_efk {
            return Err(ErrCode::State);
        }

        let edges: Vec<TemporalFkRow> = {
            let mut edge_stmt = conn
                .prepare(
                    "SELECT child_key, parent_key, created_at FROM temporal_fks \
                     WHERE tenant = ?1 AND (child_key = ?2 OR parent_key = ?2) \
                     ORDER BY child_key COLLATE BINARY ASC, parent_key COLLATE BINARY ASC",
                )
                .map_err(|e| map_sqlite_err(&e, false))?;
            let rows = edge_stmt
                .query_map(params![tenant, key], |r| {
                    Ok(TemporalFkRow {
                        child_key: r.get(0)?,
                        parent_key: r.get(1)?,
                        created_at: r.get(2)?,
                    })
                })
                .map_err(|e| map_sqlite_err(&e, false))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| map_sqlite_err(&e, false))?
        };

        for edge in &edges {
            validate_temporal_fk_row(edge, n)?;
            let child_segs = fetch_visible_segments(&conn, tenant, &edge.child_key, n)?;
            let parent_segs = fetch_visible_segments(&conn, tenant, &edge.parent_key, n)?;
            let child_spans = coalesce_segments(&child_segs, n, n)?;
            let parent_spans = coalesce_segments(&parent_segs, n, n)?;
            if !check_temporal_fk(&child_spans, &parent_spans).is_empty() {
                tx.rollback();
                return Err(ErrCode::RefInt);
            }
        }
    }

    tx.commit()?;
    Ok(format!("OK {n}\n"))
}

fn fetch_live_segments(
    conn: &Connection,
    tenant: &str,
    key: &str,
) -> Result<Vec<LiveSeg>, ErrCode> {
    let mut stmt = conn
        .prepare(
            "SELECT born, lo, hi, tag, origin FROM segments \
             WHERE tenant = ?1 AND key = ?2 AND dead IS NULL \
             ORDER BY lo COLLATE BINARY ASC, born ASC",
        )
        .map_err(|e| map_sqlite_err(&e, false))?;
    let rows = stmt
        .query_map(params![tenant, key], |r| {
            Ok(LiveSeg {
                born: r.get(0)?,
                lo: r.get(1)?,
                hi: r.get(2)?,
                tag: r.get(3)?,
                origin: r.get(4)?,
            })
        })
        .map_err(|e| map_sqlite_err(&e, false))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| map_sqlite_err(&e, false))?);
    }
    Ok(out)
}

fn verify_post_write_invariants(
    conn: &Connection,
    tenant: &str,
    key: &str,
    n: i64,
    old_live: &[LiveSeg],
    hits: &[LiveSeg],
    expected_births: &[NewBirth],
) -> Result<(), ErrCode> {
    let new_head = check_tenant_head(conn, tenant)?;
    if new_head != n {
        return Err(ErrCode::State);
    }

    struct ObservedBirth {
        key: String,
        dead: Option<i64>,
        lo: String,
        hi: Option<String>,
        tag: String,
        origin: i64,
    }

    // Verify exact births recorded at born = n for this tenant.
    let mut birth_stmt = conn
        .prepare(
            "SELECT key, dead, lo, hi, tag, origin FROM segments \
             WHERE tenant = ?1 AND born = ?2 \
             ORDER BY key COLLATE BINARY ASC, lo COLLATE BINARY ASC",
        )
        .map_err(|e| map_sqlite_err(&e, false))?;
    let obs_births: Vec<ObservedBirth> = birth_stmt
        .query_map(params![tenant, n], |r| {
            Ok(ObservedBirth {
                key: r.get(0)?,
                dead: r.get(1)?,
                lo: r.get(2)?,
                hi: r.get(3)?,
                tag: r.get(4)?,
                origin: r.get(5)?,
            })
        })
        .map_err(|e| map_sqlite_err(&e, false))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| map_sqlite_err(&e, false))?;

    if obs_births.len() != expected_births.len() {
        return Err(ErrCode::State);
    }
    for (obs, exp) in obs_births.iter().zip(expected_births.iter()) {
        if obs.key != key
            || obs.dead.is_some()
            || obs.lo != exp.lo
            || obs.hi != exp.hi
            || obs.tag != exp.tag
            || obs.origin != exp.origin
        {
            return Err(ErrCode::State);
        }
    }

    // Verify exact closed count at dead = n for this tenant.
    let (closed_total, closed_same_key): (i64, i64) = conn
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN key = ?2 THEN 1 ELSE 0 END), 0) \
             FROM segments WHERE tenant = ?1 AND dead = ?3",
            params![tenant, key, n],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| map_sqlite_err(&e, false))?;
    if closed_total as usize != hits.len() || closed_same_key as usize != hits.len() {
        return Err(ErrCode::State);
    }

    // Verify ordered live set for (tenant, key) is pairwise disjoint and matches expected size.
    let new_live = fetch_live_segments(conn, tenant, key)?;
    let expected_live_len = old_live
        .len()
        .checked_sub(hits.len())
        .and_then(|v| v.checked_add(expected_births.len()))
        .ok_or(ErrCode::State)?;
    if new_live.len() != expected_live_len {
        return Err(ErrCode::State);
    }
    check_live_disjoint(&new_live, n)?;

    // Global & per-tenant row bounds.
    let total_events: i64 = conn
        .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
        .map_err(|e| map_sqlite_err(&e, false))?;
    let total_segments: i64 = conn
        .query_row("SELECT COUNT(*) FROM segments", [], |r| r.get(0))
        .map_err(|e| map_sqlite_err(&e, false))?;
    let tenant_segments: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM segments WHERE tenant = ?1",
            params![tenant],
            |r| r.get(0),
        )
        .map_err(|e| map_sqlite_err(&e, false))?;
    let tenant_live: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM segments WHERE tenant = ?1 AND dead IS NULL",
            params![tenant],
            |r| r.get(0),
        )
        .map_err(|e| map_sqlite_err(&e, false))?;

    if total_events as usize > MAX_EVENTS_TOTAL
        || total_segments as usize > MAX_SEGMENTS_TOTAL
        || tenant_segments > n * 3
        || tenant_live as usize > MAX_LIVE_PER_TENANT
    {
        return Err(ErrCode::State);
    }

    Ok(())
}

fn cmd_get(db: &str, tenant: &str, key: &str, day: &str, cut: i64) -> Result<String, ErrCode> {
    check_existing_regular_single_link(db)?;

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(db, flags).map_err(|e| {
        if check_existing_regular_single_link(db) == Err(ErrCode::Format) {
            ErrCode::Format
        } else {
            map_sqlite_err(&e, true)
        }
    })?;
    configure_connection(&conn, false)?;

    let tx = TxGuard::begin(&conn, "BEGIN DEFERRED;", true)?;
    verify_format_and_schema(&conn, false)?;

    let head = check_tenant_head(&conn, tenant)?;
    if cut > head {
        tx.rollback();
        return Err(ErrCode::Future);
    }

    // As-of visibility: lo <= day < hi AND born <= cut < dead.
    let mut stmt = conn
        .prepare(
            "SELECT tag, origin, born, dead, lo, hi FROM segments \
             WHERE tenant = ?1 \
               AND key = ?2 \
               AND lo <= ?3 \
               AND (hi IS NULL OR ?3 < hi) \
               AND born <= ?4 \
               AND (dead IS NULL OR ?4 < dead)",
        )
        .map_err(|e| map_sqlite_err(&e, false))?;

    struct VisibleRow {
        tag: String,
        origin: i64,
        born: i64,
        dead: Option<i64>,
        lo: String,
        hi: Option<String>,
    }

    let rows: Vec<VisibleRow> = stmt
        .query_map(params![tenant, key, day, cut], |r| {
            Ok(VisibleRow {
                tag: r.get(0)?,
                origin: r.get(1)?,
                born: r.get(2)?,
                dead: r.get(3)?,
                lo: r.get(4)?,
                hi: r.get(5)?,
            })
        })
        .map_err(|e| map_sqlite_err(&e, false))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| map_sqlite_err(&e, false))?;

    drop(stmt);
    tx.rollback();

    match rows.as_slice() {
        [] => Ok("ABSENT\n".to_owned()),
        [row] => {
            if !is_valid_tag(&row.tag)
                || !is_valid_date(&row.lo)
                || !row.hi.as_deref().is_none_or(is_valid_date)
                || validate_range(&row.lo, row.hi.as_deref()).is_err()
                || !(1 <= row.origin
                    && row.origin <= row.born
                    && row.born <= cut
                    && row.born <= head)
                || row.dead.is_some_and(|d| !(row.born < d && d <= head))
            {
                return Err(ErrCode::State);
            }
            Ok(format_get_response(&row.tag, row.origin))
        }
        _ => Err(ErrCode::State),
    }
}

struct TenantHistoryData {
    head: i64,
    events: Vec<EventRow>,
    segments: Vec<SegmentRow>,
    event_fks: Vec<EventFkRow>,
    temporal_fks: Vec<TemporalFkRow>,
}

fn fetch_tenant_history(
    conn: &Connection,
    tenant: &str,
    user_version: i64,
) -> Result<TenantHistoryData, ErrCode> {
    let head = check_tenant_head(conn, tenant)?;

    let events: Vec<EventRow> = {
        let mut stmt = conn
            .prepare(
                "SELECT n, request, stamp, key, lo, hi, tag FROM events \
                 WHERE tenant = ?1 ORDER BY n ASC",
            )
            .map_err(|e| map_sqlite_err(&e, false))?;
        let rows = stmt
            .query_map(params![tenant], |r| {
                Ok(EventRow {
                    n: r.get(0)?,
                    request: r.get(1)?,
                    stamp: r.get(2)?,
                    key: r.get(3)?,
                    lo: r.get(4)?,
                    hi: r.get(5)?,
                    tag: r.get(6)?,
                })
            })
            .map_err(|e| map_sqlite_err(&e, false))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| map_sqlite_err(&e, false))?
    };

    let segments: Vec<SegmentRow> = {
        let mut stmt = conn
            .prepare(
                "SELECT born, dead, key, lo, hi, tag, origin FROM segments \
                 WHERE tenant = ?1 \
                 ORDER BY born ASC, key COLLATE BINARY ASC, lo COLLATE BINARY ASC",
            )
            .map_err(|e| map_sqlite_err(&e, false))?;
        let rows = stmt
            .query_map(params![tenant], |r| {
                Ok(SegmentRow {
                    born: r.get(0)?,
                    dead: r.get(1)?,
                    key: r.get(2)?,
                    lo: r.get(3)?,
                    hi: r.get(4)?,
                    tag: r.get(5)?,
                    origin: r.get(6)?,
                })
            })
            .map_err(|e| map_sqlite_err(&e, false))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| map_sqlite_err(&e, false))?
    };

    let (event_fks, temporal_fks) = if user_version == USER_VERSION_V2 {
        let efks: Vec<EventFkRow> = {
            let mut stmt = conn
                .prepare(
                    "SELECT n, parent_key FROM event_fks \
                     WHERE tenant = ?1 ORDER BY n ASC",
                )
                .map_err(|e| map_sqlite_err(&e, false))?;
            let rows = stmt
                .query_map(params![tenant], |r| {
                    Ok(EventFkRow {
                        n: r.get(0)?,
                        parent_key: r.get(1)?,
                    })
                })
                .map_err(|e| map_sqlite_err(&e, false))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| map_sqlite_err(&e, false))?
        };
        let tfks: Vec<TemporalFkRow> = {
            let mut stmt = conn
                .prepare(
                    "SELECT child_key, parent_key, created_at FROM temporal_fks \
                     WHERE tenant = ?1 \
                     ORDER BY child_key COLLATE BINARY ASC, parent_key COLLATE BINARY ASC",
                )
                .map_err(|e| map_sqlite_err(&e, false))?;
            let rows = stmt
                .query_map(params![tenant], |r| {
                    Ok(TemporalFkRow {
                        child_key: r.get(0)?,
                        parent_key: r.get(1)?,
                        created_at: r.get(2)?,
                    })
                })
                .map_err(|e| map_sqlite_err(&e, false))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| map_sqlite_err(&e, false))?
        };
        (efks, tfks)
    } else {
        (Vec::new(), Vec::new())
    };

    Ok(TenantHistoryData {
        head,
        events,
        segments,
        event_fks,
        temporal_fks,
    })
}

fn cmd_history(db: &str, tenant: &str) -> Result<String, ErrCode> {
    check_existing_regular_single_link(db)?;

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(db, flags).map_err(|e| {
        if check_existing_regular_single_link(db) == Err(ErrCode::Format) {
            ErrCode::Format
        } else {
            map_sqlite_err(&e, true)
        }
    })?;
    configure_connection(&conn, false)?;

    let tx = TxGuard::begin(&conn, "BEGIN DEFERRED;", true)?;
    let user_version = verify_format_and_schema(&conn, false)?;
    let hist = fetch_tenant_history(&conn, tenant, user_version)?;
    tx.rollback();

    validate_and_format_history(tenant, hist.head, &hist.events, &hist.segments)
}

fn cmd_journal(db: &str, tenant: &str, mode: JournalMode) -> Result<String, ErrCode> {
    check_existing_regular_single_link(db)?;

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(db, flags).map_err(|e| {
        if check_existing_regular_single_link(db) == Err(ErrCode::Format) {
            ErrCode::Format
        } else {
            map_sqlite_err(&e, true)
        }
    })?;
    configure_connection(&conn, false)?;

    let tx = TxGuard::begin(&conn, "BEGIN DEFERRED;", true)?;
    let user_version = verify_format_and_schema(&conn, false)?;
    let hist = fetch_tenant_history(&conn, tenant, user_version)?;
    tx.rollback();

    verify_replay_derivation(
        hist.head,
        &hist.events,
        &hist.segments,
        &hist.event_fks,
        &hist.temporal_fks,
        user_version == USER_VERSION_V2,
    )?;
    let summary = build_journal(tenant, &hist.events, &hist.segments, &hist.event_fks)?;
    format_journal(&summary, mode)
}

fn cmd_verify_chain(
    db: &str,
    tenant: &str,
    cut: Option<i64>,
    expected_hash: &str,
) -> Result<String, ErrCode> {
    check_existing_regular_single_link(db)?;

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(db, flags).map_err(|e| {
        if check_existing_regular_single_link(db) == Err(ErrCode::Format) {
            ErrCode::Format
        } else {
            map_sqlite_err(&e, true)
        }
    })?;
    configure_connection(&conn, false)?;

    let tx = TxGuard::begin(&conn, "BEGIN DEFERRED;", true)?;
    let user_version = verify_format_and_schema(&conn, false)?;
    let head = check_tenant_head(&conn, tenant)?;
    let target_cut = cut.unwrap_or(head);
    if target_cut > head {
        tx.rollback();
        return Err(ErrCode::Future);
    }

    let hist = fetch_tenant_history(&conn, tenant, user_version)?;
    tx.rollback();

    verify_replay_derivation(
        hist.head,
        &hist.events,
        &hist.segments,
        &hist.event_fks,
        &hist.temporal_fks,
        user_version == USER_VERSION_V2,
    )?;
    let summary = build_journal(tenant, &hist.events, &hist.segments, &hist.event_fks)?;
    let actual_hash = summary.hash_at_cut(target_cut)?;
    if ct_eq_hex64(actual_hash, expected_hash) {
        Ok(format!("OK {target_cut} {actual_hash}\n"))
    } else {
        Err(ErrCode::Tamper)
    }
}

fn fetch_visible_segments(
    conn: &Connection,
    tenant: &str,
    key: &str,
    cut: i64,
) -> Result<Vec<VisibleSeg>, ErrCode> {
    let mut stmt = conn
        .prepare(
            "SELECT born, dead, lo, hi, tag, origin FROM segments \
             WHERE tenant = ?1 AND key = ?2 \
               AND born <= ?3 AND (dead IS NULL OR ?3 < dead) \
             ORDER BY lo COLLATE BINARY ASC, born ASC",
        )
        .map_err(|e| map_sqlite_err(&e, false))?;
    let rows = stmt
        .query_map(params![tenant, key, cut], |r| {
            Ok(VisibleSeg {
                born: r.get(0)?,
                dead: r.get(1)?,
                lo: r.get(2)?,
                hi: r.get(3)?,
                tag: r.get(4)?,
                origin: r.get(5)?,
            })
        })
        .map_err(|e| map_sqlite_err(&e, false))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| map_sqlite_err(&e, false))?);
    }
    Ok(out)
}

fn cmd_coalesce(db: &str, tenant: &str, key: &str, cut: i64) -> Result<String, ErrCode> {
    check_existing_regular_single_link(db)?;

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(db, flags).map_err(|e| {
        if check_existing_regular_single_link(db) == Err(ErrCode::Format) {
            ErrCode::Format
        } else {
            map_sqlite_err(&e, true)
        }
    })?;
    configure_connection(&conn, false)?;

    let tx = TxGuard::begin(&conn, "BEGIN DEFERRED;", true)?;
    verify_format_and_schema(&conn, false)?;

    let head = check_tenant_head(&conn, tenant)?;
    if cut > head {
        tx.rollback();
        return Err(ErrCode::Future);
    }

    let segs = fetch_visible_segments(&conn, tenant, key, cut)?;
    tx.rollback();

    let spans = coalesce_segments(&segs, cut, head)?;
    format_coalesce(tenant, key, cut, &spans)
}

fn cmd_fk_check(
    db: &str,
    tenant: &str,
    child_key: &str,
    parent_key: &str,
    cut: i64,
) -> Result<String, ErrCode> {
    check_existing_regular_single_link(db)?;

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(db, flags).map_err(|e| {
        if check_existing_regular_single_link(db) == Err(ErrCode::Format) {
            ErrCode::Format
        } else {
            map_sqlite_err(&e, true)
        }
    })?;
    configure_connection(&conn, false)?;

    let tx = TxGuard::begin(&conn, "BEGIN DEFERRED;", true)?;
    verify_format_and_schema(&conn, false)?;

    let head = check_tenant_head(&conn, tenant)?;
    if cut > head {
        tx.rollback();
        return Err(ErrCode::Future);
    }

    let child_segs = fetch_visible_segments(&conn, tenant, child_key, cut)?;
    let parent_segs = fetch_visible_segments(&conn, tenant, parent_key, cut)?;
    tx.rollback();

    let child_spans = coalesce_segments(&child_segs, cut, head)?;
    let parent_spans = coalesce_segments(&parent_segs, cut, head)?;
    let violations = check_temporal_fk(&child_spans, &parent_spans);
    format_fk_check(&violations)
}

fn cmd_diff(db: &str, tenant: &str, key: &str, cut_a: i64, cut_b: i64) -> Result<String, ErrCode> {
    check_existing_regular_single_link(db)?;

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(db, flags).map_err(|e| {
        if check_existing_regular_single_link(db) == Err(ErrCode::Format) {
            ErrCode::Format
        } else {
            map_sqlite_err(&e, true)
        }
    })?;
    configure_connection(&conn, false)?;

    let tx = TxGuard::begin(&conn, "BEGIN DEFERRED;", true)?;
    verify_format_and_schema(&conn, false)?;

    let head = check_tenant_head(&conn, tenant)?;
    if cut_a > head || cut_b > head {
        tx.rollback();
        return Err(ErrCode::Future);
    }

    let segs_a = fetch_visible_segments(&conn, tenant, key, cut_a)?;
    let segs_b = fetch_visible_segments(&conn, tenant, key, cut_b)?;
    tx.rollback();

    validate_visible_segments(&segs_a, cut_a, head)?;
    validate_visible_segments(&segs_b, cut_b, head)?;
    let spans = compute_timeline_diff(&segs_a, &segs_b);
    format_diff(tenant, key, cut_a, cut_b, &spans)
}

#[allow(clippy::too_many_arguments)]
fn cmd_query(
    db: &str,
    tenant: &str,
    key_spec: &KeySpec,
    from_day: &str,
    to_day: Option<&str>,
    tag_spec: &TagSpec,
    cut: i64,
    format: QueryFormat,
) -> Result<String, ErrCode> {
    check_existing_regular_single_link(db)?;

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(db, flags).map_err(|e| {
        if check_existing_regular_single_link(db) == Err(ErrCode::Format) {
            ErrCode::Format
        } else {
            map_sqlite_err(&e, true)
        }
    })?;
    configure_connection(&conn, false)?;

    let tx = TxGuard::begin(&conn, "BEGIN DEFERRED;", true)?;
    verify_format_and_schema(&conn, false)?;

    let head = check_tenant_head(&conn, tenant)?;
    if cut > head {
        tx.rollback();
        return Err(ErrCode::Future);
    }

    let (sql, plan) = select_query_sql(key_spec, to_day.is_some(), tag_spec);
    let mut bind_vals: Vec<SqlValue> = Vec::with_capacity(6);
    bind_vals.push(SqlValue::Text(tenant.to_owned()));
    if let KeySpec::Exact(k) = key_spec {
        bind_vals.push(SqlValue::Text(k.clone()));
    }
    bind_vals.push(SqlValue::Integer(cut));
    bind_vals.push(SqlValue::Text(from_day.to_owned()));
    if let Some(td) = to_day {
        bind_vals.push(SqlValue::Text(td.to_owned()));
    }
    if let TagSpec::Exact(t) = tag_spec {
        bind_vals.push(SqlValue::Text(t.clone()));
    }

    let eqp: Vec<String> = if matches!(format, QueryFormat::Plan | QueryFormat::Json) {
        let eqp_sql = format!("EXPLAIN QUERY PLAN {sql}");
        let mut stmt = conn
            .prepare(&eqp_sql)
            .map_err(|e| map_sqlite_err(&e, false))?;
        let rows = stmt
            .query_map(params_from_iter(bind_vals.iter()), |r| {
                r.get::<_, String>(3)
            })
            .map_err(|e| map_sqlite_err(&e, false))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| map_sqlite_err(&e, false))?
    } else {
        Vec::new()
    };

    if format == QueryFormat::Plan {
        tx.rollback();
        return format_query_plan(plan, &eqp);
    }

    let rows: Vec<QueryRow> = {
        let mut stmt = conn.prepare(sql).map_err(|e| map_sqlite_err(&e, false))?;
        let mapped = stmt
            .query_map(params_from_iter(bind_vals.iter()), |r| {
                Ok(QueryRow {
                    key: r.get(0)?,
                    born: r.get(1)?,
                    dead: r.get(2)?,
                    lo: r.get(3)?,
                    hi: r.get(4)?,
                    tag: r.get(5)?,
                    origin: r.get(6)?,
                })
            })
            .map_err(|e| map_sqlite_err(&e, false))?;
        mapped
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| map_sqlite_err(&e, false))?
    };

    tx.rollback();

    validate_query_rows(&rows, cut, head)?;
    match format {
        QueryFormat::Text => {
            format_query_text(tenant, key_spec, from_day, to_day, tag_spec, cut, &rows)
        }
        QueryFormat::Json => format_query_json(
            tenant, key_spec, from_day, to_day, tag_spec, cut, plan, &eqp, &rows,
        ),
        QueryFormat::Plan => format_query_plan(plan, &eqp),
    }
}

fn verify_core_schema_strict(conn: &Connection, user_version: i64) -> Result<(), ErrCode> {
    let expected = expected_schema(user_version)?;
    let trigger_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'trigger'",
            [],
            |r| r.get(0),
        )
        .map_err(|e| map_sqlite_err(&e, true))?;
    if trigger_count < 0 || trigger_count as usize != expected.triggers.len() {
        return Err(ErrCode::Format);
    }
    Ok(())
}

fn verify_sqlite_integrity(conn: &Connection) -> Result<(), ErrCode> {
    let ic_rows: Vec<String> = {
        let mut stmt = conn
            .prepare("PRAGMA integrity_check;")
            .map_err(|e| map_sqlite_err(&e, false))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| map_sqlite_err(&e, false))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| map_sqlite_err(&e, false))?
    };
    if ic_rows.len() != 1 || ic_rows[0] != "ok" {
        return Err(ErrCode::State);
    }

    let fk_violations: usize = {
        let mut stmt = conn
            .prepare("PRAGMA foreign_key_check;")
            .map_err(|e| map_sqlite_err(&e, false))?;
        let rows = stmt
            .query_map([], |_r| Ok(()))
            .map_err(|e| map_sqlite_err(&e, false))?;
        let mut count = 0usize;
        for r in rows {
            r.map_err(|e| map_sqlite_err(&e, false))?;
            count += 1;
        }
        count
    };
    if fk_violations != 0 {
        return Err(ErrCode::State);
    }
    Ok(())
}

fn extract_db_snapshot(conn: &Connection, user_version: i64) -> Result<DbSnapshot, ErrCode> {
    let tenant_names: Vec<String> = {
        let mut stmt = conn
            .prepare("SELECT DISTINCT tenant FROM events ORDER BY tenant COLLATE BINARY ASC")
            .map_err(|e| map_sqlite_err(&e, false))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| map_sqlite_err(&e, false))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| map_sqlite_err(&e, false))?
    };
    if tenant_names.len() > MAX_TENANTS {
        return Err(ErrCode::State);
    }

    let mut tenants = Vec::with_capacity(tenant_names.len());
    let mut sum_events = 0usize;
    let mut sum_segments = 0usize;
    let mut sum_efks = 0usize;
    let mut sum_tfks = 0usize;

    for tname in tenant_names {
        if !is_valid_id(&tname) {
            return Err(ErrCode::State);
        }
        let hist = fetch_tenant_history(conn, &tname, user_version)?;
        if hist.head < 1 {
            return Err(ErrCode::State);
        }
        verify_replay_derivation(
            hist.head,
            &hist.events,
            &hist.segments,
            &hist.event_fks,
            &hist.temporal_fks,
            user_version == USER_VERSION_V2,
        )?;
        let summary = build_journal(&tname, &hist.events, &hist.segments, &hist.event_fks)?;
        sum_events += hist.events.len();
        sum_segments += hist.segments.len();
        sum_efks += hist.event_fks.len();
        sum_tfks += hist.temporal_fks.len();
        tenants.push(TenantSnapshot {
            tenant: tname,
            head: hist.head,
            chain_hash: summary.head_hash,
            events: hist.events,
            segments: hist.segments,
            event_fks: hist.event_fks,
            temporal_fks: hist.temporal_fks,
        });
    }

    let db_events: i64 = conn
        .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
        .map_err(|e| map_sqlite_err(&e, false))?;
    let db_segments: i64 = conn
        .query_row("SELECT COUNT(*) FROM segments", [], |r| r.get(0))
        .map_err(|e| map_sqlite_err(&e, false))?;
    if db_events < 0
        || db_segments < 0
        || db_events as usize != sum_events
        || db_segments as usize != sum_segments
        || sum_events > MAX_EVENTS_TOTAL
        || sum_segments > MAX_SEGMENTS_TOTAL
    {
        return Err(ErrCode::State);
    }

    if user_version == USER_VERSION_V2 {
        let db_efks: i64 = conn
            .query_row("SELECT COUNT(*) FROM event_fks", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err(&e, false))?;
        let db_tfks: i64 = conn
            .query_row("SELECT COUNT(*) FROM temporal_fks", [], |r| r.get(0))
            .map_err(|e| map_sqlite_err(&e, false))?;
        if db_efks < 0
            || db_tfks < 0
            || db_efks as usize != sum_efks
            || db_tfks as usize != sum_tfks
            || sum_efks == 0
            || sum_tfks == 0
        {
            return Err(ErrCode::State);
        }
    }

    Ok(DbSnapshot {
        schema_version: user_version,
        tenants,
    })
}

fn populate_db_file(tmp_path: &str, snap: &DbSnapshot) -> Result<(), ErrCode> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn =
        Connection::open_with_flags(tmp_path, flags).map_err(|e| map_sqlite_err(&e, true))?;
    configure_connection(&conn, true)?;

    conn.execute_batch(&format!("PRAGMA page_size = {PAGE_SIZE_V1};"))
        .map_err(|e| map_sqlite_err(&e, false))?;
    let jmode = query_pragma_string(&conn, "PRAGMA journal_mode = DELETE;", false)?;
    if !jmode.eq_ignore_ascii_case("delete") {
        return Err(ErrCode::Store);
    }
    if query_pragma_i64(
        &conn,
        &format!("PRAGMA max_page_count = {MAX_PAGE_COUNT_V1};"),
        false,
    )? != MAX_PAGE_COUNT_V1
    {
        return Err(ErrCode::Store);
    }

    let tx = TxGuard::begin(&conn, "BEGIN IMMEDIATE;", false)?;
    conn.execute_batch(&format!(
        "PRAGMA application_id = {APP_ID_V1};\nPRAGMA user_version = {};\n",
        snap.schema_version
    ))
    .map_err(|e| map_sqlite_err(&e, false))?;
    conn.execute_batch(V1_SQL)
        .map_err(|e| map_sqlite_err(&e, false))?;
    if snap.schema_version == USER_VERSION_V2 {
        conn.execute_batch(V2_SQL)
            .map_err(|e| map_sqlite_err(&e, false))?;
    }

    {
        let mut ev_stmt = conn
            .prepare(
                "INSERT INTO events (tenant, n, request, stamp, key, lo, hi, tag) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )
            .map_err(|e| map_sqlite_err(&e, false))?;
        let mut seg_stmt = conn
            .prepare(
                "INSERT INTO segments (tenant, key, born, dead, lo, hi, tag, origin) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )
            .map_err(|e| map_sqlite_err(&e, false))?;

        for t in &snap.tenants {
            for ev in &t.events {
                ev_stmt
                    .execute(params![
                        t.tenant,
                        ev.n,
                        ev.request,
                        ev.stamp,
                        ev.key,
                        ev.lo,
                        ev.hi.as_deref(),
                        ev.tag
                    ])
                    .map_err(|e| map_sqlite_err(&e, false))?;
            }
            for seg in &t.segments {
                seg_stmt
                    .execute(params![
                        t.tenant,
                        seg.key,
                        seg.born,
                        seg.dead,
                        seg.lo,
                        seg.hi.as_deref(),
                        seg.tag,
                        seg.origin
                    ])
                    .map_err(|e| map_sqlite_err(&e, false))?;
            }
        }
    }

    if snap.schema_version == USER_VERSION_V2 {
        let mut efk_stmt = conn
            .prepare("INSERT INTO event_fks (tenant, n, parent_key) VALUES (?1, ?2, ?3)")
            .map_err(|e| map_sqlite_err(&e, false))?;
        let mut tfk_stmt = conn
            .prepare(
                "INSERT INTO temporal_fks (tenant, child_key, parent_key, created_at) \
                 VALUES (?1, ?2, ?3, ?4)",
            )
            .map_err(|e| map_sqlite_err(&e, false))?;
        for t in &snap.tenants {
            for efk in &t.event_fks {
                efk_stmt
                    .execute(params![t.tenant, efk.n, efk.parent_key])
                    .map_err(|e| map_sqlite_err(&e, false))?;
            }
            for tfk in &t.temporal_fks {
                tfk_stmt
                    .execute(params![
                        t.tenant,
                        tfk.child_key,
                        tfk.parent_key,
                        tfk.created_at
                    ])
                    .map_err(|e| map_sqlite_err(&e, false))?;
            }
        }
    }

    tx.commit()?;

    let vtx = TxGuard::begin(&conn, "BEGIN DEFERRED;", true)?;
    let uv = verify_format_and_schema(&conn, true)?;
    if uv != snap.schema_version {
        return Err(ErrCode::State);
    }
    verify_core_schema_strict(&conn, uv)?;
    verify_sqlite_integrity(&conn)?;
    let freelist = query_pragma_i64(&conn, "PRAGMA freelist_count;", false)?;
    if freelist != 0 {
        return Err(ErrCode::State);
    }
    vtx.rollback();
    drop(conn);
    Ok(())
}

fn cmd_export(db: &str, snap: &str) -> Result<String, ErrCode> {
    check_existing_regular_single_link(db)?;
    let tmp = format!("{snap}.tmp");
    check_path_absent(snap)?;
    check_path_absent(&tmp)?;

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(db, flags).map_err(|e| {
        if check_existing_regular_single_link(db) == Err(ErrCode::Format) {
            ErrCode::Format
        } else {
            map_sqlite_err(&e, true)
        }
    })?;
    configure_connection(&conn, false)?;

    let tx = TxGuard::begin(&conn, "BEGIN DEFERRED;", true)?;
    let user_version = verify_format_and_schema(&conn, false)?;
    let db_snap = extract_db_snapshot(&conn, user_version)?;
    tx.rollback();
    drop(conn);

    let (text, body_sha) = serialize_snapshot(&db_snap)?;
    write_new_file_atomic(snap, text.as_bytes())?;

    Ok(format!(
        "OK {} {} {} {}\n",
        db_snap.tenants.len(),
        db_snap.total_events(),
        db_snap.total_segments(),
        body_sha
    ))
}

fn cmd_import(db: &str, snap: &str, expect_sha256: Option<&str>) -> Result<String, ErrCode> {
    let raw = read_regular_single_link_bounded(snap, MAX_SNAP_BYTES)?;
    let (db_snap, body_sha) = parse_and_verify_snapshot(&raw, expect_sha256)?;

    let tmp = format!("{db}.tmp");
    check_path_absent(db)?;
    check_path_absent(&tmp)?;
    check_no_sidecars(db)?;
    check_no_sidecars(&tmp)?;

    let file = create_exclusive_0600_file(&tmp)?;
    drop(file);

    if let Err(e) = populate_db_file(&tmp, &db_snap) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    let sync_res = File::open(&tmp).and_then(|f| f.sync_all());
    if sync_res.is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(ErrCode::Store);
    }

    // Re-check target sidecars immediately before atomic hard-link publication.
    if let Err(e) = check_no_sidecars(db) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = fs::hard_link(&tmp, db) {
        let _ = fs::remove_file(&tmp);
        return if e.kind() == ErrorKind::AlreadyExists {
            Err(ErrCode::Exists)
        } else {
            Err(ErrCode::Store)
        };
    }
    fs::remove_file(&tmp).map_err(|_| ErrCode::Store)?;
    fsync_parent_dir(db)?;

    Ok(format!(
        "OK {} {} {} {}\n",
        db_snap.tenants.len(),
        db_snap.total_events(),
        db_snap.total_segments(),
        body_sha
    ))
}

fn cmd_compact(db: &str) -> Result<String, ErrCode> {
    check_existing_regular_single_link(db)?;
    check_no_sidecars_store(db)?;

    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let conn = Connection::open_with_flags(db, flags).map_err(|e| {
        if check_existing_regular_single_link(db) == Err(ErrCode::Format) {
            ErrCode::Format
        } else {
            map_sqlite_err(&e, true)
        }
    })?;
    configure_connection(&conn, true)?;

    // Pre-flight under BEGIN IMMEDIATE (concurrent writer -> ERR BUSY).
    let (pre_pages, pre_freelist, pre_snap, pre_digest) = {
        let tx = TxGuard::begin(&conn, "BEGIN IMMEDIATE;", true)?;
        let pre_uv = verify_format_and_schema(&conn, true)?;
        verify_core_schema_strict(&conn, pre_uv)?;
        verify_sqlite_integrity(&conn)?;
        let pre_pages = query_pragma_i64(&conn, "PRAGMA page_count;", false)?;
        let pre_freelist = query_pragma_i64(&conn, "PRAGMA freelist_count;", false)?;
        let pre_snap = extract_db_snapshot(&conn, pre_uv)?;
        let pre_digest = compute_state_digest(&pre_snap)?;
        tx.rollback();
        (pre_pages, pre_freelist, pre_snap, pre_digest)
    };

    // Crash-safe in-place VACUUM on the exact same inode (zero SQLITE_READONLY_DBMOVED).
    conn.execute_batch("VACUUM;")
        .map_err(|e| map_sqlite_err(&e, false))?;

    // Post-flight verification & tightened BUSY/STATE classification.
    let (post_pages, post_freelist, post_snap, post_digest) = {
        let tx = TxGuard::begin(&conn, "BEGIN DEFERRED;", true)?;
        let post_uv = verify_format_and_schema(&conn, true)?;
        verify_core_schema_strict(&conn, post_uv)?;
        verify_sqlite_integrity(&conn)?;
        let post_pages = query_pragma_i64(&conn, "PRAGMA page_count;", false)?;
        let post_freelist = query_pragma_i64(&conn, "PRAGMA freelist_count;", false)?;
        let post_snap = extract_db_snapshot(&conn, post_uv)?;
        let post_digest = compute_state_digest(&post_snap)?;
        tx.rollback();
        (post_pages, post_freelist, post_snap, post_digest)
    };
    drop(conn);

    classify_compact_postflight(
        &pre_snap,
        &pre_digest,
        &post_snap,
        &post_digest,
        post_freelist,
    )?;

    fsync_parent_dir(db)?;
    Ok(format!(
        "OK {pre_pages} {post_pages} {pre_freelist} {post_digest}\n"
    ))
}

pub fn execute(cmd: Command) -> Result<String, ErrCode> {
    match cmd {
        Command::Init { db } => cmd_init(&db),
        Command::Put {
            db,
            tenant,
            request,
            stamp,
            key,
            lo,
            hi,
            tag,
        } => put_inner(
            &db,
            &tenant,
            &request,
            &stamp,
            &key,
            &lo,
            hi.as_deref(),
            &tag,
            None,
        ),
        Command::PutFk {
            db,
            tenant,
            request,
            stamp,
            key,
            lo,
            hi,
            tag,
            parent_key,
        } => put_inner(
            &db,
            &tenant,
            &request,
            &stamp,
            &key,
            &lo,
            hi.as_deref(),
            &tag,
            Some(&parent_key),
        ),
        Command::Get {
            db,
            tenant,
            key,
            day,
            cut,
        } => cmd_get(&db, &tenant, &key, &day, cut),
        Command::History { db, tenant } => cmd_history(&db, &tenant),
        Command::Coalesce {
            db,
            tenant,
            key,
            cut,
        } => cmd_coalesce(&db, &tenant, &key, cut),
        Command::FkCheck {
            db,
            tenant,
            child_key,
            parent_key,
            cut,
        } => cmd_fk_check(&db, &tenant, &child_key, &parent_key, cut),
        Command::Journal { db, tenant, mode } => cmd_journal(&db, &tenant, mode),
        Command::VerifyChain {
            db,
            tenant,
            cut,
            expected_hash,
        } => cmd_verify_chain(&db, &tenant, cut, &expected_hash),
        Command::Diff {
            db,
            tenant,
            key,
            cut_a,
            cut_b,
        } => cmd_diff(&db, &tenant, &key, cut_a, cut_b),
        Command::Query {
            db,
            tenant,
            key_spec,
            from_day,
            to_day,
            tag_spec,
            cut,
            format,
        } => cmd_query(
            &db,
            &tenant,
            &key_spec,
            &from_day,
            to_day.as_deref(),
            &tag_spec,
            cut,
            format,
        ),
        Command::Export { db, snap } => cmd_export(&db, &snap),
        Command::Import {
            db,
            snap,
            expect_sha256,
        } => cmd_import(&db, &snap, expect_sha256.as_deref()),
        Command::Compact { db } => cmd_compact(&db),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let dir = std::env::temp_dir().join(format!("bt-audit-store-test-{tag}-{pid}-{n}"));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp dir");
            fs::set_permissions(&dir, Permissions::from_mode(0o700)).expect("chmod 0700");
            Self { path: dir }
        }

        fn file_str(&self, name: &str) -> String {
            self.path.join(name).to_string_lossy().into_owned()
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn fsync_parent_dir_handles_bare_basename() {
        assert_eq!(fsync_parent_dir("demo.db"), Ok(()));
    }

    #[test]
    fn in_place_vacuum_preserves_inode_and_preopened_writer_succeeds_without_dbmoved() {
        let td = TempDirGuard::new("vacuum");
        let db = td.file_str("v.db");
        assert_eq!(cmd_init(&db), Ok("OK\n".to_owned()));
        assert_eq!(
            put_inner(
                &db,
                "a",
                "r1",
                "2026-03-01T00:00:00Z",
                "p",
                "2026-03-01",
                Some("2026-04-01"),
                "PLAN",
                None,
            ),
            Ok("OK 1\n".to_owned())
        );

        let pre_ino = fs::symlink_metadata(&db).expect("pre stat").ino();

        // Open a second connection BEFORE compact to prove zero SQLITE_READONLY_DBMOVED.
        let pre_conn = Connection::open_with_flags(
            &db,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .expect("pre-open");
        configure_connection(&pre_conn, true).expect("configure pre-open");

        let compact_out = cmd_compact(&db).expect("compact ok");
        assert!(compact_out.starts_with("OK "));

        let post_ino = fs::symlink_metadata(&db).expect("post stat").ino();
        assert_eq!(pre_ino, post_ino, "in-place VACUUM must preserve inode");

        // Pre-opened connection commits cleanly after VACUUM without DBMOVED!
        let tx = TxGuard::begin(&pre_conn, "BEGIN IMMEDIATE;", false).expect("begin");
        pre_conn
            .execute(
                "INSERT INTO events (tenant, n, request, stamp, key, lo, hi, tag) \
                 VALUES ('a', 2, 'r2', '2026-03-02T00:00:00Z', 'x', '2026-03-05', '2026-03-10', 'RED')",
                [],
            )
            .expect("insert on pre-opened conn");
        pre_conn
            .execute(
                "INSERT INTO segments (tenant, key, born, dead, lo, hi, tag, origin) \
                 VALUES ('a', 'x', 2, NULL, '2026-03-05', '2026-03-10', 'RED', 2)",
                [],
            )
            .expect("insert seg on pre-opened conn");
        tx.commit().expect("commit on pre-opened conn");
    }

    #[test]
    fn compact_concurrent_head_advance_classified_as_busy() {
        let td = TempDirGuard::new("busy");
        let db = td.file_str("b.db");
        assert_eq!(cmd_init(&db), Ok("OK\n".to_owned()));
        assert_eq!(
            put_inner(
                &db,
                "a",
                "r1",
                "2026-03-01T00:00:00Z",
                "x",
                "2026-03-01",
                Some("2026-04-01"),
                "BLUE",
                None,
            ),
            Ok("OK 1\n".to_owned())
        );

        let conn = Connection::open_with_flags(
            &db,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .expect("open pre");
        configure_connection(&conn, false).expect("cfg");
        let pre_snap = extract_db_snapshot(&conn, USER_VERSION_V1).expect("pre snap");
        let pre_digest = compute_state_digest(&pre_snap).expect("pre digest");
        drop(conn);

        // Concurrent writer commits event 2.
        assert_eq!(
            put_inner(
                &db,
                "a",
                "r2",
                "2026-03-02T00:00:00Z",
                "x",
                "2026-03-10",
                Some("2026-03-15"),
                "RED",
                None,
            ),
            Ok("OK 2\n".to_owned())
        );

        let conn2 = Connection::open_with_flags(
            &db,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .expect("open post");
        configure_connection(&conn2, false).expect("cfg2");
        let post_snap = extract_db_snapshot(&conn2, USER_VERSION_V1).expect("post snap");
        let post_digest = compute_state_digest(&post_snap).expect("post digest");
        drop(conn2);

        assert_eq!(
            classify_compact_postflight(&pre_snap, &pre_digest, &post_snap, &post_digest, 0),
            Err(ErrCode::Busy)
        );
        // Even if the concurrent commit landed after VACUUM and left free pages, still BUSY!
        assert_eq!(
            classify_compact_postflight(&pre_snap, &pre_digest, &post_snap, &post_digest, 4),
            Err(ErrCode::Busy)
        );
    }
}
