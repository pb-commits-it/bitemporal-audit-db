//! Strict domain parsing, civil-day validation, half-open interval algebra,
//! and response formatting for `bt-audit`.
//!
//! Model boundaries:
//! - No retraction to unknown: once a civil day is covered by an assertion,
//!   it cannot return to `ABSENT`. Writing `HOLE` is an explicit assertion of
//!   no plan (rendered as `HOLE <origin>`), distinct from unknown (`ABSENT`).
//! - Half-open proleptic Gregorian intervals `[lo, hi)` over years `0001..=9999`:
//!   finite `hi <= 9999-12-31` is exclusive, so only infinite end (`inf`)
//!   covers `9999-12-31`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;

use crate::hash::is_valid_hex64;

pub const MAX_ARG_LEN: usize = 64;
pub const MAX_TENANTS: usize = 8;
pub const MAX_PUTS_PER_TENANT: i64 = 64;
pub const MAX_EVENTS_TOTAL: usize = 512;
pub const MAX_SEGMENTS_TOTAL: usize = 1536;
pub const MAX_LIVE_PER_TENANT: usize = 128;
pub const MAX_HISTORY_LINES: usize = 257;
pub const MAX_HISTORY_LINE_BYTES: usize = 96;
pub const MAX_JOURNAL_LINE_BYTES: usize = 200;
pub const MAX_FK_VIOLATIONS: usize = 256;
pub const MAX_OUTPUT_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrCode {
    // Exit 2: CLI / field validation
    Usage,
    Id,
    Stamp,
    Date,
    Tag,
    Cut,
    Range,
    Hash,
    // Exit 3: file / format / semantic refusals
    Exists,
    Missing,
    Format,
    Future,
    Reuse,
    Clock,
    Limit,
    RefInt,
    // Exit 4: invariant / contention / storage errors
    State,
    Tamper,
    Busy,
    Store,
}

impl ErrCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrCode::Usage => "USAGE",
            ErrCode::Id => "ID",
            ErrCode::Stamp => "STAMP",
            ErrCode::Date => "DATE",
            ErrCode::Tag => "TAG",
            ErrCode::Cut => "CUT",
            ErrCode::Range => "RANGE",
            ErrCode::Hash => "HASH",
            ErrCode::Exists => "EXISTS",
            ErrCode::Missing => "MISSING",
            ErrCode::Format => "FORMAT",
            ErrCode::Future => "FUTURE",
            ErrCode::Reuse => "REUSE",
            ErrCode::Clock => "CLOCK",
            ErrCode::Limit => "LIMIT",
            ErrCode::RefInt => "REFINT",
            ErrCode::State => "STATE",
            ErrCode::Tamper => "TAMPER",
            ErrCode::Busy => "BUSY",
            ErrCode::Store => "STORE",
        }
    }

    pub fn exit_code(self) -> i32 {
        match self {
            ErrCode::Usage
            | ErrCode::Id
            | ErrCode::Stamp
            | ErrCode::Date
            | ErrCode::Tag
            | ErrCode::Cut
            | ErrCode::Range
            | ErrCode::Hash => 2,
            ErrCode::Exists
            | ErrCode::Missing
            | ErrCode::Format
            | ErrCode::Future
            | ErrCode::Reuse
            | ErrCode::Clock
            | ErrCode::Limit
            | ErrCode::RefInt => 3,
            ErrCode::State | ErrCode::Tamper | ErrCode::Busy | ErrCode::Store => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalMode {
    All,
    Backdates,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySpec {
    All,
    Exact(String),
}

impl KeySpec {
    pub fn as_str(&self) -> &str {
        match self {
            KeySpec::All => "ALL",
            KeySpec::Exact(k) => k.as_str(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TagSpec {
    All,
    NotHole,
    Exact(String),
}

impl TagSpec {
    pub fn as_str(&self) -> &str {
        match self {
            TagSpec::All => "all",
            TagSpec::NotHole => "nohole",
            TagSpec::Exact(t) => t.as_str(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryFormat {
    Text,
    Json,
    Plan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Init {
        db: String,
    },
    Put {
        db: String,
        tenant: String,
        request: String,
        stamp: String,
        key: String,
        lo: String,
        hi: Option<String>,
        tag: String,
    },
    Get {
        db: String,
        tenant: String,
        key: String,
        day: String,
        cut: i64,
    },
    History {
        db: String,
        tenant: String,
    },
    Coalesce {
        db: String,
        tenant: String,
        key: String,
        cut: i64,
    },
    FkCheck {
        db: String,
        tenant: String,
        child_key: String,
        parent_key: String,
        cut: i64,
    },
    PutFk {
        db: String,
        tenant: String,
        request: String,
        stamp: String,
        key: String,
        lo: String,
        hi: Option<String>,
        tag: String,
        parent_key: String,
    },
    Journal {
        db: String,
        tenant: String,
        mode: JournalMode,
    },
    VerifyChain {
        db: String,
        tenant: String,
        cut: Option<i64>,
        expected_hash: String,
    },
    Diff {
        db: String,
        tenant: String,
        key: String,
        cut_a: i64,
        cut_b: i64,
    },
    Query {
        db: String,
        tenant: String,
        key_spec: KeySpec,
        from_day: String,
        to_day: Option<String>,
        tag_spec: TagSpec,
        cut: i64,
        format: QueryFormat,
    },
    Export {
        db: String,
        snap: String,
    },
    Import {
        db: String,
        snap: String,
        expect_sha256: Option<String>,
    },
    Compact {
        db: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveSeg {
    pub born: i64,
    pub lo: String,
    pub hi: Option<String>,
    pub tag: String,
    pub origin: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewBirth {
    pub lo: String,
    pub hi: Option<String>,
    pub tag: String,
    pub origin: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRow {
    pub n: i64,
    pub request: String,
    pub stamp: String,
    pub key: String,
    pub lo: String,
    pub hi: Option<String>,
    pub tag: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentRow {
    pub born: i64,
    pub dead: Option<i64>,
    pub key: String,
    pub lo: String,
    pub hi: Option<String>,
    pub tag: String,
    pub origin: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibleSeg {
    pub born: i64,
    pub dead: Option<i64>,
    pub lo: String,
    pub hi: Option<String>,
    pub tag: String,
    pub origin: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoalescedSpan {
    pub lo: String,
    pub hi: Option<String>,
    pub tag: String,
    pub min_origin: i64,
    pub max_origin: i64,
    pub seg_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FkViolation {
    pub lo: String,
    pub hi: Option<String>,
    pub child_tag: String,
    pub parent_reason: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemporalFkRow {
    pub child_key: String,
    pub parent_key: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventFkRow {
    pub n: i64,
    pub parent_key: String,
}

pub fn validate_temporal_fk_row(row: &TemporalFkRow, head: i64) -> Result<(), ErrCode> {
    if !is_valid_id(&row.child_key)
        || !is_valid_id(&row.parent_key)
        || row.child_key == row.parent_key
        || row.created_at < 1
        || row.created_at > head
    {
        return Err(ErrCode::State);
    }
    Ok(())
}

pub fn validate_event_fk_row(row: &EventFkRow, child_key: &str, head: i64) -> Result<(), ErrCode> {
    if row.n < 1 || row.n > head || !is_valid_id(&row.parent_key) || row.parent_key == child_key {
        return Err(ErrCode::State);
    }
    Ok(())
}

/// Convert a 1-based event ordinal to a safe 0-based slice index without overflow or wraparound.
pub fn checked_event_index(x: i64, len: usize) -> Result<usize, ErrCode> {
    let zero_based = x.checked_sub(1).ok_or(ErrCode::State)?;
    let idx = usize::try_from(zero_based).map_err(|_| ErrCode::State)?;
    if idx >= len {
        return Err(ErrCode::State);
    }
    Ok(idx)
}

pub fn is_valid_arg_envelope(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= MAX_ARG_LEN
        && bytes.iter().all(|&b| (0x21..=0x7E).contains(&b))
}

pub fn is_valid_id(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 16 {
        return false;
    }
    if !b[0].is_ascii_lowercase() {
        return false;
    }
    b[1..]
        .iter()
        .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

pub fn is_valid_db_name(s: &str) -> bool {
    s.strip_suffix(".db").is_some_and(is_valid_id)
}

pub fn is_valid_snap_name(s: &str) -> bool {
    s.strip_suffix(".snap").is_some_and(is_valid_id)
}

pub fn is_valid_tag(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b.len() <= 8 && b.iter().all(|&c| c.is_ascii_uppercase())
}

pub fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

pub fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn parse_2_digits(b: &[u8]) -> Option<u8> {
    if b.len() == 2 && b[0].is_ascii_digit() && b[1].is_ascii_digit() {
        Some((b[0] - b'0') * 10 + (b[1] - b'0'))
    } else {
        None
    }
}

fn parse_4_digits(b: &[u8]) -> Option<u16> {
    if b.len() == 4 && b.iter().all(u8::is_ascii_digit) {
        let mut val: u16 = 0;
        for &d in b {
            val = val * 10 + u16::from(d - b'0');
        }
        Some(val)
    } else {
        None
    }
}

pub fn is_valid_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let Some(year) = parse_4_digits(&b[0..4]) else {
        return false;
    };
    let Some(month) = parse_2_digits(&b[5..7]) else {
        return false;
    };
    let Some(day) = parse_2_digits(&b[8..10]) else {
        return false;
    };
    if year == 0 || !(1..=12).contains(&month) {
        return false;
    }
    let dim = days_in_month(year, month);
    (1..=dim).contains(&day)
}

pub fn parse_hi(s: &str) -> Result<Option<String>, ErrCode> {
    if s == "inf" {
        Ok(None)
    } else if is_valid_date(s) {
        Ok(Some(s.to_owned()))
    } else {
        Err(ErrCode::Date)
    }
}

pub fn is_valid_stamp(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 20 || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z' {
        return false;
    }
    if !is_valid_date(&s[0..10]) {
        return false;
    }
    let Some(hh) = parse_2_digits(&b[11..13]) else {
        return false;
    };
    let Some(mm) = parse_2_digits(&b[14..16]) else {
        return false;
    };
    let Some(ss) = parse_2_digits(&b[17..19]) else {
        return false;
    };
    hh <= 23 && mm <= 59 && ss <= 59
}

pub fn parse_cut(s: &str) -> Result<i64, ErrCode> {
    let b = s.as_bytes();
    match b.len() {
        1 => {
            if b[0].is_ascii_digit() {
                Ok(i64::from(b[0] - b'0'))
            } else {
                Err(ErrCode::Cut)
            }
        }
        2 => {
            if (b'1'..=b'9').contains(&b[0]) && b[1].is_ascii_digit() {
                let v = i64::from((b[0] - b'0') * 10 + (b[1] - b'0'));
                if v <= MAX_PUTS_PER_TENANT {
                    Ok(v)
                } else {
                    Err(ErrCode::Cut)
                }
            } else {
                Err(ErrCode::Cut)
            }
        }
        _ => Err(ErrCode::Cut),
    }
}

pub fn validate_range(lo: &str, hi: Option<&str>) -> Result<(), ErrCode> {
    if let Some(h) = hi {
        if lo >= h {
            return Err(ErrCode::Range);
        }
    }
    Ok(())
}

/// Parse CLI arguments (`argv[1..]`) in strict envelope-then-field validation order.
pub fn parse_args(raw_args: &[OsString]) -> Result<Command, ErrCode> {
    // Stage 1: argument envelope (1..=64 visible ASCII bytes, no spaces),
    // DB grammar, verb, and exact arity.
    let mut args = Vec::with_capacity(raw_args.len());
    for raw in raw_args {
        let bytes = raw.as_bytes();
        if !is_valid_arg_envelope(bytes) {
            return Err(ErrCode::Usage);
        }
        // Visible ASCII is always valid UTF-8.
        let s = std::str::from_utf8(bytes).map_err(|_| ErrCode::Usage)?;
        args.push(s);
    }

    if args.len() < 2 {
        return Err(ErrCode::Usage);
    }
    let db = args[0];
    if !is_valid_db_name(db) {
        return Err(ErrCode::Usage);
    }
    let verb = args[1];

    match verb {
        "init" => {
            if args.len() != 2 {
                return Err(ErrCode::Usage);
            }
            Ok(Command::Init { db: db.to_owned() })
        }
        "put" => {
            if args.len() != 9 {
                return Err(ErrCode::Usage);
            }
            // Stage 2: left-to-right field validation, then RANGE.
            let tenant = args[2];
            if !is_valid_id(tenant) {
                return Err(ErrCode::Id);
            }
            let request = args[3];
            if !is_valid_id(request) {
                return Err(ErrCode::Id);
            }
            let stamp = args[4];
            if !is_valid_stamp(stamp) {
                return Err(ErrCode::Stamp);
            }
            let key = args[5];
            if !is_valid_id(key) {
                return Err(ErrCode::Id);
            }
            let lo = args[6];
            if !is_valid_date(lo) {
                return Err(ErrCode::Date);
            }
            let hi = parse_hi(args[7])?;
            let tag = args[8];
            if !is_valid_tag(tag) {
                return Err(ErrCode::Tag);
            }
            validate_range(lo, hi.as_deref())?;
            Ok(Command::Put {
                db: db.to_owned(),
                tenant: tenant.to_owned(),
                request: request.to_owned(),
                stamp: stamp.to_owned(),
                key: key.to_owned(),
                lo: lo.to_owned(),
                hi,
                tag: tag.to_owned(),
            })
        }
        "get" => {
            if args.len() != 6 {
                return Err(ErrCode::Usage);
            }
            let tenant = args[2];
            if !is_valid_id(tenant) {
                return Err(ErrCode::Id);
            }
            let key = args[3];
            if !is_valid_id(key) {
                return Err(ErrCode::Id);
            }
            let day = args[4];
            if !is_valid_date(day) {
                return Err(ErrCode::Date);
            }
            let cut = parse_cut(args[5])?;
            Ok(Command::Get {
                db: db.to_owned(),
                tenant: tenant.to_owned(),
                key: key.to_owned(),
                day: day.to_owned(),
                cut,
            })
        }
        "history" => {
            if args.len() != 3 {
                return Err(ErrCode::Usage);
            }
            let tenant = args[2];
            if !is_valid_id(tenant) {
                return Err(ErrCode::Id);
            }
            Ok(Command::History {
                db: db.to_owned(),
                tenant: tenant.to_owned(),
            })
        }
        "coalesce" => {
            if args.len() != 5 {
                return Err(ErrCode::Usage);
            }
            let tenant = args[2];
            if !is_valid_id(tenant) {
                return Err(ErrCode::Id);
            }
            let key = args[3];
            if !is_valid_id(key) {
                return Err(ErrCode::Id);
            }
            let cut = parse_cut(args[4])?;
            Ok(Command::Coalesce {
                db: db.to_owned(),
                tenant: tenant.to_owned(),
                key: key.to_owned(),
                cut,
            })
        }
        "fk-check" => {
            if args.len() != 6 {
                return Err(ErrCode::Usage);
            }
            let tenant = args[2];
            if !is_valid_id(tenant) {
                return Err(ErrCode::Id);
            }
            let child_key = args[3];
            if !is_valid_id(child_key) {
                return Err(ErrCode::Id);
            }
            let parent_key = args[4];
            if !is_valid_id(parent_key) {
                return Err(ErrCode::Id);
            }
            let cut = parse_cut(args[5])?;
            if child_key == parent_key {
                return Err(ErrCode::Usage);
            }
            Ok(Command::FkCheck {
                db: db.to_owned(),
                tenant: tenant.to_owned(),
                child_key: child_key.to_owned(),
                parent_key: parent_key.to_owned(),
                cut,
            })
        }
        "put-fk" => {
            if args.len() != 10 {
                return Err(ErrCode::Usage);
            }
            let tenant = args[2];
            if !is_valid_id(tenant) {
                return Err(ErrCode::Id);
            }
            let request = args[3];
            if !is_valid_id(request) {
                return Err(ErrCode::Id);
            }
            let stamp = args[4];
            if !is_valid_stamp(stamp) {
                return Err(ErrCode::Stamp);
            }
            let key = args[5];
            if !is_valid_id(key) {
                return Err(ErrCode::Id);
            }
            let lo = args[6];
            if !is_valid_date(lo) {
                return Err(ErrCode::Date);
            }
            let hi = parse_hi(args[7])?;
            let tag = args[8];
            if !is_valid_tag(tag) {
                return Err(ErrCode::Tag);
            }
            let parent_key = args[9];
            if !is_valid_id(parent_key) {
                return Err(ErrCode::Id);
            }
            validate_range(lo, hi.as_deref())?;
            if key == parent_key {
                return Err(ErrCode::Usage);
            }
            Ok(Command::PutFk {
                db: db.to_owned(),
                tenant: tenant.to_owned(),
                request: request.to_owned(),
                stamp: stamp.to_owned(),
                key: key.to_owned(),
                lo: lo.to_owned(),
                hi,
                tag: tag.to_owned(),
                parent_key: parent_key.to_owned(),
            })
        }
        "journal" => {
            if args.len() != 4 {
                return Err(ErrCode::Usage);
            }
            let tenant = args[2];
            if !is_valid_id(tenant) {
                return Err(ErrCode::Id);
            }
            let mode = match args[3] {
                "all" => JournalMode::All,
                "backdates" => JournalMode::Backdates,
                _ => return Err(ErrCode::Usage),
            };
            Ok(Command::Journal {
                db: db.to_owned(),
                tenant: tenant.to_owned(),
                mode,
            })
        }
        "verify-chain" => match args.len() {
            4 => {
                let tenant = args[2];
                if !is_valid_id(tenant) {
                    return Err(ErrCode::Id);
                }
                let expected_hash = args[3];
                if !is_valid_hex64(expected_hash) {
                    return Err(ErrCode::Hash);
                }
                Ok(Command::VerifyChain {
                    db: db.to_owned(),
                    tenant: tenant.to_owned(),
                    cut: None,
                    expected_hash: expected_hash.to_owned(),
                })
            }
            5 => {
                let tenant = args[2];
                if !is_valid_id(tenant) {
                    return Err(ErrCode::Id);
                }
                let cut = parse_cut(args[3])?;
                let expected_hash = args[4];
                if !is_valid_hex64(expected_hash) {
                    return Err(ErrCode::Hash);
                }
                Ok(Command::VerifyChain {
                    db: db.to_owned(),
                    tenant: tenant.to_owned(),
                    cut: Some(cut),
                    expected_hash: expected_hash.to_owned(),
                })
            }
            _ => Err(ErrCode::Usage),
        },
        "diff" => {
            if args.len() != 6 {
                return Err(ErrCode::Usage);
            }
            let tenant = args[2];
            if !is_valid_id(tenant) {
                return Err(ErrCode::Id);
            }
            let key = args[3];
            if !is_valid_id(key) {
                return Err(ErrCode::Id);
            }
            let cut_a = parse_cut(args[4])?;
            let cut_b = parse_cut(args[5])?;
            Ok(Command::Diff {
                db: db.to_owned(),
                tenant: tenant.to_owned(),
                key: key.to_owned(),
                cut_a,
                cut_b,
            })
        }
        "query" => {
            if args.len() != 9 {
                return Err(ErrCode::Usage);
            }
            let tenant = args[2];
            if !is_valid_id(tenant) {
                return Err(ErrCode::Id);
            }
            let key_spec = if args[3] == "ALL" {
                KeySpec::All
            } else if is_valid_id(args[3]) {
                KeySpec::Exact(args[3].to_owned())
            } else {
                return Err(ErrCode::Id);
            };
            let from_day = args[4];
            if !is_valid_date(from_day) {
                return Err(ErrCode::Date);
            }
            let to_day = parse_hi(args[5])?;
            let tag_spec = if args[6] == "all" {
                TagSpec::All
            } else if args[6] == "nohole" {
                TagSpec::NotHole
            } else if is_valid_tag(args[6]) {
                TagSpec::Exact(args[6].to_owned())
            } else {
                return Err(ErrCode::Tag);
            };
            let cut = parse_cut(args[7])?;
            let format = match args[8] {
                "text" => QueryFormat::Text,
                "json" => QueryFormat::Json,
                "plan" => QueryFormat::Plan,
                _ => return Err(ErrCode::Usage),
            };
            validate_range(from_day, to_day.as_deref())?;
            Ok(Command::Query {
                db: db.to_owned(),
                tenant: tenant.to_owned(),
                key_spec,
                from_day: from_day.to_owned(),
                to_day,
                tag_spec,
                cut,
                format,
            })
        }
        "export" => {
            if args.len() != 3 {
                return Err(ErrCode::Usage);
            }
            let snap = args[2];
            if !is_valid_snap_name(snap) {
                return Err(ErrCode::Usage);
            }
            Ok(Command::Export {
                db: db.to_owned(),
                snap: snap.to_owned(),
            })
        }
        "import" => match args.len() {
            3 => {
                let snap = args[2];
                if !is_valid_snap_name(snap) {
                    return Err(ErrCode::Usage);
                }
                Ok(Command::Import {
                    db: db.to_owned(),
                    snap: snap.to_owned(),
                    expect_sha256: None,
                })
            }
            5 => {
                let snap = args[2];
                if !is_valid_snap_name(snap) || args[3] != "--expect-sha256" {
                    return Err(ErrCode::Usage);
                }
                let expect = args[4];
                if !is_valid_hex64(expect) {
                    return Err(ErrCode::Hash);
                }
                Ok(Command::Import {
                    db: db.to_owned(),
                    snap: snap.to_owned(),
                    expect_sha256: Some(expect.to_owned()),
                })
            }
            _ => Err(ErrCode::Usage),
        },
        "compact" => {
            if args.len() != 2 {
                return Err(ErrCode::Usage);
            }
            Ok(Command::Compact { db: db.to_owned() })
        }
        _ => Err(ErrCode::Usage),
    }
}

pub fn intervals_intersect(a_lo: &str, a_hi: Option<&str>, b_lo: &str, b_hi: Option<&str>) -> bool {
    let a_lt_b_hi = match b_hi {
        None => true,
        Some(bh) => a_lo < bh,
    };
    let b_lt_a_hi = match a_hi {
        None => true,
        Some(ah) => b_lo < ah,
    };
    a_lt_b_hi && b_lt_a_hi
}

pub fn interval_contains(
    outer_lo: &str,
    outer_hi: Option<&str>,
    inner_lo: &str,
    inner_hi: Option<&str>,
) -> bool {
    if outer_lo > inner_lo {
        return false;
    }
    match (outer_hi, inner_hi) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(oh), Some(ih)) => ih <= oh,
    }
}

pub fn tx_intervals_intersect(
    a_born: i64,
    a_dead: Option<i64>,
    b_born: i64,
    b_dead: Option<i64>,
) -> bool {
    let a_lt_b_dead = b_dead.is_none_or(|bd| a_born < bd);
    let b_lt_a_dead = a_dead.is_none_or(|ad| b_born < ad);
    a_lt_b_dead && b_lt_a_dead
}

pub fn check_live_disjoint(segs: &[LiveSeg], max_n: i64) -> Result<(), ErrCode> {
    let mut prev_hi: Option<&str> = None;
    let mut has_prev = false;
    for seg in segs {
        if !is_valid_date(&seg.lo)
            || !seg.hi.as_deref().is_none_or(is_valid_date)
            || !is_valid_tag(&seg.tag)
            || seg.origin < 1
            || seg.origin > seg.born
            || seg.born > max_n
        {
            return Err(ErrCode::State);
        }
        if let Some(h) = seg.hi.as_deref() {
            if seg.lo.as_str() >= h {
                return Err(ErrCode::State);
            }
        }
        if has_prev {
            match prev_hi {
                None => return Err(ErrCode::State),
                Some(ph) => {
                    if ph > seg.lo.as_str() {
                        return Err(ErrCode::State);
                    }
                }
            }
        }
        prev_hi = seg.hi.as_deref();
        has_prev = true;
    }
    Ok(())
}

/// Compute hitting live rows and ordered replacement/remainder births for `[patch_lo, patch_hi)`.
///
/// Works identically whether the patch lies inside existing coverage, crosses
/// uncovered gaps, clips one or both edges of existing live rows, or touches no
/// existing rows at all.
pub fn plan_patch(
    live: &[LiveSeg],
    patch_lo: &str,
    patch_hi: Option<&str>,
    patch_tag: &str,
    n: i64,
) -> Result<(Vec<LiveSeg>, Vec<NewBirth>), ErrCode> {
    check_live_disjoint(live, n - 1)?;

    let mut hits = Vec::new();
    let mut left_rem: Option<NewBirth> = None;
    let mut right_rem: Option<NewBirth> = None;

    for seg in live {
        if intervals_intersect(&seg.lo, seg.hi.as_deref(), patch_lo, patch_hi) {
            if seg.lo.as_str() < patch_lo {
                if left_rem.is_some() {
                    return Err(ErrCode::State);
                }
                left_rem = Some(NewBirth {
                    lo: seg.lo.clone(),
                    hi: Some(patch_lo.to_owned()),
                    tag: seg.tag.clone(),
                    origin: seg.origin,
                });
            }
            if let Some(u) = patch_hi {
                if seg.hi.as_deref().is_none_or(|hh| u < hh) {
                    if right_rem.is_some() {
                        return Err(ErrCode::State);
                    }
                    right_rem = Some(NewBirth {
                        lo: u.to_owned(),
                        hi: seg.hi.clone(),
                        tag: seg.tag.clone(),
                        origin: seg.origin,
                    });
                }
            }
            hits.push(seg.clone());
        }
    }

    let mut births = Vec::with_capacity(3);
    if let Some(lr) = left_rem {
        births.push(lr);
    }
    births.push(NewBirth {
        lo: patch_lo.to_owned(),
        hi: patch_hi.map(str::to_owned),
        tag: patch_tag.to_owned(),
        origin: n,
    });
    if let Some(rr) = right_rem {
        births.push(rr);
    }

    // Verify all births are nonempty and strictly ordered by lo.
    if births.is_empty() || births.len() > 3 {
        return Err(ErrCode::State);
    }
    for (idx, b) in births.iter().enumerate() {
        if let Some(h) = b.hi.as_deref() {
            if b.lo.as_str() >= h {
                return Err(ErrCode::State);
            }
        }
        if idx > 0 && births[idx - 1].lo >= b.lo {
            return Err(ErrCode::State);
        }
    }

    Ok((hits, births))
}

pub fn format_get_response(tag: &str, origin: i64) -> String {
    if tag == "HOLE" {
        format!("HOLE {origin}\n")
    } else {
        format!("VALUE {tag} {origin}\n")
    }
}

/// Validate all structural invariants for a single tenant's history.
pub fn validate_tenant_invariants(
    head: i64,
    events: &[EventRow],
    segments: &[SegmentRow],
) -> Result<(), ErrCode> {
    if !(0..=MAX_PUTS_PER_TENANT).contains(&head) || events.len() != head as usize {
        return Err(ErrCode::State);
    }
    if segments.len() > (head as usize) * 3 || segments.len() > MAX_SEGMENTS_TOTAL {
        return Err(ErrCode::State);
    }

    let mut seen_requests: BTreeSet<&str> = BTreeSet::new();
    let mut prev_stamp: Option<&str> = None;
    for (idx, ev) in events.iter().enumerate() {
        let expected_n = (idx as i64) + 1;
        if ev.n != expected_n
            || !is_valid_id(&ev.request)
            || !seen_requests.insert(&ev.request)
            || !is_valid_stamp(&ev.stamp)
            || !is_valid_id(&ev.key)
            || !is_valid_date(&ev.lo)
            || !ev.hi.as_deref().is_none_or(is_valid_date)
            || !is_valid_tag(&ev.tag)
            || validate_range(&ev.lo, ev.hi.as_deref()).is_err()
        {
            return Err(ErrCode::State);
        }
        if let Some(ps) = prev_stamp {
            if ev.stamp.as_str() < ps {
                return Err(ErrCode::State);
            }
        }
        prev_stamp = Some(&ev.stamp);
    }

    let mut births_per_n = vec![0usize; events.len()];
    let mut live_count = 0usize;
    let mut prev_order: Option<(i64, &str, &str)> = None;
    for seg in segments {
        if seg.origin < 1 || seg.origin > seg.born || seg.born > head {
            return Err(ErrCode::State);
        }
        if let Some(d) = seg.dead {
            if seg.born >= d || d > head {
                return Err(ErrCode::State);
            }
        } else {
            live_count += 1;
        }
        if !is_valid_id(&seg.key)
            || !is_valid_date(&seg.lo)
            || !seg.hi.as_deref().is_none_or(is_valid_date)
            || !is_valid_tag(&seg.tag)
            || validate_range(&seg.lo, seg.hi.as_deref()).is_err()
        {
            return Err(ErrCode::State);
        }
        let cur_order = (seg.born, seg.key.as_str(), seg.lo.as_str());
        if let Some(po) = prev_order {
            if po >= cur_order {
                return Err(ErrCode::State);
            }
        }
        prev_order = Some(cur_order);

        let orig_idx = checked_event_index(seg.origin, events.len())?;
        let born_idx = checked_event_index(seg.born, events.len())?;
        let orig_ev = &events[orig_idx];
        let born_ev = &events[born_idx];
        if seg.key != orig_ev.key || seg.key != born_ev.key || seg.tag != orig_ev.tag {
            return Err(ErrCode::State);
        }
        if !interval_contains(
            &orig_ev.lo,
            orig_ev.hi.as_deref(),
            &seg.lo,
            seg.hi.as_deref(),
        ) {
            return Err(ErrCode::State);
        }
        births_per_n[born_idx] += 1;
    }

    if live_count > MAX_LIVE_PER_TENANT {
        return Err(ErrCode::State);
    }
    for &c in &births_per_n {
        if c == 0 || c > 3 {
            return Err(ErrCode::State);
        }
    }

    // Verify 2D pairwise non-overlap across all segments of each key (<= 192 rows).
    for i in 0..segments.len() {
        let a = &segments[i];
        for b in &segments[(i + 1)..] {
            if a.key != b.key {
                continue;
            }
            if intervals_intersect(&a.lo, a.hi.as_deref(), &b.lo, b.hi.as_deref())
                && tx_intervals_intersect(a.born, a.dead, b.born, b.dead)
            {
                return Err(ErrCode::State);
            }
        }
    }

    Ok(())
}

/// Replay `events` from empty through `plan_patch` and verify exact equality of
/// all persisted `segments`, `event_fks`, `temporal_fks`, and preventive FK
/// containment at every cut `created_at..=head`.
///
/// Note: A tenant in a v2 database may legitimately have zero FK rows (another
/// tenant may have upgraded the database); database-wide non-empty FK checks
/// are enforced at database/snapshot scope, never per tenant.
pub fn verify_replay_derivation(
    head: i64,
    events: &[EventRow],
    segments: &[SegmentRow],
    event_fks: &[EventFkRow],
    temporal_fks: &[TemporalFkRow],
    is_v2: bool,
) -> Result<(), ErrCode> {
    validate_tenant_invariants(head, events, segments)?;

    if !is_v2 && (!event_fks.is_empty() || !temporal_fks.is_empty()) {
        return Err(ErrCode::State);
    }

    let mut efk_by_n: BTreeMap<i64, &str> = BTreeMap::new();
    let mut prev_efk_n: Option<i64> = None;
    for efk in event_fks {
        let idx = checked_event_index(efk.n, events.len())?;
        validate_event_fk_row(efk, &events[idx].key, head)?;
        if prev_efk_n.is_some_and(|pn| pn >= efk.n) {
            return Err(ErrCode::State);
        }
        prev_efk_n = Some(efk.n);
        if efk_by_n.insert(efk.n, efk.parent_key.as_str()).is_some() {
            return Err(ErrCode::State);
        }
    }

    let mut prev_tfk: Option<(&str, &str)> = None;
    for tfk in temporal_fks {
        validate_temporal_fk_row(tfk, head)?;
        let idx = checked_event_index(tfk.created_at, events.len())?;
        if events[idx].key != tfk.child_key {
            return Err(ErrCode::State);
        }
        let cur = (tfk.child_key.as_str(), tfk.parent_key.as_str());
        if let Some(prev) = prev_tfk {
            if prev >= cur {
                return Err(ErrCode::State);
            }
        }
        prev_tfk = Some(cur);
    }

    let mut live_by_key: BTreeMap<String, Vec<LiveSeg>> = BTreeMap::new();
    let mut derived_segments: Vec<SegmentRow> = Vec::with_capacity(segments.len());
    let mut active_fks: BTreeMap<(String, String), i64> = BTreeMap::new();

    for ev in events {
        let (hits, births) = {
            let live = live_by_key.entry(ev.key.clone()).or_default();
            let (hits, births) = plan_patch(live, &ev.lo, ev.hi.as_deref(), &ev.tag, ev.n)?;
            live.retain(|s| !hits.iter().any(|h| h.born == s.born && h.lo == s.lo));
            for b in &births {
                live.push(LiveSeg {
                    born: ev.n,
                    lo: b.lo.clone(),
                    hi: b.hi.clone(),
                    tag: b.tag.clone(),
                    origin: b.origin,
                });
            }
            live.sort_by(|a, b| {
                a.lo.as_bytes()
                    .cmp(b.lo.as_bytes())
                    .then_with(|| a.born.cmp(&b.born))
            });
            check_live_disjoint(live, ev.n)?;
            (hits, births)
        };

        for hit in &hits {
            let mut matched = 0usize;
            for seg in &mut derived_segments {
                if seg.key == ev.key
                    && seg.born == hit.born
                    && seg.lo == hit.lo
                    && seg.dead.is_none()
                {
                    seg.dead = Some(ev.n);
                    matched += 1;
                }
            }
            if matched != 1 {
                return Err(ErrCode::State);
            }
        }

        for b in &births {
            derived_segments.push(SegmentRow {
                born: ev.n,
                dead: None,
                key: ev.key.clone(),
                lo: b.lo.clone(),
                hi: b.hi.clone(),
                tag: b.tag.clone(),
                origin: b.origin,
            });
        }

        let live_total: usize = live_by_key.values().map(Vec::len).sum();
        if live_total > MAX_LIVE_PER_TENANT {
            return Err(ErrCode::State);
        }

        if is_v2 {
            if let Some(&pk) = efk_by_n.get(&ev.n) {
                active_fks
                    .entry((ev.key.clone(), pk.to_owned()))
                    .or_insert(ev.n);
            }
            for (child_k, parent_k) in active_fks.keys() {
                if child_k == &ev.key || parent_k == &ev.key {
                    let child_vis: Vec<VisibleSeg> = live_by_key
                        .get(child_k)
                        .map(|v| {
                            v.iter()
                                .map(|s| VisibleSeg {
                                    born: s.born,
                                    dead: None,
                                    lo: s.lo.clone(),
                                    hi: s.hi.clone(),
                                    tag: s.tag.clone(),
                                    origin: s.origin,
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let parent_vis: Vec<VisibleSeg> = live_by_key
                        .get(parent_k)
                        .map(|v| {
                            v.iter()
                                .map(|s| VisibleSeg {
                                    born: s.born,
                                    dead: None,
                                    lo: s.lo.clone(),
                                    hi: s.hi.clone(),
                                    tag: s.tag.clone(),
                                    origin: s.origin,
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let child_spans = coalesce_segments(&child_vis, ev.n, ev.n)?;
                    let parent_spans = coalesce_segments(&parent_vis, ev.n, ev.n)?;
                    if !check_temporal_fk(&child_spans, &parent_spans).is_empty() {
                        return Err(ErrCode::State);
                    }
                }
            }
        }
    }

    derived_segments.sort_by(|a, b| {
        a.born
            .cmp(&b.born)
            .then_with(|| a.key.as_bytes().cmp(b.key.as_bytes()))
            .then_with(|| a.lo.as_bytes().cmp(b.lo.as_bytes()))
    });
    if derived_segments != segments {
        return Err(ErrCode::State);
    }

    let derived_tfks: Vec<TemporalFkRow> = active_fks
        .into_iter()
        .map(|((child_key, parent_key), created_at)| TemporalFkRow {
            child_key,
            parent_key,
            created_at,
        })
        .collect();
    if derived_tfks != temporal_fks {
        return Err(ErrCode::State);
    }

    Ok(())
}

/// Validate all history invariants and build the bounded ASCII response buffer.
pub fn validate_and_format_history(
    tenant: &str,
    head: i64,
    events: &[EventRow],
    segments: &[SegmentRow],
) -> Result<String, ErrCode> {
    validate_tenant_invariants(head, events, segments)?;

    // Buffer and bound-check every output line before returning.
    let mut out = String::new();
    let mut line_count = 0usize;
    let mut push_line = |line: &str| -> Result<(), ErrCode> {
        line_count += 1;
        if line_count > MAX_HISTORY_LINES
            || line.len() + 1 > MAX_HISTORY_LINE_BYTES
            || out.len() + line.len() + 1 > MAX_OUTPUT_BYTES
        {
            return Err(ErrCode::State);
        }
        out.push_str(line);
        out.push('\n');
        Ok(())
    };

    push_line(&format!("H {tenant} {head}"))?;

    let mut seg_idx = 0usize;
    for ev in events {
        let ev_hi = ev.hi.as_deref().unwrap_or("inf");
        push_line(&format!(
            "T {} {} {} {} {} {} {}",
            ev.n, ev.request, ev.stamp, ev.key, ev.lo, ev_hi, ev.tag
        ))?;

        let mut prev_key_lo: Option<(&str, &str)> = None;
        while seg_idx < segments.len() && segments[seg_idx].born == ev.n {
            let s = &segments[seg_idx];
            if let Some((pk, pl)) = prev_key_lo {
                if (pk, pl) >= (s.key.as_str(), s.lo.as_str()) {
                    return Err(ErrCode::State);
                }
            }
            prev_key_lo = Some((s.key.as_str(), s.lo.as_str()));
            let dead_s = match s.dead {
                None => "inf".to_owned(),
                Some(d) => d.to_string(),
            };
            let hi_s = s.hi.as_deref().unwrap_or("inf");
            push_line(&format!(
                "R {} {} {} {} {} {} {}",
                s.born, dead_s, s.key, s.lo, hi_s, s.tag, s.origin
            ))?;
            seg_idx += 1;
        }
    }

    if seg_idx != segments.len() {
        return Err(ErrCode::State);
    }

    Ok(out)
}

/// Validate visibility, ordering, and pairwise disjointness of segments at `cut <= head`.
pub fn validate_visible_segments(segs: &[VisibleSeg], cut: i64, head: i64) -> Result<(), ErrCode> {
    if cut < 0 || cut > head || head > MAX_PUTS_PER_TENANT {
        return Err(ErrCode::State);
    }
    if cut == 0 && !segs.is_empty() {
        return Err(ErrCode::State);
    }

    let mut prev_hi: Option<&str> = None;
    let mut has_prev = false;

    for seg in segs {
        if !is_valid_date(&seg.lo)
            || !seg.hi.as_deref().is_none_or(is_valid_date)
            || !is_valid_tag(&seg.tag)
            || validate_range(&seg.lo, seg.hi.as_deref()).is_err()
            || seg.origin < 1
            || seg.origin > seg.born
            || seg.born > cut
        {
            return Err(ErrCode::State);
        }
        if let Some(d) = seg.dead {
            if seg.born >= d || d > head || cut >= d {
                return Err(ErrCode::State);
            }
        }
        if has_prev {
            match prev_hi {
                None => return Err(ErrCode::State),
                Some(ph) => {
                    if ph > seg.lo.as_str() {
                        return Err(ErrCode::State);
                    }
                }
            }
        }
        prev_hi = seg.hi.as_deref();
        has_prev = true;
    }
    Ok(())
}

/// Validate visibility, ordering, and pairwise disjointness at `cut <= head`,
/// then merge touching same-tag spans (regardless of origin) while preserving
/// `HOLE` distinct from `ABSENT`.
pub fn coalesce_segments(
    segs: &[VisibleSeg],
    cut: i64,
    head: i64,
) -> Result<Vec<CoalescedSpan>, ErrCode> {
    validate_visible_segments(segs, cut, head)?;

    let mut out: Vec<CoalescedSpan> = Vec::with_capacity(segs.len());
    for seg in segs {
        if let Some(last) = out.last_mut() {
            if last.hi.as_deref() == Some(seg.lo.as_str()) && last.tag == seg.tag {
                last.hi = seg.hi.clone();
                if seg.origin < last.min_origin {
                    last.min_origin = seg.origin;
                }
                if seg.origin > last.max_origin {
                    last.max_origin = seg.origin;
                }
                last.seg_count += 1;
                continue;
            }
        }

        out.push(CoalescedSpan {
            lo: seg.lo.clone(),
            hi: seg.hi.clone(),
            tag: seg.tag.clone(),
            min_origin: seg.origin,
            max_origin: seg.origin,
            seg_count: 1,
        });
    }

    Ok(out)
}

pub fn format_coalesce(
    tenant: &str,
    key: &str,
    cut: i64,
    spans: &[CoalescedSpan],
) -> Result<String, ErrCode> {
    let mut out = format!("COALESCE {tenant} {key} {cut} {}\n", spans.len());
    if out.len() > MAX_OUTPUT_BYTES {
        return Err(ErrCode::State);
    }
    for sp in spans {
        let hi_s = sp.hi.as_deref().unwrap_or("inf");
        let line = format!(
            "M {} {} {} {} {} {}\n",
            sp.lo, hi_s, sp.tag, sp.min_origin, sp.max_origin, sp.seg_count
        );
        if out.len() + line.len() > MAX_OUTPUT_BYTES {
            return Err(ErrCode::State);
        }
        out.push_str(&line);
    }
    Ok(out)
}

fn min_hi<'a>(a: Option<&'a str>, b: Option<&'a str>) -> Option<&'a str> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(sa), Some(sb)) => Some(if sa <= sb { sa } else { sb }),
    }
}

fn push_fk_violation(
    out: &mut Vec<FkViolation>,
    lo: &str,
    hi: Option<&str>,
    child_tag: &str,
    parent_reason: &'static str,
) {
    if let Some(last) = out.last_mut() {
        if last.hi.as_deref() == Some(lo)
            && last.child_tag == child_tag
            && last.parent_reason == parent_reason
        {
            last.hi = hi.map(str::to_owned);
            return;
        }
    }
    out.push(FkViolation {
        lo: lo.to_owned(),
        hi: hi.map(str::to_owned),
        child_tag: child_tag.to_owned(),
        parent_reason,
    });
}

/// Compute minimal disjoint temporal foreign-key violations where a non-`HOLE`
/// child interval is not covered by a non-`HOLE` parent interval.
pub fn check_temporal_fk(child: &[CoalescedSpan], parent: &[CoalescedSpan]) -> Vec<FkViolation> {
    let mut violations = Vec::new();
    let mut p_idx = 0usize;

    for c in child {
        if c.tag == "HOLE" {
            continue;
        }
        let mut cur_lo: &str = c.lo.as_str();
        let c_hi = c.hi.as_deref();

        while c_hi.is_none_or(|ch| cur_lo < ch) {
            while p_idx < parent.len() && parent[p_idx].hi.as_deref().is_some_and(|ph| ph <= cur_lo)
            {
                p_idx += 1;
            }
            if p_idx >= parent.len() {
                push_fk_violation(&mut violations, cur_lo, c_hi, &c.tag, "ABSENT");
                break;
            }
            let p = &parent[p_idx];
            if c_hi.is_some_and(|ch| p.lo.as_str() >= ch) {
                push_fk_violation(&mut violations, cur_lo, c_hi, &c.tag, "ABSENT");
                break;
            }
            if p.lo.as_str() > cur_lo {
                push_fk_violation(
                    &mut violations,
                    cur_lo,
                    Some(p.lo.as_str()),
                    &c.tag,
                    "ABSENT",
                );
                cur_lo = p.lo.as_str();
                continue;
            }
            let seg_end = min_hi(c_hi, p.hi.as_deref());
            if p.tag == "HOLE" {
                push_fk_violation(&mut violations, cur_lo, seg_end, &c.tag, "HOLE");
            }
            if seg_end == c_hi {
                break;
            }
            if let Some(next_lo) = seg_end {
                cur_lo = next_lo;
            } else {
                break;
            }
        }
    }

    violations
}

pub fn format_fk_check(violations: &[FkViolation]) -> Result<String, ErrCode> {
    if violations.is_empty() {
        return Ok("OK\n".to_owned());
    }
    if violations.len() > MAX_FK_VIOLATIONS {
        return Err(ErrCode::State);
    }
    let mut out = format!("VIOLATIONS {}\n", violations.len());
    for v in violations {
        let hi_s = v.hi.as_deref().unwrap_or("inf");
        let line = format!("V {} {} {} {}\n", v.lo, hi_s, v.child_tag, v.parent_reason);
        if out.len() + line.len() > MAX_OUTPUT_BYTES {
            return Err(ErrCode::State);
        }
        out.push_str(&line);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(
        born: i64,
        dead: Option<i64>,
        lo: &str,
        hi: Option<&str>,
        tag: &str,
        origin: i64,
    ) -> VisibleSeg {
        VisibleSeg {
            born,
            dead,
            lo: lo.to_owned(),
            hi: hi.map(str::to_owned),
            tag: tag.to_owned(),
            origin,
        }
    }

    fn span(lo: &str, hi: Option<&str>, tag: &str) -> CoalescedSpan {
        CoalescedSpan {
            lo: lo.to_owned(),
            hi: hi.map(str::to_owned),
            tag: tag.to_owned(),
            min_origin: 1,
            max_origin: 1,
            seg_count: 1,
        }
    }

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn checked_event_index_boundaries() {
        assert_eq!(checked_event_index(i64::MIN, 5), Err(ErrCode::State));
        assert_eq!(checked_event_index(-1, 5), Err(ErrCode::State));
        assert_eq!(checked_event_index(0, 5), Err(ErrCode::State));
        assert_eq!(checked_event_index(1, 5), Ok(0));
        assert_eq!(checked_event_index(5, 5), Ok(4));
        assert_eq!(checked_event_index(6, 5), Err(ErrCode::State));
        assert_eq!(checked_event_index(i64::MAX, 5), Err(ErrCode::State));
        assert_eq!(checked_event_index(1, 0), Err(ErrCode::State));
    }

    #[test]
    fn coalesce_merges_touching_same_tag_and_preserves_gaps_and_holes() {
        let segs = vec![
            seg(1, None, "2026-03-01", Some("2026-03-10"), "BLUE", 1),
            seg(3, None, "2026-03-10", Some("2026-03-20"), "BLUE", 2),
            seg(4, None, "2026-03-20", Some("2026-03-25"), "RED", 4),
            seg(5, None, "2026-03-30", Some("2026-04-01"), "HOLE", 5),
            seg(6, None, "2026-04-01", Some("9999-12-31"), "HOLE", 6),
            seg(7, None, "9999-12-31", None, "GREEN", 7),
        ];
        let out = coalesce_segments(&segs, 7, 7).expect("valid coalesce");
        assert_eq!(
            out,
            vec![
                CoalescedSpan {
                    lo: "2026-03-01".to_owned(),
                    hi: Some("2026-03-20".to_owned()),
                    tag: "BLUE".to_owned(),
                    min_origin: 1,
                    max_origin: 2,
                    seg_count: 2,
                },
                CoalescedSpan {
                    lo: "2026-03-20".to_owned(),
                    hi: Some("2026-03-25".to_owned()),
                    tag: "RED".to_owned(),
                    min_origin: 4,
                    max_origin: 4,
                    seg_count: 1,
                },
                CoalescedSpan {
                    lo: "2026-03-30".to_owned(),
                    hi: Some("9999-12-31".to_owned()),
                    tag: "HOLE".to_owned(),
                    min_origin: 5,
                    max_origin: 6,
                    seg_count: 2,
                },
                CoalescedSpan {
                    lo: "9999-12-31".to_owned(),
                    hi: None,
                    tag: "GREEN".to_owned(),
                    min_origin: 7,
                    max_origin: 7,
                    seg_count: 1,
                },
            ]
        );
    }

    #[test]
    fn coalesce_rejects_overlap_and_dead_past_head() {
        let overlap = vec![
            seg(1, None, "2026-03-01", Some("2026-03-15"), "BLUE", 1),
            seg(2, None, "2026-03-10", Some("2026-03-20"), "RED", 2),
        ];
        assert_eq!(coalesce_segments(&overlap, 2, 2), Err(ErrCode::State));

        let bad_dead = vec![seg(1, Some(5), "2026-03-01", Some("2026-03-15"), "BLUE", 1)];
        assert_eq!(coalesce_segments(&bad_dead, 2, 4), Err(ErrCode::State));

        let closed_at_cut = vec![seg(1, Some(2), "2026-03-01", Some("2026-03-15"), "BLUE", 1)];
        assert_eq!(coalesce_segments(&closed_at_cut, 2, 3), Err(ErrCode::State));
    }

    #[test]
    fn fk_check_covers_contained_overhangs_holes_and_inf() {
        let parent = vec![
            span("2026-03-05", Some("2026-03-10"), "GREEN"),
            span("2026-03-10", Some("2026-03-15"), "HOLE"),
            span("2026-03-20", Some("2026-04-01"), "RED"),
        ];
        let child = vec![
            span("2026-03-01", Some("2026-04-10"), "BLUE"),
            span("2026-05-01", None, "HOLE"),
        ];
        let viols = check_temporal_fk(&child, &parent);
        assert_eq!(
            viols,
            vec![
                FkViolation {
                    lo: "2026-03-01".to_owned(),
                    hi: Some("2026-03-05".to_owned()),
                    child_tag: "BLUE".to_owned(),
                    parent_reason: "ABSENT",
                },
                FkViolation {
                    lo: "2026-03-10".to_owned(),
                    hi: Some("2026-03-15".to_owned()),
                    child_tag: "BLUE".to_owned(),
                    parent_reason: "HOLE",
                },
                FkViolation {
                    lo: "2026-03-15".to_owned(),
                    hi: Some("2026-03-20".to_owned()),
                    child_tag: "BLUE".to_owned(),
                    parent_reason: "ABSENT",
                },
                FkViolation {
                    lo: "2026-04-01".to_owned(),
                    hi: Some("2026-04-10".to_owned()),
                    child_tag: "BLUE".to_owned(),
                    parent_reason: "ABSENT",
                },
            ]
        );

        let inf_parent = vec![span("2026-03-01", None, "GREEN")];
        let inf_child = vec![span("2026-03-05", None, "BLUE")];
        assert!(check_temporal_fk(&inf_child, &inf_parent).is_empty());

        let finite_parent = vec![span("2026-03-01", Some("9999-12-31"), "GREEN")];
        assert_eq!(
            check_temporal_fk(&inf_child, &finite_parent),
            vec![FkViolation {
                lo: "9999-12-31".to_owned(),
                hi: None,
                child_tag: "BLUE".to_owned(),
                parent_reason: "ABSENT",
            }]
        );
    }

    #[test]
    fn parse_coalesce_and_fk_commands_and_precedence() {
        assert_eq!(
            parse_args(&os_args(&["a.db", "fk-check", "t", "x", "x", "0"])),
            Err(ErrCode::Usage)
        );
        assert_eq!(
            parse_args(&os_args(&["a.db", "fk-check", "t", "x", "x", "99"])),
            Err(ErrCode::Cut)
        );
        assert_eq!(
            parse_args(&os_args(&[
                "a.db",
                "put-fk",
                "t",
                "r1",
                "2026-03-10T00:00:00Z",
                "x",
                "2026-03-10",
                "2026-03-10",
                "BLUE",
                "x",
            ])),
            Err(ErrCode::Range)
        );
        assert_eq!(
            parse_args(&os_args(&[
                "a.db",
                "put-fk",
                "t",
                "r1",
                "2026-03-10T00:00:00Z",
                "x",
                "2026-03-10",
                "2026-03-20",
                "BLUE",
                "x",
            ])),
            Err(ErrCode::Usage)
        );
    }

    #[test]
    fn replay_derivation_rejects_omitted_births_and_accepts_fk_free_v2_tenant() {
        let events = vec![
            EventRow {
                n: 1,
                request: "r1".to_owned(),
                stamp: "2026-03-10T09:00:00Z".to_owned(),
                key: "x".to_owned(),
                lo: "2026-03-10".to_owned(),
                hi: Some("2026-04-01".to_owned()),
                tag: "BLUE".to_owned(),
            },
            EventRow {
                n: 2,
                request: "r2".to_owned(),
                stamp: "2026-03-12T09:00:00Z".to_owned(),
                key: "x".to_owned(),
                lo: "2026-03-14".to_owned(),
                hi: Some("2026-03-18".to_owned()),
                tag: "RED".to_owned(),
            },
        ];
        // Omitted-birth counterexample: only left remainder of BLUE survives; RED and right remainder omitted.
        let omitted_segs = vec![
            SegmentRow {
                born: 1,
                dead: Some(2),
                key: "x".to_owned(),
                lo: "2026-03-10".to_owned(),
                hi: Some("2026-04-01".to_owned()),
                tag: "BLUE".to_owned(),
                origin: 1,
            },
            SegmentRow {
                born: 2,
                dead: None,
                key: "x".to_owned(),
                lo: "2026-03-10".to_owned(),
                hi: Some("2026-03-14".to_owned()),
                tag: "BLUE".to_owned(),
                origin: 1,
            },
        ];
        assert!(validate_tenant_invariants(2, &events, &omitted_segs).is_ok());
        assert_eq!(
            verify_replay_derivation(2, &events, &omitted_segs, &[], &[], false),
            Err(ErrCode::State)
        );

        let full_segs = vec![
            SegmentRow {
                born: 1,
                dead: Some(2),
                key: "x".to_owned(),
                lo: "2026-03-10".to_owned(),
                hi: Some("2026-04-01".to_owned()),
                tag: "BLUE".to_owned(),
                origin: 1,
            },
            SegmentRow {
                born: 2,
                dead: None,
                key: "x".to_owned(),
                lo: "2026-03-10".to_owned(),
                hi: Some("2026-03-14".to_owned()),
                tag: "BLUE".to_owned(),
                origin: 1,
            },
            SegmentRow {
                born: 2,
                dead: None,
                key: "x".to_owned(),
                lo: "2026-03-14".to_owned(),
                hi: Some("2026-03-18".to_owned()),
                tag: "RED".to_owned(),
                origin: 2,
            },
            SegmentRow {
                born: 2,
                dead: None,
                key: "x".to_owned(),
                lo: "2026-03-18".to_owned(),
                hi: Some("2026-04-01".to_owned()),
                tag: "BLUE".to_owned(),
                origin: 1,
            },
        ];
        assert!(verify_replay_derivation(2, &events, &full_segs, &[], &[], false).is_ok());
        // Valid v2 tenant with zero FKs must also pass per-tenant replay derivation.
        assert!(verify_replay_derivation(2, &events, &full_segs, &[], &[], true).is_ok());
    }
}
