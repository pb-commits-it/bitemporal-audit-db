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

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;

pub const MAX_ARG_LEN: usize = 64;
pub const MAX_TENANTS: usize = 8;
pub const MAX_PUTS_PER_TENANT: i64 = 64;
pub const MAX_EVENTS_TOTAL: usize = 512;
pub const MAX_SEGMENTS_TOTAL: usize = 1536;
pub const MAX_LIVE_PER_TENANT: usize = 128;
pub const MAX_HISTORY_LINES: usize = 257;
pub const MAX_HISTORY_LINE_BYTES: usize = 96;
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
    // Exit 3: file / format / semantic refusals
    Exists,
    Missing,
    Format,
    Future,
    Reuse,
    Clock,
    Limit,
    // Exit 4: invariant / contention / storage errors
    State,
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
            ErrCode::Exists => "EXISTS",
            ErrCode::Missing => "MISSING",
            ErrCode::Format => "FORMAT",
            ErrCode::Future => "FUTURE",
            ErrCode::Reuse => "REUSE",
            ErrCode::Clock => "CLOCK",
            ErrCode::Limit => "LIMIT",
            ErrCode::State => "STATE",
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
            | ErrCode::Range => 2,
            ErrCode::Exists
            | ErrCode::Missing
            | ErrCode::Format
            | ErrCode::Future
            | ErrCode::Reuse
            | ErrCode::Clock
            | ErrCode::Limit => 3,
            ErrCode::State | ErrCode::Busy | ErrCode::Store => 4,
        }
    }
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
        _ => Err(ErrCode::Usage),
    }
}

pub fn intervals_intersect(
    a_lo: &str,
    a_hi: Option<&str>,
    b_lo: &str,
    b_hi: Option<&str>,
) -> bool {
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
            || !(1 <= seg.origin && seg.origin <= seg.born && seg.born <= max_n)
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

/// Validate all history invariants and build the bounded ASCII response buffer.
pub fn validate_and_format_history(
    tenant: &str,
    head: i64,
    events: &[EventRow],
    segments: &[SegmentRow],
) -> Result<String, ErrCode> {
    if !(0..=MAX_PUTS_PER_TENANT).contains(&head) || events.len() != head as usize {
        return Err(ErrCode::State);
    }
    if segments.len() > (head as usize) * 3 || segments.len() > MAX_SEGMENTS_TOTAL {
        return Err(ErrCode::State);
    }

    let mut prev_stamp: Option<&str> = None;
    for (idx, ev) in events.iter().enumerate() {
        let expected_n = (idx as i64) + 1;
        if ev.n != expected_n
            || !is_valid_id(&ev.request)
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
    for seg in segments {
        if !(1 <= seg.origin && seg.origin <= seg.born && seg.born <= head) {
            return Err(ErrCode::State);
        }
        if let Some(d) = seg.dead {
            if !(seg.born < d && d <= head) {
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
        let orig_ev = &events[(seg.origin - 1) as usize];
        let born_ev = &events[(seg.born - 1) as usize];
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
        births_per_n[(seg.born - 1) as usize] += 1;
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
