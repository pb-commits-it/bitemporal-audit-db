//! Point-in-time bitemporal diff engine and indexed static-SQL / canonical JSON
//! audit query planner (`bt-audit/query/v2`).

use crate::domain::{
    is_valid_date, is_valid_id, is_valid_tag, validate_range, ErrCode, KeySpec, TagSpec,
    VisibleSeg, MAX_OUTPUT_BYTES, MAX_PUTS_PER_TENANT,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffState {
    Absent,
    Hole(i64),
    Value { tag: String, origin: i64 },
}

impl DiffState {
    pub fn format_token(&self) -> String {
        match self {
            DiffState::Absent => "ABSENT".to_owned(),
            DiffState::Hole(origin) => format!("HOLE:{origin}"),
            DiffState::Value { tag, origin } => format!("VALUE:{tag}:{origin}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffSpan {
    pub lo: String,
    pub hi: Option<String>,
    pub old_state: DiffState,
    pub new_state: DiffState,
}

fn state_at(segs: &[VisibleSeg], day: &str) -> DiffState {
    for seg in segs {
        if seg.lo.as_str() <= day && seg.hi.as_deref().is_none_or(|h| day < h) {
            if seg.tag == "HOLE" {
                return DiffState::Hole(seg.origin);
            }
            return DiffState::Value {
                tag: seg.tag.clone(),
                origin: seg.origin,
            };
        }
        if seg.lo.as_str() > day {
            break;
        }
    }
    DiffState::Absent
}

fn push_diff_span(
    out: &mut Vec<DiffSpan>,
    lo: &str,
    hi: Option<&str>,
    old_state: DiffState,
    new_state: DiffState,
) {
    if old_state == new_state {
        return;
    }
    if let Some(last) = out.last_mut() {
        if last.hi.as_deref() == Some(lo)
            && last.old_state == old_state
            && last.new_state == new_state
        {
            last.hi = hi.map(str::to_owned);
            return;
        }
    }
    out.push(DiffSpan {
        lo: lo.to_owned(),
        hi: hi.map(str::to_owned),
        old_state,
        new_state,
    });
}

/// Sweep-line diff between two validated, sorted, disjoint segment slices at
/// cuts `cut_a` and `cut_b`. Compares full `(tag, origin)` provenance.
pub fn compute_timeline_diff(segs_a: &[VisibleSeg], segs_b: &[VisibleSeg]) -> Vec<DiffSpan> {
    let mut pts: Vec<&str> = Vec::with_capacity((segs_a.len() + segs_b.len()) * 2);
    for seg in segs_a.iter().chain(segs_b.iter()) {
        pts.push(seg.lo.as_str());
        if let Some(h) = seg.hi.as_deref() {
            pts.push(h);
        }
    }
    if pts.is_empty() {
        return Vec::new();
    }
    pts.sort_unstable();
    pts.dedup();

    let mut out = Vec::new();
    for pair in pts.windows(2) {
        let lo = pair[0];
        let hi = pair[1];
        let old_s = state_at(segs_a, lo);
        let new_s = state_at(segs_b, lo);
        push_diff_span(&mut out, lo, Some(hi), old_s, new_s);
    }
    let tail_lo = pts[pts.len() - 1];
    let old_tail = state_at(segs_a, tail_lo);
    let new_tail = state_at(segs_b, tail_lo);
    push_diff_span(&mut out, tail_lo, None, old_tail, new_tail);

    out
}

pub fn format_diff(
    tenant: &str,
    key: &str,
    cut_a: i64,
    cut_b: i64,
    spans: &[DiffSpan],
) -> Result<String, ErrCode> {
    let mut out = format!("DIFF {tenant} {key} {cut_a} {cut_b} {}\n", spans.len());
    if out.len() > MAX_OUTPUT_BYTES {
        return Err(ErrCode::State);
    }
    for sp in spans {
        let hi_s = sp.hi.as_deref().unwrap_or("inf");
        let line = format!(
            "D {} {} {} -> {}\n",
            sp.lo,
            hi_s,
            sp.old_state.format_token(),
            sp.new_state.format_token()
        );
        if out.len() + line.len() > MAX_OUTPUT_BYTES {
            return Err(ErrCode::State);
        }
        out.push_str(&line);
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryPlan {
    pub strategy: &'static str,
    pub index: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryRow {
    pub key: String,
    pub born: i64,
    pub dead: Option<i64>,
    pub lo: String,
    pub hi: Option<String>,
    pub tag: String,
    pub origin: i64,
}

// Compile-time static SQL templates (12 combinations: KeySpec x has_to_day x TagSpec).
// Every user value is supplied strictly through SQLite bound parameters.
const SQL_EXACT_TO_ALL: &str = "\
SELECT key, born, dead, lo, hi, tag, origin FROM segments \
WHERE tenant = ?1 AND key = ?2 AND born <= ?3 AND (dead IS NULL OR ?3 < dead) \
  AND lo < ?5 AND (hi IS NULL OR ?4 < hi) \
ORDER BY key COLLATE BINARY ASC, lo COLLATE BINARY ASC, born ASC";

const SQL_EXACT_TO_NOHOLE: &str = "\
SELECT key, born, dead, lo, hi, tag, origin FROM segments \
WHERE tenant = ?1 AND key = ?2 AND born <= ?3 AND (dead IS NULL OR ?3 < dead) \
  AND lo < ?5 AND (hi IS NULL OR ?4 < hi) AND tag != 'HOLE' \
ORDER BY key COLLATE BINARY ASC, lo COLLATE BINARY ASC, born ASC";

const SQL_EXACT_TO_TAG: &str = "\
SELECT key, born, dead, lo, hi, tag, origin FROM segments \
WHERE tenant = ?1 AND key = ?2 AND born <= ?3 AND (dead IS NULL OR ?3 < dead) \
  AND lo < ?5 AND (hi IS NULL OR ?4 < hi) AND tag = ?6 \
ORDER BY key COLLATE BINARY ASC, lo COLLATE BINARY ASC, born ASC";

const SQL_EXACT_INF_ALL: &str = "\
SELECT key, born, dead, lo, hi, tag, origin FROM segments \
WHERE tenant = ?1 AND key = ?2 AND born <= ?3 AND (dead IS NULL OR ?3 < dead) \
  AND (hi IS NULL OR ?4 < hi) \
ORDER BY key COLLATE BINARY ASC, lo COLLATE BINARY ASC, born ASC";

const SQL_EXACT_INF_NOHOLE: &str = "\
SELECT key, born, dead, lo, hi, tag, origin FROM segments \
WHERE tenant = ?1 AND key = ?2 AND born <= ?3 AND (dead IS NULL OR ?3 < dead) \
  AND (hi IS NULL OR ?4 < hi) AND tag != 'HOLE' \
ORDER BY key COLLATE BINARY ASC, lo COLLATE BINARY ASC, born ASC";

const SQL_EXACT_INF_TAG: &str = "\
SELECT key, born, dead, lo, hi, tag, origin FROM segments \
WHERE tenant = ?1 AND key = ?2 AND born <= ?3 AND (dead IS NULL OR ?3 < dead) \
  AND (hi IS NULL OR ?4 < hi) AND tag = ?5 \
ORDER BY key COLLATE BINARY ASC, lo COLLATE BINARY ASC, born ASC";

const SQL_ALL_TO_ALL: &str = "\
SELECT key, born, dead, lo, hi, tag, origin FROM segments \
WHERE tenant = ?1 AND born <= ?2 AND (dead IS NULL OR ?2 < dead) \
  AND lo < ?4 AND (hi IS NULL OR ?3 < hi) \
ORDER BY key COLLATE BINARY ASC, lo COLLATE BINARY ASC, born ASC";

const SQL_ALL_TO_NOHOLE: &str = "\
SELECT key, born, dead, lo, hi, tag, origin FROM segments \
WHERE tenant = ?1 AND born <= ?2 AND (dead IS NULL OR ?2 < dead) \
  AND lo < ?4 AND (hi IS NULL OR ?3 < hi) AND tag != 'HOLE' \
ORDER BY key COLLATE BINARY ASC, lo COLLATE BINARY ASC, born ASC";

const SQL_ALL_TO_TAG: &str = "\
SELECT key, born, dead, lo, hi, tag, origin FROM segments \
WHERE tenant = ?1 AND born <= ?2 AND (dead IS NULL OR ?2 < dead) \
  AND lo < ?4 AND (hi IS NULL OR ?3 < hi) AND tag = ?5 \
ORDER BY key COLLATE BINARY ASC, lo COLLATE BINARY ASC, born ASC";

const SQL_ALL_INF_ALL: &str = "\
SELECT key, born, dead, lo, hi, tag, origin FROM segments \
WHERE tenant = ?1 AND born <= ?2 AND (dead IS NULL OR ?2 < dead) \
  AND (hi IS NULL OR ?3 < hi) \
ORDER BY key COLLATE BINARY ASC, lo COLLATE BINARY ASC, born ASC";

const SQL_ALL_INF_NOHOLE: &str = "\
SELECT key, born, dead, lo, hi, tag, origin FROM segments \
WHERE tenant = ?1 AND born <= ?2 AND (dead IS NULL OR ?2 < dead) \
  AND (hi IS NULL OR ?3 < hi) AND tag != 'HOLE' \
ORDER BY key COLLATE BINARY ASC, lo COLLATE BINARY ASC, born ASC";

const SQL_ALL_INF_TAG: &str = "\
SELECT key, born, dead, lo, hi, tag, origin FROM segments \
WHERE tenant = ?1 AND born <= ?2 AND (dead IS NULL OR ?2 < dead) \
  AND (hi IS NULL OR ?3 < hi) AND tag = ?4 \
ORDER BY key COLLATE BINARY ASC, lo COLLATE BINARY ASC, born ASC";

/// Select a compile-time `&'static str` SQL template and index plan.
pub fn select_query_sql(
    key_spec: &KeySpec,
    has_to_day: bool,
    tag_spec: &TagSpec,
) -> (&'static str, QueryPlan) {
    match (key_spec, has_to_day, tag_spec) {
        (KeySpec::Exact(_), true, TagSpec::All) => (
            SQL_EXACT_TO_ALL,
            QueryPlan {
                strategy: "KeyIndexScan",
                index: "sqlite_autoindex_segments_1",
            },
        ),
        (KeySpec::Exact(_), true, TagSpec::NotHole) => (
            SQL_EXACT_TO_NOHOLE,
            QueryPlan {
                strategy: "KeyIndexScan",
                index: "sqlite_autoindex_segments_1",
            },
        ),
        (KeySpec::Exact(_), true, TagSpec::Exact(_)) => (
            SQL_EXACT_TO_TAG,
            QueryPlan {
                strategy: "KeyIndexScan",
                index: "sqlite_autoindex_segments_1",
            },
        ),
        (KeySpec::Exact(_), false, TagSpec::All) => (
            SQL_EXACT_INF_ALL,
            QueryPlan {
                strategy: "KeyIndexScan",
                index: "sqlite_autoindex_segments_1",
            },
        ),
        (KeySpec::Exact(_), false, TagSpec::NotHole) => (
            SQL_EXACT_INF_NOHOLE,
            QueryPlan {
                strategy: "KeyIndexScan",
                index: "sqlite_autoindex_segments_1",
            },
        ),
        (KeySpec::Exact(_), false, TagSpec::Exact(_)) => (
            SQL_EXACT_INF_TAG,
            QueryPlan {
                strategy: "KeyIndexScan",
                index: "sqlite_autoindex_segments_1",
            },
        ),
        (KeySpec::All, true, TagSpec::All) => (
            SQL_ALL_TO_ALL,
            QueryPlan {
                strategy: "TenantPrefixScan",
                index: "sqlite_autoindex_segments_1",
            },
        ),
        (KeySpec::All, true, TagSpec::NotHole) => (
            SQL_ALL_TO_NOHOLE,
            QueryPlan {
                strategy: "TenantPrefixScan",
                index: "sqlite_autoindex_segments_1",
            },
        ),
        (KeySpec::All, true, TagSpec::Exact(_)) => (
            SQL_ALL_TO_TAG,
            QueryPlan {
                strategy: "TenantPrefixScan",
                index: "sqlite_autoindex_segments_1",
            },
        ),
        (KeySpec::All, false, TagSpec::All) => (
            SQL_ALL_INF_ALL,
            QueryPlan {
                strategy: "TenantPrefixScan",
                index: "sqlite_autoindex_segments_1",
            },
        ),
        (KeySpec::All, false, TagSpec::NotHole) => (
            SQL_ALL_INF_NOHOLE,
            QueryPlan {
                strategy: "TenantPrefixScan",
                index: "sqlite_autoindex_segments_1",
            },
        ),
        (KeySpec::All, false, TagSpec::Exact(_)) => (
            SQL_ALL_INF_TAG,
            QueryPlan {
                strategy: "TenantPrefixScan",
                index: "sqlite_autoindex_segments_1",
            },
        ),
    }
}

/// Validate returned query rows for field invariants, visibility, and per-key disjointness.
pub fn validate_query_rows(rows: &[QueryRow], cut: i64, head: i64) -> Result<(), ErrCode> {
    if cut < 0 || cut > head || head > MAX_PUTS_PER_TENANT {
        return Err(ErrCode::State);
    }
    if cut == 0 && !rows.is_empty() {
        return Err(ErrCode::State);
    }

    let mut prev_key: Option<&str> = None;
    let mut prev_hi: Option<&str> = None;

    for r in rows {
        if !is_valid_id(&r.key)
            || !is_valid_date(&r.lo)
            || !r.hi.as_deref().is_none_or(is_valid_date)
            || !is_valid_tag(&r.tag)
            || validate_range(&r.lo, r.hi.as_deref()).is_err()
            || r.origin < 1
            || r.origin > r.born
            || r.born > cut
        {
            return Err(ErrCode::State);
        }
        if let Some(d) = r.dead {
            if r.born >= d || d > head || cut >= d {
                return Err(ErrCode::State);
            }
        }
        if let Some(pk) = prev_key {
            match pk.as_bytes().cmp(r.key.as_bytes()) {
                std::cmp::Ordering::Greater => return Err(ErrCode::State),
                std::cmp::Ordering::Equal => match prev_hi {
                    None => return Err(ErrCode::State),
                    Some(ph) => {
                        if ph > r.lo.as_str() {
                            return Err(ErrCode::State);
                        }
                    }
                },
                std::cmp::Ordering::Less => {}
            }
        }
        prev_key = Some(r.key.as_str());
        prev_hi = r.hi.as_deref();
    }
    Ok(())
}

pub fn format_query_text(
    tenant: &str,
    key_spec: &KeySpec,
    from_day: &str,
    to_day: Option<&str>,
    tag_spec: &TagSpec,
    cut: i64,
    rows: &[QueryRow],
) -> Result<String, ErrCode> {
    let to_s = to_day.unwrap_or("inf");
    let mut out = format!(
        "Q {} {} {} {} {} {} {}\n",
        tenant,
        key_spec.as_str(),
        from_day,
        to_s,
        tag_spec.as_str(),
        cut,
        rows.len()
    );
    if out.len() > MAX_OUTPUT_BYTES {
        return Err(ErrCode::State);
    }
    for r in rows {
        let dead_s = match r.dead {
            None => "inf".to_owned(),
            Some(d) => d.to_string(),
        };
        let hi_s = r.hi.as_deref().unwrap_or("inf");
        let line = format!(
            "S {} {} {} {} {} {} {}\n",
            r.key, r.born, dead_s, r.lo, hi_s, r.tag, r.origin
        );
        if out.len() + line.len() > MAX_OUTPUT_BYTES {
            return Err(ErrCode::State);
        }
        out.push_str(&line);
    }
    Ok(out)
}

pub fn format_query_plan(plan: QueryPlan, eqp: &[String]) -> Result<String, ErrCode> {
    let mut out = format!("PLAN {} {}\n", plan.strategy, plan.index);
    if out.len() > MAX_OUTPUT_BYTES {
        return Err(ErrCode::State);
    }
    for detail in eqp {
        let line = format!("EQP {detail}\n");
        if out.len() + line.len() > MAX_OUTPUT_BYTES {
            return Err(ErrCode::State);
        }
        out.push_str(&line);
    }
    Ok(out)
}

/// Escape an ASCII/UTF-8 string into an RFC 8259 JSON string literal (pure ASCII).
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || !c.is_ascii() => {
                let code = c as u32;
                if code <= 0xFFFF {
                    out.push_str(&format!("\\u{code:04x}"));
                } else {
                    let v = code - 0x1_0000;
                    let hi = 0xD800 + (v >> 10);
                    let lo = 0xDC00 + (v & 0x3FF);
                    out.push_str(&format!("\\u{hi:04x}\\u{lo:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[allow(clippy::too_many_arguments)]
pub fn format_query_json(
    tenant: &str,
    key_spec: &KeySpec,
    from_day: &str,
    to_day: Option<&str>,
    tag_spec: &TagSpec,
    cut: i64,
    plan: QueryPlan,
    eqp: &[String],
    rows: &[QueryRow],
) -> Result<String, ErrCode> {
    let mut out = String::new();
    out.push('{');
    out.push_str(&format!("\"cut\":{cut},"));
    out.push_str("\"eqp\":[");
    for (idx, detail) in eqp.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&json_escape(detail));
    }
    out.push_str("],");
    out.push_str(&format!("\"from_day\":{},", json_escape(from_day)));
    out.push_str(&format!("\"index\":{},", json_escape(plan.index)));
    out.push_str(&format!("\"key_spec\":{},", json_escape(key_spec.as_str())));
    out.push_str("\"rows\":[");
    for (idx, r) in rows.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let dead_json = match r.dead {
            None => "null".to_owned(),
            Some(d) => d.to_string(),
        };
        let hi_s = r.hi.as_deref().unwrap_or("inf");
        out.push_str(&format!(
            "{{\"born\":{},\"dead\":{},\"hi\":{},\"key\":{},\"lo\":{},\"origin\":{},\"tag\":{}}}",
            r.born,
            dead_json,
            json_escape(hi_s),
            json_escape(&r.key),
            json_escape(&r.lo),
            r.origin,
            json_escape(&r.tag),
        ));
        if out.len() > MAX_OUTPUT_BYTES {
            return Err(ErrCode::State);
        }
    }
    out.push_str("],");
    out.push_str("\"schema\":\"bt-audit/query/v2\",");
    out.push_str(&format!("\"strategy\":{},", json_escape(plan.strategy)));
    out.push_str(&format!("\"tag_spec\":{},", json_escape(tag_spec.as_str())));
    out.push_str(&format!("\"tenant\":{},", json_escape(tenant)));
    out.push_str(&format!(
        "\"to_day\":{}",
        json_escape(to_day.unwrap_or("inf"))
    ));
    out.push_str("}\n");

    if out.len() > MAX_OUTPUT_BYTES {
        return Err(ErrCode::State);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vis(lo: &str, hi: Option<&str>, tag: &str, origin: i64) -> VisibleSeg {
        VisibleSeg {
            born: origin,
            dead: None,
            lo: lo.to_owned(),
            hi: hi.map(str::to_owned),
            tag: tag.to_owned(),
            origin,
        }
    }

    #[test]
    fn diff_reflexive_antisymmetric_and_origin_sensitive() {
        let a = vec![
            vis("2026-03-10", Some("2026-03-20"), "BLUE", 1),
            vis("2026-03-20", None, "GREEN", 2),
        ];
        let b = vec![
            vis("2026-03-10", Some("2026-03-14"), "BLUE", 1),
            vis("2026-03-14", Some("2026-03-18"), "BLUE", 3),
            vis("2026-03-18", Some("2026-03-22"), "HOLE", 4),
            vis("2026-03-22", None, "GREEN", 2),
        ];

        assert!(compute_timeline_diff(&a, &a).is_empty());
        assert!(compute_timeline_diff(&b, &b).is_empty());

        let fwd = compute_timeline_diff(&a, &b);
        let rev = compute_timeline_diff(&b, &a);
        assert_eq!(fwd.len(), 3);
        assert_eq!(fwd.len(), rev.len());
        for (f, r) in fwd.iter().zip(rev.iter()) {
            assert_eq!(f.lo, r.lo);
            assert_eq!(f.hi, r.hi);
            assert_eq!(f.old_state, r.new_state);
            assert_eq!(f.new_state, r.old_state);
        }
        assert_eq!(
            fwd[0],
            DiffSpan {
                lo: "2026-03-14".to_owned(),
                hi: Some("2026-03-18".to_owned()),
                old_state: DiffState::Value {
                    tag: "BLUE".to_owned(),
                    origin: 1,
                },
                new_state: DiffState::Value {
                    tag: "BLUE".to_owned(),
                    origin: 3,
                },
            }
        );
        assert_eq!(
            fwd[1],
            DiffSpan {
                lo: "2026-03-18".to_owned(),
                hi: Some("2026-03-20".to_owned()),
                old_state: DiffState::Value {
                    tag: "BLUE".to_owned(),
                    origin: 1,
                },
                new_state: DiffState::Hole(4),
            }
        );
        assert_eq!(
            fwd[2],
            DiffSpan {
                lo: "2026-03-20".to_owned(),
                hi: Some("2026-03-22".to_owned()),
                old_state: DiffState::Value {
                    tag: "GREEN".to_owned(),
                    origin: 2,
                },
                new_state: DiffState::Hole(4),
            }
        );
    }

    #[test]
    fn diff_matches_day_grid_oracle() {
        let a = vec![
            vis("2026-03-02", Some("2026-03-06"), "BLUE", 1),
            vis("2026-03-08", Some("2026-03-12"), "HOLE", 2),
        ];
        let b = vec![
            vis("2026-03-04", Some("2026-03-10"), "RED", 3),
            vis("2026-03-10", None, "GREEN", 4),
        ];
        let spans = compute_timeline_diff(&a, &b);
        for d in 1..=15u8 {
            let day = format!("2026-03-{d:02}");
            let sa = state_at(&a, &day);
            let sb = state_at(&b, &day);
            let matched: Vec<&DiffSpan> = spans
                .iter()
                .filter(|sp| {
                    sp.lo.as_str() <= day.as_str()
                        && sp.hi.as_deref().is_none_or(|h| day.as_str() < h)
                })
                .collect();
            if sa == sb {
                assert!(matched.is_empty(), "unexpected diff span on {day}");
            } else {
                assert_eq!(matched.len(), 1, "expected 1 diff span on {day}");
                assert_eq!(matched[0].old_state, sa);
                assert_eq!(matched[0].new_state, sb);
            }
        }
    }

    #[test]
    fn json_escape_and_static_sql_templates_cover_all_12_combinations() {
        assert_eq!(
            json_escape("a\"b\\c\n\t\x01"),
            "\"a\\\"b\\\\c\\n\\t\\u0001\""
        );
        assert_eq!(json_escape("ok"), "\"ok\"");

        let key_specs = [KeySpec::All, KeySpec::Exact("x".to_owned())];
        let has_tos = [false, true];
        let tag_specs = [
            TagSpec::All,
            TagSpec::NotHole,
            TagSpec::Exact("BLUE".to_owned()),
        ];

        let mut seen = std::collections::BTreeSet::new();
        for ks in &key_specs {
            for &ht in &has_tos {
                for ts in &tag_specs {
                    let (sql, plan) = select_query_sql(ks, ht, ts);
                    assert!(seen.insert(sql), "duplicate SQL template");
                    assert!(sql.contains("tenant = ?1"));
                    assert!(
                        !sql.contains("BLUE"),
                        "user tag must be bound, never interpolated"
                    );
                    assert!(
                        !sql.contains("'x'"),
                        "user key must be bound, never interpolated"
                    );
                    assert_eq!(plan.index, "sqlite_autoindex_segments_1");
                    match ks {
                        KeySpec::All => assert_eq!(plan.strategy, "TenantPrefixScan"),
                        KeySpec::Exact(_) => assert_eq!(plan.strategy, "KeyIndexScan"),
                    }
                }
            }
        }
        assert_eq!(seen.len(), 12);
    }
}
