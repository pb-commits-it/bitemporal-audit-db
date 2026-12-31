//! Deterministic pure-ASCII `BT-AUDIT-SNAP 2` snapshot serialization,
//! strict canonical integer parsing, replay-derivation verification, and
//! state-digest computation.

use std::collections::BTreeMap;

use crate::domain::{
    is_valid_date, is_valid_id, is_valid_stamp, is_valid_tag, parse_hi, validate_range,
    verify_replay_derivation, ErrCode, EventFkRow, EventRow, SegmentRow, TemporalFkRow,
    MAX_EVENTS_TOTAL, MAX_PUTS_PER_TENANT, MAX_SEGMENTS_TOTAL, MAX_TENANTS,
};
use crate::hash::{build_journal, ct_eq_hex64, is_valid_hex64, sha256_hex};

pub const MAX_SNAP_BYTES: usize = 262_144;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantSnapshot {
    pub tenant: String,
    pub head: i64,
    pub chain_hash: String,
    pub events: Vec<EventRow>,
    pub segments: Vec<SegmentRow>,
    pub event_fks: Vec<EventFkRow>,
    pub temporal_fks: Vec<TemporalFkRow>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbSnapshot {
    pub schema_version: i64,
    pub tenants: Vec<TenantSnapshot>,
}

impl DbSnapshot {
    pub fn total_events(&self) -> usize {
        self.tenants.iter().map(|t| t.events.len()).sum()
    }

    pub fn total_segments(&self) -> usize {
        self.tenants.iter().map(|t| t.segments.len()).sum()
    }
}

/// Strict canonical base-10 non-negative integer parser: rejects empty,
/// signs (`+`/`-`), leading zeros (except `"0"`), non-digits, and overflow.
pub fn parse_canonical_u64(s: &str) -> Result<u64, ErrCode> {
    let b = s.as_bytes();
    if b.is_empty() {
        return Err(ErrCode::Format);
    }
    if b.len() > 1 && b[0] == b'0' {
        return Err(ErrCode::Format);
    }
    let mut val: u64 = 0;
    for &c in b {
        if !c.is_ascii_digit() {
            return Err(ErrCode::Format);
        }
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(u64::from(c - b'0')))
            .ok_or(ErrCode::Format)?;
    }
    Ok(val)
}

/// Strict canonical base-10 `i64` parser bounded to `min..=max` (`min >= 0`).
pub fn parse_canonical_i64_range(s: &str, min: i64, max: i64) -> Result<i64, ErrCode> {
    let u = parse_canonical_u64(s)?;
    let v = i64::try_from(u).map_err(|_| ErrCode::Format)?;
    if v < min || v > max {
        return Err(ErrCode::Format);
    }
    Ok(v)
}

/// Serialize a validated `DbSnapshot` into canonical `BT-AUDIT-SNAP 2` ASCII
/// text and return `(full_text, body_sha256)`.
pub fn serialize_snapshot(snap: &DbSnapshot) -> Result<(String, String), ErrCode> {
    if snap.schema_version != 1 && snap.schema_version != 2 {
        return Err(ErrCode::State);
    }
    if snap.tenants.len() > MAX_TENANTS {
        return Err(ErrCode::State);
    }

    let mut body = String::new();
    body.push_str("BT-AUDIT-SNAP 2\n");
    body.push_str(&format!("SCHEMA {}\n", snap.schema_version));
    body.push_str(&format!("TENANTS {}\n", snap.tenants.len()));

    let mut prev_tenant: Option<&str> = None;
    for t in &snap.tenants {
        if !is_valid_id(&t.tenant)
            || !(1..=MAX_PUTS_PER_TENANT).contains(&t.head)
            || !is_valid_hex64(&t.chain_hash)
        {
            return Err(ErrCode::State);
        }
        if let Some(pt) = prev_tenant {
            if pt.as_bytes() >= t.tenant.as_bytes() {
                return Err(ErrCode::State);
            }
        }
        prev_tenant = Some(&t.tenant);

        body.push_str(&format!(
            "TENANT {} {} {}\n",
            t.tenant, t.head, t.chain_hash
        ));
        for ev in &t.events {
            let hi_s = ev.hi.as_deref().unwrap_or("inf");
            body.push_str(&format!(
                "T {} {} {} {} {} {} {}\n",
                ev.n, ev.request, ev.stamp, ev.key, ev.lo, hi_s, ev.tag
            ));
        }
        for seg in &t.segments {
            let dead_s = match seg.dead {
                None => "inf".to_owned(),
                Some(d) => d.to_string(),
            };
            let hi_s = seg.hi.as_deref().unwrap_or("inf");
            body.push_str(&format!(
                "R {} {} {} {} {} {} {}\n",
                seg.born, dead_s, seg.key, seg.lo, hi_s, seg.tag, seg.origin
            ));
        }
        if snap.schema_version == 2 {
            for efk in &t.event_fks {
                body.push_str(&format!("EFK {} {}\n", efk.n, efk.parent_key));
            }
            for tfk in &t.temporal_fks {
                body.push_str(&format!(
                    "FK {} {} {}\n",
                    tfk.child_key, tfk.parent_key, tfk.created_at
                ));
            }
        }
    }

    let body_sha = sha256_hex(body.as_bytes());
    let trailer = format!("SHA256 {body_sha}\n");
    if body.len() + trailer.len() > MAX_SNAP_BYTES {
        return Err(ErrCode::State);
    }
    body.push_str(&trailer);
    Ok((body, body_sha))
}

pub fn compute_state_digest(snap: &DbSnapshot) -> Result<String, ErrCode> {
    let (_text, digest) = serialize_snapshot(snap)?;
    Ok(digest)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TenantSectionPhase {
    Events,
    Segments,
    EventFks,
    TemporalFks,
}

fn split_exact_tokens(line: &str) -> Result<Vec<&str>, ErrCode> {
    if line.is_empty() || line.starts_with(' ') || line.ends_with(' ') {
        return Err(ErrCode::Format);
    }
    let parts: Vec<&str> = line.split(' ').collect();
    if parts.iter().any(|p| p.is_empty()) {
        return Err(ErrCode::Format);
    }
    Ok(parts)
}

/// Parse and fully verify a `BT-AUDIT-SNAP 2` byte buffer.
///
/// Error classification:
/// - Syntax, bounds, non-ASCII/CR, non-canonical ints, embedded `SHA256` or
///   per-tenant `chain_hash` mismatch -> `ErrCode::Format` (exit 3)
/// - Out-of-band `expect_sha256` mismatch -> `ErrCode::Tamper` (exit 4)
/// - Non-derivable history, duplicate requests, FK violations, or database-wide
///   zero-FK `SCHEMA 2` snapshot -> `ErrCode::State` (exit 4)
pub fn parse_and_verify_snapshot(
    raw: &[u8],
    expect_sha256: Option<&str>,
) -> Result<(DbSnapshot, String), ErrCode> {
    if raw.is_empty() || raw.len() > MAX_SNAP_BYTES {
        return Err(ErrCode::Format);
    }
    if !raw.ends_with(b"\n") {
        return Err(ErrCode::Format);
    }
    for &b in raw {
        if b == b'\r' || b > 0x7F || (b < 0x20 && b != b'\n') || b == 0x7F {
            return Err(ErrCode::Format);
        }
    }

    let text = std::str::from_utf8(raw).map_err(|_| ErrCode::Format)?;
    let without_final_nl = &text[..text.len() - 1];
    let last_nl = without_final_nl.rfind('\n').ok_or(ErrCode::Format)?;
    let body_bytes = &raw[..=last_nl];
    let trailer_line = &without_final_nl[last_nl + 1..];

    let trailer_toks = split_exact_tokens(trailer_line)?;
    if trailer_toks.len() != 2 || trailer_toks[0] != "SHA256" || !is_valid_hex64(trailer_toks[1]) {
        return Err(ErrCode::Format);
    }
    let embedded_sha = trailer_toks[1];
    let actual_body_sha = sha256_hex(body_bytes);

    if let Some(exp) = expect_sha256 {
        if !is_valid_hex64(exp) {
            return Err(ErrCode::Hash);
        }
        if !ct_eq_hex64(&actual_body_sha, exp) {
            return Err(ErrCode::Tamper);
        }
    }
    if !ct_eq_hex64(&actual_body_sha, embedded_sha) {
        return Err(ErrCode::Format);
    }

    let body_str =
        std::str::from_utf8(&body_bytes[..body_bytes.len() - 1]).map_err(|_| ErrCode::Format)?;
    let lines: Vec<&str> = body_str.split('\n').collect();
    if lines.len() < 3 {
        return Err(ErrCode::Format);
    }

    if lines[0] != "BT-AUDIT-SNAP 2" {
        return Err(ErrCode::Format);
    }

    let schema_toks = split_exact_tokens(lines[1])?;
    if schema_toks.len() != 2 || schema_toks[0] != "SCHEMA" {
        return Err(ErrCode::Format);
    }
    let schema_version = parse_canonical_i64_range(schema_toks[1], 1, 2)?;

    let tenants_hdr = split_exact_tokens(lines[2])?;
    if tenants_hdr.len() != 2 || tenants_hdr[0] != "TENANTS" {
        return Err(ErrCode::Format);
    }
    let expected_tenants = parse_canonical_u64(tenants_hdr[1])? as usize;
    if expected_tenants > MAX_TENANTS {
        return Err(ErrCode::Format);
    }

    let mut tenants: Vec<TenantSnapshot> = Vec::with_capacity(expected_tenants);
    let mut current: Option<(TenantSnapshot, TenantSectionPhase)> = None;
    let mut prev_tenant_name: Option<String> = None;

    for &line in &lines[3..] {
        let toks = split_exact_tokens(line)?;
        match toks[0] {
            "TENANT" => {
                if toks.len() != 4 {
                    return Err(ErrCode::Format);
                }
                if let Some((finished, _)) = current.take() {
                    tenants.push(finished);
                }
                let tname = toks[1];
                if !is_valid_id(tname) {
                    return Err(ErrCode::Format);
                }
                if let Some(ref prev) = prev_tenant_name {
                    if prev.as_bytes() >= tname.as_bytes() {
                        return Err(ErrCode::Format);
                    }
                }
                prev_tenant_name = Some(tname.to_owned());
                let head = parse_canonical_i64_range(toks[2], 1, MAX_PUTS_PER_TENANT)?;
                let chain_hash = toks[3];
                if !is_valid_hex64(chain_hash) {
                    return Err(ErrCode::Format);
                }
                current = Some((
                    TenantSnapshot {
                        tenant: tname.to_owned(),
                        head,
                        chain_hash: chain_hash.to_owned(),
                        events: Vec::new(),
                        segments: Vec::new(),
                        event_fks: Vec::new(),
                        temporal_fks: Vec::new(),
                    },
                    TenantSectionPhase::Events,
                ));
            }
            "T" => {
                let (t, phase) = current.as_mut().ok_or(ErrCode::Format)?;
                if *phase != TenantSectionPhase::Events || toks.len() != 8 {
                    return Err(ErrCode::Format);
                }
                let n = parse_canonical_i64_range(toks[1], 1, MAX_PUTS_PER_TENANT)?;
                let request = toks[2];
                let stamp = toks[3];
                let key = toks[4];
                let lo = toks[5];
                let hi = parse_hi(toks[6]).map_err(|_| ErrCode::Format)?;
                let tag = toks[7];
                if !is_valid_id(request)
                    || !is_valid_stamp(stamp)
                    || !is_valid_id(key)
                    || !is_valid_date(lo)
                    || !is_valid_tag(tag)
                    || validate_range(lo, hi.as_deref()).is_err()
                {
                    return Err(ErrCode::Format);
                }
                t.events.push(EventRow {
                    n,
                    request: request.to_owned(),
                    stamp: stamp.to_owned(),
                    key: key.to_owned(),
                    lo: lo.to_owned(),
                    hi,
                    tag: tag.to_owned(),
                });
            }
            "R" => {
                let (t, phase) = current.as_mut().ok_or(ErrCode::Format)?;
                if matches!(
                    *phase,
                    TenantSectionPhase::EventFks | TenantSectionPhase::TemporalFks
                ) || toks.len() != 8
                {
                    return Err(ErrCode::Format);
                }
                *phase = TenantSectionPhase::Segments;
                let born = parse_canonical_i64_range(toks[1], 1, MAX_PUTS_PER_TENANT)?;
                let dead = if toks[2] == "inf" {
                    None
                } else {
                    Some(parse_canonical_i64_range(toks[2], 1, MAX_PUTS_PER_TENANT)?)
                };
                let key = toks[3];
                let lo = toks[4];
                let hi = parse_hi(toks[5]).map_err(|_| ErrCode::Format)?;
                let tag = toks[6];
                let origin = parse_canonical_i64_range(toks[7], 1, MAX_PUTS_PER_TENANT)?;
                if !is_valid_id(key)
                    || !is_valid_date(lo)
                    || !is_valid_tag(tag)
                    || validate_range(lo, hi.as_deref()).is_err()
                {
                    return Err(ErrCode::Format);
                }
                t.segments.push(SegmentRow {
                    born,
                    dead,
                    key: key.to_owned(),
                    lo: lo.to_owned(),
                    hi,
                    tag: tag.to_owned(),
                    origin,
                });
            }
            "EFK" => {
                if schema_version != 2 {
                    return Err(ErrCode::Format);
                }
                let (t, phase) = current.as_mut().ok_or(ErrCode::Format)?;
                if *phase == TenantSectionPhase::TemporalFks || toks.len() != 3 {
                    return Err(ErrCode::Format);
                }
                *phase = TenantSectionPhase::EventFks;
                let n = parse_canonical_i64_range(toks[1], 1, MAX_PUTS_PER_TENANT)?;
                let parent_key = toks[2];
                if !is_valid_id(parent_key) {
                    return Err(ErrCode::Format);
                }
                t.event_fks.push(EventFkRow {
                    n,
                    parent_key: parent_key.to_owned(),
                });
            }
            "FK" => {
                if schema_version != 2 {
                    return Err(ErrCode::Format);
                }
                let (t, phase) = current.as_mut().ok_or(ErrCode::Format)?;
                if toks.len() != 4 {
                    return Err(ErrCode::Format);
                }
                *phase = TenantSectionPhase::TemporalFks;
                let child_key = toks[1];
                let parent_key = toks[2];
                let created_at = parse_canonical_i64_range(toks[3], 1, MAX_PUTS_PER_TENANT)?;
                if !is_valid_id(child_key) || !is_valid_id(parent_key) || child_key == parent_key {
                    return Err(ErrCode::Format);
                }
                t.temporal_fks.push(TemporalFkRow {
                    child_key: child_key.to_owned(),
                    parent_key: parent_key.to_owned(),
                    created_at,
                });
            }
            _ => return Err(ErrCode::Format),
        }
    }

    if let Some((finished, _)) = current.take() {
        tenants.push(finished);
    }
    if tenants.len() != expected_tenants {
        return Err(ErrCode::Format);
    }

    let snap = DbSnapshot {
        schema_version,
        tenants,
    };

    if snap.total_events() > MAX_EVENTS_TOTAL || snap.total_segments() > MAX_SEGMENTS_TOTAL {
        return Err(ErrCode::State);
    }

    // Database-wide zero-FK rule for SCHEMA 2: at least one FK and one EFK row
    // must exist across the database (individual tenants may be FK-free).
    if snap.schema_version == 2 {
        let total_fks: usize = snap.tenants.iter().map(|t| t.temporal_fks.len()).sum();
        let total_efks: usize = snap.tenants.iter().map(|t| t.event_fks.len()).sum();
        if total_fks == 0 || total_efks == 0 {
            return Err(ErrCode::State);
        }
    }

    for t in &snap.tenants {
        verify_replay_derivation(
            t.head,
            &t.events,
            &t.segments,
            &t.event_fks,
            &t.temporal_fks,
            snap.schema_version == 2,
        )?;
        let summary = build_journal(&t.tenant, &t.events, &t.segments, &t.event_fks)?;
        if !ct_eq_hex64(&summary.head_hash, &t.chain_hash) {
            return Err(ErrCode::Format);
        }
    }

    Ok((snap, actual_body_sha))
}

/// Classify post-`VACUUM` snapshot against pre-`VACUUM` snapshot.
///
/// - Identical digest: requires `post_freelist == 0` and identical schema version;
///   otherwise returns `ErrCode::State`.
/// - Diverged digest: returns retryable `ErrCode::Busy` ONLY when every
///   pre-existing tenant's chain hash at its pre-compaction head is unchanged
///   AND at least one tenant advanced or a new tenant was added (and schema
///   version did not downgrade). Otherwise returns `ErrCode::State`.
pub fn classify_compact_postflight(
    pre_snap: &DbSnapshot,
    pre_digest: &str,
    post_snap: &DbSnapshot,
    post_digest: &str,
    post_freelist: i64,
) -> Result<(), ErrCode> {
    if ct_eq_hex64(pre_digest, post_digest) {
        if pre_snap.schema_version != post_snap.schema_version || post_freelist != 0 {
            return Err(ErrCode::State);
        }
        return Ok(());
    }

    if post_snap.schema_version < pre_snap.schema_version {
        return Err(ErrCode::State);
    }

    let mut post_by_tenant: BTreeMap<&str, &TenantSnapshot> = BTreeMap::new();
    for t in &post_snap.tenants {
        post_by_tenant.insert(t.tenant.as_str(), t);
    }

    let mut advanced = post_snap.tenants.len() > pre_snap.tenants.len();
    for pre_t in &pre_snap.tenants {
        let Some(&post_t) = post_by_tenant.get(pre_t.tenant.as_str()) else {
            return Err(ErrCode::State);
        };
        if post_t.head < pre_t.head {
            return Err(ErrCode::State);
        }
        let post_journal = build_journal(
            &post_t.tenant,
            &post_t.events,
            &post_t.segments,
            &post_t.event_fks,
        )?;
        let prefix_hash = post_journal.hash_at_cut(pre_t.head)?;
        if !ct_eq_hex64(prefix_hash, &pre_t.chain_hash) {
            return Err(ErrCode::State);
        }
        if post_t.head > pre_t.head {
            advanced = true;
        }
    }

    if advanced {
        Err(ErrCode::Busy)
    } else {
        Err(ErrCode::State)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_single_event_tenant(tenant: &str, tag: &str) -> TenantSnapshot {
        let events = vec![EventRow {
            n: 1,
            request: "r1".to_owned(),
            stamp: "2026-03-10T09:00:00Z".to_owned(),
            key: "x".to_owned(),
            lo: "2026-03-10".to_owned(),
            hi: Some("2026-04-01".to_owned()),
            tag: tag.to_owned(),
        }];
        let segments = vec![SegmentRow {
            born: 1,
            dead: None,
            key: "x".to_owned(),
            lo: "2026-03-10".to_owned(),
            hi: Some("2026-04-01".to_owned()),
            tag: tag.to_owned(),
            origin: 1,
        }];
        let chain_hash = build_journal(tenant, &events, &segments, &[])
            .expect("journal")
            .head_hash;
        TenantSnapshot {
            tenant: tenant.to_owned(),
            head: 1,
            chain_hash,
            events,
            segments,
            event_fks: Vec::new(),
            temporal_fks: Vec::new(),
        }
    }

    fn make_v2_fk_tenant(tenant: &str) -> TenantSnapshot {
        let events = vec![
            EventRow {
                n: 1,
                request: "r1".to_owned(),
                stamp: "2026-03-01T00:00:00Z".to_owned(),
                key: "p".to_owned(),
                lo: "2026-03-01".to_owned(),
                hi: Some("2026-04-01".to_owned()),
                tag: "PLAN".to_owned(),
            },
            EventRow {
                n: 2,
                request: "r2".to_owned(),
                stamp: "2026-03-02T00:00:00Z".to_owned(),
                key: "c".to_owned(),
                lo: "2026-03-10".to_owned(),
                hi: Some("2026-03-20".to_owned()),
                tag: "SUB".to_owned(),
            },
        ];
        let segments = vec![
            SegmentRow {
                born: 1,
                dead: None,
                key: "p".to_owned(),
                lo: "2026-03-01".to_owned(),
                hi: Some("2026-04-01".to_owned()),
                tag: "PLAN".to_owned(),
                origin: 1,
            },
            SegmentRow {
                born: 2,
                dead: None,
                key: "c".to_owned(),
                lo: "2026-03-10".to_owned(),
                hi: Some("2026-03-20".to_owned()),
                tag: "SUB".to_owned(),
                origin: 2,
            },
        ];
        let event_fks = vec![EventFkRow {
            n: 2,
            parent_key: "p".to_owned(),
        }];
        let temporal_fks = vec![TemporalFkRow {
            child_key: "c".to_owned(),
            parent_key: "p".to_owned(),
            created_at: 2,
        }];
        let chain_hash = build_journal(tenant, &events, &segments, &event_fks)
            .expect("journal")
            .head_hash;
        TenantSnapshot {
            tenant: tenant.to_owned(),
            head: 2,
            chain_hash,
            events,
            segments,
            event_fks,
            temporal_fks,
        }
    }

    #[test]
    fn canonical_int_parser_rejects_malformed_inputs() {
        assert_eq!(parse_canonical_u64("0"), Ok(0));
        assert_eq!(parse_canonical_u64("64"), Ok(64));
        for bad in [
            "",
            "-1",
            "+1",
            "01",
            "00",
            "18446744073709551616",
            "abc",
            "1a",
        ] {
            assert_eq!(parse_canonical_u64(bad), Err(ErrCode::Format), "case {bad}");
        }
        assert_eq!(
            parse_canonical_i64_range("9223372036854775808", 0, i64::MAX),
            Err(ErrCode::Format)
        );
    }

    #[test]
    fn snapshot_round_trips_empty_v1_multitenant_v1_and_v2_with_fk_free_tenant() {
        // 1. Empty v1
        let empty = DbSnapshot {
            schema_version: 1,
            tenants: Vec::new(),
        };
        let (raw0, sha0) = serialize_snapshot(&empty).expect("ser empty");
        let (parsed0, psha0) =
            parse_and_verify_snapshot(raw0.as_bytes(), Some(&sha0)).expect("parse empty");
        assert_eq!(parsed0, empty);
        assert_eq!(psha0, sha0);

        // 2. Multi-tenant v1
        let v1 = DbSnapshot {
            schema_version: 1,
            tenants: vec![
                make_single_event_tenant("a", "BLUE"),
                make_single_event_tenant("b", "RED"),
            ],
        };
        let (raw1, sha1) = serialize_snapshot(&v1).expect("ser v1");
        let (parsed1, psha1) =
            parse_and_verify_snapshot(raw1.as_bytes(), Some(&sha1)).expect("parse v1");
        assert_eq!(parsed1, v1);
        assert_eq!(psha1, sha1);

        // 3. Multi-tenant v2 where tenant b has zero FKs (database-wide FK check passes!)
        let v2 = DbSnapshot {
            schema_version: 2,
            tenants: vec![
                make_v2_fk_tenant("a"),
                make_single_event_tenant("b", "GREEN"),
            ],
        };
        let (raw2, sha2) = serialize_snapshot(&v2).expect("ser v2");
        let (parsed2, psha2) =
            parse_and_verify_snapshot(raw2.as_bytes(), Some(&sha2)).expect("parse v2");
        assert_eq!(parsed2, v2);
        assert_eq!(psha2, sha2);
    }

    #[test]
    fn snapshot_rejects_corruption_tamper_non_derivable_empty_v2_and_duplicates() {
        let v1 = DbSnapshot {
            schema_version: 1,
            tenants: vec![make_single_event_tenant("a", "BLUE")],
        };
        let (raw, sha) = serialize_snapshot(&v1).expect("ser");

        // Single-byte corruption without pin -> ERR FORMAT
        let mut flipped = raw.clone().into_bytes();
        let pos = raw.find("BLUE").expect("BLUE");
        flipped[pos] = b'C';
        assert_eq!(
            parse_and_verify_snapshot(&flipped, None),
            Err(ErrCode::Format)
        );

        // Mismatched --expect-sha256 -> ERR TAMPER
        let wrong_sha = "0".repeat(64);
        assert_eq!(
            parse_and_verify_snapshot(raw.as_bytes(), Some(&wrong_sha)),
            Err(ErrCode::Tamper)
        );
        assert_eq!(sha.len(), 64);

        // Non-derivable omitted-birth RED/BLUE/ABSENT counterexample with valid recomputed hashes -> ERR STATE
        let evs = vec![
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
        let omitted = vec![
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
        let bad_ch = build_journal("a", &evs, &omitted, &[])
            .expect("journal")
            .head_hash;
        let bad_snap = DbSnapshot {
            schema_version: 1,
            tenants: vec![TenantSnapshot {
                tenant: "a".to_owned(),
                head: 2,
                chain_hash: bad_ch,
                events: evs,
                segments: omitted,
                event_fks: Vec::new(),
                temporal_fks: Vec::new(),
            }],
        };
        let (bad_raw, _) = serialize_snapshot(&bad_snap).expect("ser bad");
        assert_eq!(
            parse_and_verify_snapshot(bad_raw.as_bytes(), None),
            Err(ErrCode::State)
        );

        // Zero-FK SCHEMA 2 snapshot -> ERR STATE
        let zero_fk_v2 = DbSnapshot {
            schema_version: 2,
            tenants: vec![make_single_event_tenant("a", "BLUE")],
        };
        let (zraw, _) = serialize_snapshot(&zero_fk_v2).expect("ser z");
        assert_eq!(
            parse_and_verify_snapshot(zraw.as_bytes(), None),
            Err(ErrCode::State)
        );

        // head == 0 -> ERR FORMAT
        let h0 = crate::hash::genesis_hash("a");
        let head0_body = format!("BT-AUDIT-SNAP 2\nSCHEMA 1\nTENANTS 1\nTENANT a 0 {h0}\n");
        let head0_raw = format!("{head0_body}SHA256 {}\n", sha256_hex(head0_body.as_bytes()));
        assert_eq!(
            parse_and_verify_snapshot(head0_raw.as_bytes(), None),
            Err(ErrCode::Format)
        );

        // Duplicate request -> ERR STATE
        let dup_evs = vec![
            EventRow {
                n: 1,
                request: "r1".to_owned(),
                stamp: "2026-03-01T00:00:00Z".to_owned(),
                key: "x".to_owned(),
                lo: "2026-03-01".to_owned(),
                hi: Some("2026-03-10".to_owned()),
                tag: "BLUE".to_owned(),
            },
            EventRow {
                n: 2,
                request: "r1".to_owned(),
                stamp: "2026-03-02T00:00:00Z".to_owned(),
                key: "y".to_owned(),
                lo: "2026-03-01".to_owned(),
                hi: Some("2026-03-10".to_owned()),
                tag: "RED".to_owned(),
            },
        ];
        let dup_segs = vec![
            SegmentRow {
                born: 1,
                dead: None,
                key: "x".to_owned(),
                lo: "2026-03-01".to_owned(),
                hi: Some("2026-03-10".to_owned()),
                tag: "BLUE".to_owned(),
                origin: 1,
            },
            SegmentRow {
                born: 2,
                dead: None,
                key: "y".to_owned(),
                lo: "2026-03-01".to_owned(),
                hi: Some("2026-03-10".to_owned()),
                tag: "RED".to_owned(),
                origin: 2,
            },
        ];
        let dup_ch = build_journal("a", &dup_evs, &dup_segs, &[])
            .expect("journal")
            .head_hash;
        let dup_snap = DbSnapshot {
            schema_version: 1,
            tenants: vec![TenantSnapshot {
                tenant: "a".to_owned(),
                head: 2,
                chain_hash: dup_ch,
                events: dup_evs,
                segments: dup_segs,
                event_fks: Vec::new(),
                temporal_fks: Vec::new(),
            }],
        };
        let (dup_raw, _) = serialize_snapshot(&dup_snap).expect("ser dup");
        assert_eq!(
            parse_and_verify_snapshot(dup_raw.as_bytes(), None),
            Err(ErrCode::State)
        );
    }

    #[test]
    fn compact_postflight_classification_checks_prefix_and_freelist() {
        let pre = DbSnapshot {
            schema_version: 1,
            tenants: vec![make_single_event_tenant("a", "BLUE")],
        };
        let pre_digest = compute_state_digest(&pre).expect("pre digest");

        // Unchanged digest + freelist 0 -> Ok
        assert_eq!(
            classify_compact_postflight(&pre, &pre_digest, &pre, &pre_digest, 0),
            Ok(())
        );
        // Unchanged digest + nonzero freelist -> ERR STATE
        assert_eq!(
            classify_compact_postflight(&pre, &pre_digest, &pre, &pre_digest, 3),
            Err(ErrCode::State)
        );

        // Valid concurrent new tenant (even with nonzero post_freelist) -> ERR BUSY
        let post_new_tenant = DbSnapshot {
            schema_version: 1,
            tenants: vec![
                make_single_event_tenant("a", "BLUE"),
                make_single_event_tenant("b", "RED"),
            ],
        };
        let post_nt_digest = compute_state_digest(&post_new_tenant).expect("nt digest");
        assert_eq!(
            classify_compact_postflight(&pre, &pre_digest, &post_new_tenant, &post_nt_digest, 2),
            Err(ErrCode::Busy)
        );

        // Rewritten history (prefix hash at pre_head changed even though head advanced!) -> ERR STATE
        let mut rewritten_events = pre.tenants[0].events.clone();
        rewritten_events[0].tag = "GOLD".to_owned();
        rewritten_events.push(EventRow {
            n: 2,
            request: "r2".to_owned(),
            stamp: "2026-03-11T09:00:00Z".to_owned(),
            key: "y".to_owned(),
            lo: "2026-03-10".to_owned(),
            hi: Some("2026-04-01".to_owned()),
            tag: "RED".to_owned(),
        });
        let mut rewritten_segs = pre.tenants[0].segments.clone();
        rewritten_segs[0].tag = "GOLD".to_owned();
        rewritten_segs.push(SegmentRow {
            born: 2,
            dead: None,
            key: "y".to_owned(),
            lo: "2026-03-10".to_owned(),
            hi: Some("2026-04-01".to_owned()),
            tag: "RED".to_owned(),
            origin: 2,
        });
        let rew_ch = build_journal("a", &rewritten_events, &rewritten_segs, &[])
            .expect("rew")
            .head_hash;
        let post_rewritten = DbSnapshot {
            schema_version: 1,
            tenants: vec![TenantSnapshot {
                tenant: "a".to_owned(),
                head: 2,
                chain_hash: rew_ch,
                events: rewritten_events,
                segments: rewritten_segs,
                event_fks: Vec::new(),
                temporal_fks: Vec::new(),
            }],
        };
        let post_rew_digest = compute_state_digest(&post_rewritten).expect("rew digest");
        assert_eq!(
            classify_compact_postflight(&pre, &pre_digest, &post_rewritten, &post_rew_digest, 0),
            Err(ErrCode::State)
        );
    }
}
