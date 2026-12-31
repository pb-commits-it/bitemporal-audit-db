//! Deterministic adversarial fuzzing suite (`#[cfg(test)]` only; zero release
//! binary footprint and zero external crates).

use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::fs::{self, Permissions};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::Connection;

use crate::domain::{
    check_live_disjoint, check_temporal_fk, coalesce_segments, parse_args, plan_patch,
    verify_replay_derivation, Command, ErrCode, EventRow, JournalMode, KeySpec, LiveSeg,
    QueryFormat, SegmentRow, TagSpec, VisibleSeg,
};
use crate::hash::genesis_hash;
use crate::query::{compute_timeline_diff, DiffState};
use crate::snapshot::{parse_and_verify_snapshot, serialize_snapshot, DbSnapshot, TenantSnapshot};
use crate::store;

const DEFAULT_SEED: u64 = 0xB17E_0A0D_17DB_0200;

const DAYS: [&str; 48] = [
    "0001-01-01",
    "0001-01-02",
    "1900-02-28",
    "1900-03-01",
    "2000-02-28",
    "2000-02-29",
    "2000-03-01",
    "2024-02-28",
    "2024-02-29",
    "2024-03-01",
    "2026-02-28",
    "2026-03-01",
    "2026-03-02",
    "2026-03-03",
    "2026-03-04",
    "2026-03-05",
    "2026-03-06",
    "2026-03-07",
    "2026-03-08",
    "2026-03-09",
    "2026-03-10",
    "2026-03-11",
    "2026-03-12",
    "2026-03-13",
    "2026-03-14",
    "2026-03-15",
    "2026-03-16",
    "2026-03-17",
    "2026-03-18",
    "2026-03-19",
    "2026-03-20",
    "2026-03-21",
    "2026-03-22",
    "2026-03-23",
    "2026-03-24",
    "2026-03-25",
    "2026-03-26",
    "2026-03-27",
    "2026-03-28",
    "2026-03-29",
    "2026-03-30",
    "2026-03-31",
    "2026-04-01",
    "2026-04-02",
    "2026-04-03",
    "2026-04-04",
    "9999-12-30",
    "9999-12-31",
];

const TAGS: [&str; 5] = ["BLUE", "RED", "GREEN", "GOLD", "HOLE"];

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() % (bound as u64)) as usize
    }
}

fn configured_seed() -> u64 {
    env::var("BT_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_SEED)
}

fn configured_iters(default_iters: usize) -> usize {
    env::var("BT_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(default_iters)
}

fn grid_state_to_diff(cell: Option<(&'static str, i64)>) -> DiffState {
    match cell {
        None => DiffState::Absent,
        Some(("HOLE", o)) => DiffState::Hole(o),
        Some((t, o)) => DiffState::Value {
            tag: t.to_owned(),
            origin: o,
        },
    }
}

fn day_in_interval(day: &str, lo: &str, hi: Option<&str>) -> bool {
    lo <= day && hi.is_none_or(|h| day < h)
}

#[test]
fn fuzz_overlapping_intervals_and_coalesce_diff_fk() {
    let campaigns = configured_iters(500);
    let mut rng = SplitMix64::new(configured_seed());
    let mut total_patches = 0usize;

    for _camp in 0..campaigns {
        let mut events: Vec<EventRow> = Vec::new();
        let mut segments: Vec<SegmentRow> = Vec::new();
        let mut live_p: Vec<LiveSeg> = Vec::new();
        let mut live_c: Vec<LiveSeg> = Vec::new();
        let mut grid_p: [Option<(&'static str, i64)>; 48] = [None; 48];
        let mut grid_c: [Option<(&'static str, i64)>; 48] = [None; 48];
        let mut snap_grid_c: [Option<(&'static str, i64)>; 48] = [None; 48];
        let mut snap_vis_c: Vec<VisibleSeg> = Vec::new();

        let steps = 22usize;
        for step_idx in 1..=steps {
            let n = step_idx as i64;
            let is_parent = rng.next_usize(2) == 0;
            let key = if is_parent { "p" } else { "c" };
            let a = rng.next_usize(DAYS.len());
            let b = a + 1 + rng.next_usize(DAYS.len() - a);
            let lo = DAYS[a];
            let hi = if b == DAYS.len() { None } else { Some(DAYS[b]) };
            let tag = TAGS[rng.next_usize(TAGS.len())];

            let (live, grid) = if is_parent {
                (&mut live_p, &mut grid_p)
            } else {
                (&mut live_c, &mut grid_c)
            };

            let (hits, births) = plan_patch(live, lo, hi, tag, n).expect("valid patch");
            total_patches += 1;

            for hit in &hits {
                for seg in &mut segments {
                    if seg.key == key
                        && seg.born == hit.born
                        && seg.lo == hit.lo
                        && seg.dead.is_none()
                    {
                        seg.dead = Some(n);
                    }
                }
            }
            live.retain(|s| !hits.iter().any(|h| h.born == s.born && h.lo == s.lo));
            for b_seg in &births {
                live.push(LiveSeg {
                    born: n,
                    lo: b_seg.lo.clone(),
                    hi: b_seg.hi.clone(),
                    tag: b_seg.tag.clone(),
                    origin: b_seg.origin,
                });
                segments.push(SegmentRow {
                    born: n,
                    dead: None,
                    key: key.to_owned(),
                    lo: b_seg.lo.clone(),
                    hi: b_seg.hi.clone(),
                    tag: b_seg.tag.clone(),
                    origin: b_seg.origin,
                });
            }
            live.sort_by(|x, y| {
                x.lo.as_bytes()
                    .cmp(y.lo.as_bytes())
                    .then_with(|| x.born.cmp(&y.born))
            });
            check_live_disjoint(live, n).expect("disjoint live segments");

            for cell in &mut grid[a..b] {
                *cell = Some((tag, n));
            }

            events.push(EventRow {
                n,
                request: format!("r{n}"),
                stamp: format!("2026-03-15T00:00:{:02}Z", (n - 1) % 60),
                key: key.to_owned(),
                lo: lo.to_owned(),
                hi: hi.map(str::to_owned),
                tag: tag.to_owned(),
            });

            // Cross-check coalesce_segments against grid oracle.
            let vis_c: Vec<VisibleSeg> = live_c
                .iter()
                .map(|s| VisibleSeg {
                    born: s.born,
                    dead: None,
                    lo: s.lo.clone(),
                    hi: s.hi.clone(),
                    tag: s.tag.clone(),
                    origin: s.origin,
                })
                .collect();
            let vis_p: Vec<VisibleSeg> = live_p
                .iter()
                .map(|s| VisibleSeg {
                    born: s.born,
                    dead: None,
                    lo: s.lo.clone(),
                    hi: s.hi.clone(),
                    tag: s.tag.clone(),
                    origin: s.origin,
                })
                .collect();

            let coal_c = coalesce_segments(&vis_c, n, n).expect("coalesce c");
            let coal_p = coalesce_segments(&vis_p, n, n).expect("coalesce p");

            // Check no two adjacent coalesced spans share the same tag.
            for pair in coal_c.windows(2) {
                assert!(
                    !(pair[0].hi.as_deref() == Some(pair[1].lo.as_str())
                        && pair[0].tag == pair[1].tag),
                    "adjacent equal-tag spans not coalesced"
                );
            }
            for (idx, &day) in DAYS.iter().enumerate() {
                let matched_c = coal_c
                    .iter()
                    .find(|sp| day_in_interval(day, &sp.lo, sp.hi.as_deref()));
                assert_eq!(
                    matched_c.map(|sp| sp.tag.as_str()),
                    grid_c[idx].map(|(t, _)| t),
                    "coalesce mismatch on {day}"
                );
            }

            // Cross-check check_temporal_fk against cell-by-cell grid oracle.
            let viols = check_temporal_fk(&coal_c, &coal_p);
            for (idx, &day) in DAYS.iter().enumerate() {
                let exp_viol = match (grid_c[idx], grid_p[idx]) {
                    (Some((ct, _)), None) if ct != "HOLE" => Some((ct, "ABSENT")),
                    (Some((ct, _)), Some(("HOLE", _))) if ct != "HOLE" => Some((ct, "HOLE")),
                    _ => None,
                };
                let got_viol = viols
                    .iter()
                    .find(|v| day_in_interval(day, &v.lo, v.hi.as_deref()))
                    .map(|v| (v.child_tag.as_str(), v.parent_reason));
                assert_eq!(got_viol, exp_viol, "FK violation mismatch on {day}");
            }

            // Cross-check compute_timeline_diff against earlier cut snapshot.
            if step_idx == 10 {
                snap_grid_c = grid_c;
                snap_vis_c = vis_c.clone();
            } else if step_idx == steps {
                let diff = compute_timeline_diff(&snap_vis_c, &vis_c);
                for (idx, &day) in DAYS.iter().enumerate() {
                    let old_s = grid_state_to_diff(snap_grid_c[idx]);
                    let new_s = grid_state_to_diff(grid_c[idx]);
                    let matched = diff
                        .iter()
                        .find(|sp| day_in_interval(day, &sp.lo, sp.hi.as_deref()));
                    if old_s == new_s {
                        assert!(matched.is_none(), "spurious diff on {day}");
                    } else {
                        let sp = matched.expect("missing diff span");
                        assert_eq!(sp.old_state, old_s);
                        assert_eq!(sp.new_state, new_s);
                    }
                }
            }
        }

        // Verify full event-replay derivation on every campaign.
        segments.sort_by(|x, y| {
            x.born
                .cmp(&y.born)
                .then_with(|| x.key.as_bytes().cmp(y.key.as_bytes()))
                .then_with(|| x.lo.as_bytes().cmp(y.lo.as_bytes()))
        });
        verify_replay_derivation(events.len() as i64, &events, &segments, &[], &[], false)
            .expect("replay derivation must hold");
    }

    assert!(total_patches >= 10_000);
}

#[test]
fn fuzz_malformed_cli_envelope_and_grammar() {
    let mut rng = SplitMix64::new(configured_seed() ^ 0xA5A5_5A5A_1234_5678);
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut total_cases = 0usize;

    let mut check_bad = |args: &[OsString]| {
        total_cases += 1;
        let err = parse_args(args).expect_err("malformed CLI input must fail");
        assert_eq!(err.exit_code(), 2, "CLI error must have exit code 2");
        *counts.entry(err.as_str()).or_insert(0) += 1;
    };

    let os = |s: &str| OsString::from(s);
    let bad_dbs = [
        "../a.db",
        "./a.db",
        "/tmp/a.db",
        "file:a.db?mode=ro",
        "A.db",
        ".db",
        "a.sqlite",
        "",
        "a' OR 1=1--.db",
    ];
    let bad_ids = [
        "A",
        "1abc",
        "a-b",
        "a/b",
        "*",
        "ALL",
        "abcdefghijklmnopq",
        "a;DROP",
        "'OR'1",
    ];
    let bad_stamps = [
        "2026-02-29T00:00:00Z",
        "1900-02-29T00:00:00Z",
        "0000-01-01T00:00:00Z",
        "2026-03-10T24:00:00Z",
        "2026-03-10T09:60:00Z",
        "2026-03-10T09:00:60Z",
        "2026-03-10 09:00:00Z",
        "2026-03-10T09:00:00+00:00",
    ];
    let bad_dates = [
        "0000-01-01",
        "1900-02-29",
        "2026-02-29",
        "2026-04-31",
        "2026-00-10",
        "2026-13-01",
        "inf",
        "2026-3-10",
        "9999-12-32",
    ];
    let bad_tags = [
        "blue",
        "BLUE1",
        "ABCDEFGHI",
        "!HOLE",
        "all",
        "nohole",
        "*",
        "A_B",
    ];
    let bad_cuts = [
        "-9223372036854775809",
        "-9223372036854775808",
        "-1",
        "+1",
        "01",
        "00",
        "65",
        "99",
        "9223372036854775807",
        "9223372036854775808",
        "18446744073709551616",
    ];
    let bad_hashes = [
        "0",
        "deadbeef",
        &"A".repeat(64),
        &"0".repeat(63),
        &"0".repeat(65),
        &format!("{}g", "a".repeat(63)),
    ];

    // Targeted envelope violations (non-UTF-8, NUL, DEL, control, >64 bytes, space).
    let raw_bad_envelopes: Vec<Vec<u8>> = vec![
        vec![0xFF, 0xFE],
        vec![b'a', 0x00, b'b'],
        vec![b'a', 0x7F],
        vec![b'a', 0x01],
        vec![b'a', b' ', b'b'],
        vec![b'a'; 65],
        Vec::new(),
    ];
    for raw in &raw_bad_envelopes {
        check_bad(&[os("a.db"), os("history"), OsString::from_vec(raw.clone())]);
        check_bad(&[OsString::from_vec(raw.clone()), os("init")]);
    }

    // Systematic adversarial sweeps across all 14 verbs.
    for &db in &bad_dbs {
        check_bad(&[os(db), os("init")]);
        check_bad(&[os(db), os("compact")]);
        check_bad(&[os(db), os("history"), os("a")]);
    }
    for &id in &bad_ids {
        check_bad(&[os("a.db"), os("history"), os(id)]);
        check_bad(&[os("a.db"), os("coalesce"), os(id), os("x"), os("0")]);
        check_bad(&[
            os("a.db"),
            os("fk-check"),
            os("a"),
            os(id),
            os("p"),
            os("0"),
        ]);
        check_bad(&[os("a.db"), os("diff"), os("a"), os(id), os("0"), os("0")]);
        if id != "ALL" {
            check_bad(&[
                os("a.db"),
                os("query"),
                os("a"),
                os(id),
                os("2026-03-01"),
                os("inf"),
                os("all"),
                os("0"),
                os("text"),
            ]);
        }
    }
    for &st in &bad_stamps {
        check_bad(&[
            os("a.db"),
            os("put"),
            os("a"),
            os("r1"),
            os(st),
            os("x"),
            os("2026-03-01"),
            os("2026-03-02"),
            os("BLUE"),
        ]);
        check_bad(&[
            os("a.db"),
            os("put-fk"),
            os("a"),
            os("r1"),
            os(st),
            os("x"),
            os("2026-03-01"),
            os("2026-03-02"),
            os("BLUE"),
            os("p"),
        ]);
    }
    for &dt in &bad_dates {
        check_bad(&[os("a.db"), os("get"), os("a"), os("x"), os(dt), os("0")]);
        check_bad(&[
            os("a.db"),
            os("put"),
            os("a"),
            os("r1"),
            os("2026-03-01T00:00:00Z"),
            os("x"),
            os(dt),
            os("inf"),
            os("BLUE"),
        ]);
        check_bad(&[
            os("a.db"),
            os("query"),
            os("a"),
            os("ALL"),
            os(dt),
            os("inf"),
            os("all"),
            os("0"),
            os("text"),
        ]);
    }
    for &tg in &bad_tags {
        check_bad(&[
            os("a.db"),
            os("put"),
            os("a"),
            os("r1"),
            os("2026-03-01T00:00:00Z"),
            os("x"),
            os("2026-03-01"),
            os("2026-03-02"),
            os(tg),
        ]);
        if tg != "all" && tg != "nohole" {
            check_bad(&[
                os("a.db"),
                os("query"),
                os("a"),
                os("ALL"),
                os("2026-03-01"),
                os("inf"),
                os(tg),
                os("0"),
                os("text"),
            ]);
        }
    }
    for &ct in &bad_cuts {
        check_bad(&[
            os("a.db"),
            os("get"),
            os("a"),
            os("x"),
            os("2026-03-01"),
            os(ct),
        ]);
        check_bad(&[os("a.db"), os("coalesce"), os("a"), os("x"), os(ct)]);
        check_bad(&[os("a.db"), os("diff"), os("a"), os("x"), os("0"), os(ct)]);
        check_bad(&[
            os("a.db"),
            os("verify-chain"),
            os("a"),
            os(ct),
            os(&"a".repeat(64)),
        ]);
    }
    for &h in &bad_hashes {
        check_bad(&[os("a.db"), os("verify-chain"), os("a"), os(h)]);
        check_bad(&[os("a.db"), os("verify-chain"), os("a"), os("0"), os(h)]);
        check_bad(&[
            os("a.db"),
            os("import"),
            os("s.snap"),
            os("--expect-sha256"),
            os(h),
        ]);
    }

    // Randomized malformed corpus reaching >= 5,000 adversarial vectors.
    let verbs = [
        "init",
        "put",
        "get",
        "history",
        "coalesce",
        "fk-check",
        "put-fk",
        "journal",
        "verify-chain",
        "diff",
        "query",
        "export",
        "import",
        "compact",
    ];
    for _ in 0..5_000 {
        let mode = rng.next_usize(10);
        match mode {
            0 => {
                // Wrong arity on random verb
                let v = verbs[rng.next_usize(verbs.len())];
                check_bad(&[
                    os("a.db"),
                    os(v),
                    os("extra1"),
                    os("extra2"),
                    os("extra3"),
                    os("extra4"),
                    os("extra5"),
                    os("extra6"),
                    os("extra7"),
                    os("extra8"),
                    os("extra9"),
                ]);
            }
            1 => {
                // Inverted range on put / put-fk / query
                let i = 1 + rng.next_usize(DAYS.len() - 1);
                let j = rng.next_usize(i + 1);
                let lo = DAYS[i];
                let hi = DAYS[j];
                if rng.next_usize(2) == 0 {
                    check_bad(&[
                        os("a.db"),
                        os("put"),
                        os("a"),
                        os("r1"),
                        os("2026-03-01T00:00:00Z"),
                        os("x"),
                        os(lo),
                        os(hi),
                        os("BLUE"),
                    ]);
                } else {
                    check_bad(&[
                        os("a.db"),
                        os("query"),
                        os("a"),
                        os("ALL"),
                        os(lo),
                        os(hi),
                        os("all"),
                        os("0"),
                        os("text"),
                    ]);
                }
            }
            2 => {
                let id = bad_ids[rng.next_usize(bad_ids.len())];
                check_bad(&[os("a.db"), os("journal"), os(id), os("all")]);
            }
            3 => {
                let st = bad_stamps[rng.next_usize(bad_stamps.len())];
                check_bad(&[
                    os("a.db"),
                    os("put"),
                    os("a"),
                    os("r1"),
                    os(st),
                    os("x"),
                    os("2026-03-01"),
                    os("inf"),
                    os("BLUE"),
                ]);
            }
            4 => {
                let dt = bad_dates[rng.next_usize(bad_dates.len())];
                check_bad(&[os("a.db"), os("get"), os("a"), os("x"), os(dt), os("0")]);
            }
            5 => {
                let tg = bad_tags[rng.next_usize(bad_tags.len())];
                check_bad(&[
                    os("a.db"),
                    os("put-fk"),
                    os("a"),
                    os("r1"),
                    os("2026-03-01T00:00:00Z"),
                    os("c"),
                    os("2026-03-01"),
                    os("inf"),
                    os(tg),
                    os("p"),
                ]);
            }
            6 => {
                let ct = bad_cuts[rng.next_usize(bad_cuts.len())];
                check_bad(&[
                    os("a.db"),
                    os("fk-check"),
                    os("a"),
                    os("c"),
                    os("p"),
                    os(ct),
                ]);
            }
            7 => {
                let h = bad_hashes[rng.next_usize(bad_hashes.len())];
                check_bad(&[os("a.db"), os("verify-chain"), os("a"), os(h)]);
            }
            8 => {
                // Bad snap name or journal mode or self-ref
                let sub = rng.next_usize(4);
                match sub {
                    0 => check_bad(&[os("a.db"), os("export"), os("../bad.snap")]),
                    1 => check_bad(&[os("a.db"), os("import"), os("bad.txt")]),
                    2 => check_bad(&[os("a.db"), os("journal"), os("a"), os("bogus")]),
                    _ => check_bad(&[
                        os("a.db"),
                        os("fk-check"),
                        os("a"),
                        os("x"),
                        os("x"),
                        os("0"),
                    ]),
                }
            }
            _ => {
                // Random byte soup (non-UTF-8 or control chars)
                let len = 1 + rng.next_usize(72);
                let mut bytes = Vec::with_capacity(len);
                for _ in 0..len {
                    bytes.push((rng.next_u64() & 0xFF) as u8);
                }
                bytes[0] = if rng.next_usize(2) == 0 { 0xFF } else { 0x01 };
                check_bad(&[os("a.db"), os("history"), OsString::from_vec(bytes)]);
            }
        }
    }

    assert!(total_cases >= 5_000);
    assert!(*counts.get("USAGE").unwrap_or(&0) >= 20);
    assert!(*counts.get("ID").unwrap_or(&0) >= 20);
    assert!(*counts.get("STAMP").unwrap_or(&0) >= 15);
    assert!(*counts.get("DATE").unwrap_or(&0) >= 20);
    assert!(*counts.get("TAG").unwrap_or(&0) >= 15);
    assert!(*counts.get("CUT").unwrap_or(&0) >= 15);
    assert!(*counts.get("RANGE").unwrap_or(&0) >= 15);
    assert!(*counts.get("HASH").unwrap_or(&0) >= 10);
}

static FUZZ_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct FuzzTempDir {
    path: PathBuf,
}

impl FuzzTempDir {
    fn new(label: &str) -> Self {
        let idx = FUZZ_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = env::temp_dir().join(format!("bt-audit-fuzz-{label}-{pid}-{idx}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create fuzz temp dir");
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).expect("chmod 0700");
        Self { path: dir }
    }

    fn path_str(&self, name: &str) -> String {
        self.path.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for FuzzTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn mutate_column_preserving_schema(db_path: &str, trigger_name: &str, update_sql: &str, val: i64) {
    let conn = Connection::open(db_path).expect("raw sqlite open");
    conn.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON;")
        .expect("pragmas");
    let trig_sql: String = conn
        .query_row(
            "SELECT sql FROM sqlite_schema WHERE type='trigger' AND name=?1",
            [trigger_name],
            |r| r.get(0),
        )
        .expect("fetch trigger sql");
    conn.execute_batch(&format!("DROP TRIGGER \"{trigger_name}\";"))
        .expect("drop trigger");
    conn.execute(update_sql, [val])
        .expect("inject i64 boundary");
    conn.execute_batch(&trig_sql).expect("restore trigger");
}

#[test]
fn fuzz_i64_boundaries_snapshots_and_corrupt_db() {
    let td = FuzzTempDir::new("i64");
    let base_db = td.path_str("base.db");

    store::execute(Command::Init {
        db: base_db.clone(),
    })
    .expect("init");
    store::execute(Command::Put {
        db: base_db.clone(),
        tenant: "a".to_owned(),
        request: "r1".to_owned(),
        stamp: "2026-03-01T00:00:00Z".to_owned(),
        key: "p".to_owned(),
        lo: "2026-03-01".to_owned(),
        hi: Some("2026-04-01".to_owned()),
        tag: "PLAN".to_owned(),
    })
    .expect("put p");
    store::execute(Command::PutFk {
        db: base_db.clone(),
        tenant: "a".to_owned(),
        request: "r2".to_owned(),
        stamp: "2026-03-02T00:00:00Z".to_owned(),
        key: "c".to_owned(),
        lo: "2026-03-10".to_owned(),
        hi: Some("2026-03-20".to_owned()),
        tag: "SUB".to_owned(),
        parent_key: "p".to_owned(),
    })
    .expect("put-fk c");

    let mut format_hits = 0usize;
    let mut state_hits = 0usize;
    let mut tamper_hits = 0usize;

    let mut tally = |res: Result<String, ErrCode>| {
        let err = res.expect_err("corrupted DB must fail closed");
        match err {
            ErrCode::Format => format_hits += 1,
            ErrCode::State => state_hits += 1,
            ErrCode::Tamper => tamper_hits += 1,
            ErrCode::Store => {}
            other => panic!("unexpected error code on corrupt DB: {other:?}"),
        }
    };

    let boundaries = [i64::MIN, -1, 0, 65, i64::MAX];
    let injections = [
        (
            "ev_n",
            "events_no_update",
            "UPDATE events SET n = ?1 WHERE tenant = 'a' AND n = 2",
        ),
        (
            "seg_born",
            "segments_only_close",
            "UPDATE segments SET born = ?1 WHERE tenant = 'a' AND key = 'c'",
        ),
        (
            "seg_dead",
            "segments_only_close",
            "UPDATE segments SET dead = ?1 WHERE tenant = 'a' AND key = 'c'",
        ),
        (
            "seg_origin",
            "segments_only_close",
            "UPDATE segments SET origin = ?1 WHERE tenant = 'a' AND key = 'c'",
        ),
        (
            "tfk_created",
            "temporal_fks_no_update",
            "UPDATE temporal_fks SET created_at = ?1 WHERE tenant = 'a' AND child_key = 'c'",
        ),
        (
            "efk_n",
            "event_fks_no_update",
            "UPDATE event_fks SET n = ?1 WHERE tenant = 'a' AND n = 2",
        ),
    ];

    let h0 = genesis_hash("a");
    for (label, trig, sql) in injections {
        for (b_idx, &val) in boundaries.iter().enumerate() {
            let db = td.path_str(&format!("corrupt_{label}_{b_idx}.db"));
            fs::copy(&base_db, &db).expect("copy base");
            fs::set_permissions(&db, Permissions::from_mode(0o600)).expect("chmod");
            mutate_column_preserving_schema(&db, trig, sql, val);

            tally(store::execute(Command::Journal {
                db: db.clone(),
                tenant: "a".to_owned(),
                mode: JournalMode::All,
            }));
            tally(store::execute(Command::VerifyChain {
                db: db.clone(),
                tenant: "a".to_owned(),
                cut: None,
                expected_hash: h0.clone(),
            }));
            tally(store::execute(Command::Compact { db: db.clone() }));
            tally(store::execute(Command::Export {
                db: db.clone(),
                snap: td.path_str(&format!("out_{label}_{b_idx}.snap")),
            }));
            if label.starts_with("seg_") {
                let _ = store::execute(Command::Coalesce {
                    db: db.clone(),
                    tenant: "a".to_owned(),
                    key: "c".to_owned(),
                    cut: 2,
                });
                let _ = store::execute(Command::Query {
                    db: db.clone(),
                    tenant: "a".to_owned(),
                    key_spec: KeySpec::All,
                    from_day: "2026-03-01".to_owned(),
                    to_day: None,
                    tag_spec: TagSpec::All,
                    cut: 2,
                    format: QueryFormat::Text,
                });
                let _ = store::execute(Command::Diff {
                    db: db.clone(),
                    tenant: "a".to_owned(),
                    key: "c".to_owned(),
                    cut_a: 0,
                    cut_b: 2,
                });
                let _ = store::execute(Command::History {
                    db: db.clone(),
                    tenant: "a".to_owned(),
                });
            }
        }
    }

    // Adversarial .snap mutations.
    let valid_snap = DbSnapshot {
        schema_version: 1,
        tenants: vec![TenantSnapshot {
            tenant: "a".to_owned(),
            head: 1,
            chain_hash: crate::hash::build_journal(
                "a",
                &[EventRow {
                    n: 1,
                    request: "r1".to_owned(),
                    stamp: "2026-03-10T09:00:00Z".to_owned(),
                    key: "x".to_owned(),
                    lo: "2026-03-10".to_owned(),
                    hi: Some("2026-04-01".to_owned()),
                    tag: "BLUE".to_owned(),
                }],
                &[SegmentRow {
                    born: 1,
                    dead: None,
                    key: "x".to_owned(),
                    lo: "2026-03-10".to_owned(),
                    hi: Some("2026-04-01".to_owned()),
                    tag: "BLUE".to_owned(),
                    origin: 1,
                }],
                &[],
            )
            .expect("journal")
            .head_hash,
            events: vec![EventRow {
                n: 1,
                request: "r1".to_owned(),
                stamp: "2026-03-10T09:00:00Z".to_owned(),
                key: "x".to_owned(),
                lo: "2026-03-10".to_owned(),
                hi: Some("2026-04-01".to_owned()),
                tag: "BLUE".to_owned(),
            }],
            segments: vec![SegmentRow {
                born: 1,
                dead: None,
                key: "x".to_owned(),
                lo: "2026-03-10".to_owned(),
                hi: Some("2026-04-01".to_owned()),
                tag: "BLUE".to_owned(),
                origin: 1,
            }],
            event_fks: Vec::new(),
            temporal_fks: Vec::new(),
        }],
    };
    let (snap_text, _snap_sha) = serialize_snapshot(&valid_snap).expect("serialize");
    let snap_bytes = snap_text.as_bytes();

    // Byte-flip and truncation mutations -> ERR FORMAT.
    for i in (0..snap_bytes.len()).step_by(11) {
        let mut mutated = snap_bytes.to_vec();
        mutated[i] = if mutated[i] == b'X' { b'Y' } else { b'X' };
        let err = parse_and_verify_snapshot(&mutated, None).expect_err("mutated snap must fail");
        if err == ErrCode::Format {
            format_hits += 1;
        } else if err == ErrCode::State {
            state_hits += 1;
        }
    }
    for cut_len in [0usize, 1, 10, 40, snap_bytes.len() - 1] {
        let err =
            parse_and_verify_snapshot(&snap_bytes[..cut_len], None).expect_err("truncated snap");
        assert_eq!(err, ErrCode::Format);
        format_hits += 1;
    }

    // Mismatched --expect-sha256 pins -> ERR TAMPER.
    for ch in ['0', '1', '2', '3', '4', '5'] {
        let pin = ch.to_string().repeat(64);
        let err =
            parse_and_verify_snapshot(snap_bytes, Some(&pin)).expect_err("pin mismatch must fail");
        assert_eq!(err, ErrCode::Tamper);
        tamper_hits += 1;
    }

    // Overflow & malformed integer strings in snapshots -> ERR FORMAT.
    for bad_int in [
        "-9223372036854775808",
        "-1",
        "+1",
        "01",
        "9223372036854775808",
        "18446744073709551616",
    ] {
        let body = format!("BT-AUDIT-SNAP 2\nSCHEMA 1\nTENANTS {bad_int}\n");
        let full = format!(
            "{body}SHA256 {}\n",
            crate::hash::sha256_hex(body.as_bytes())
        );
        let err = parse_and_verify_snapshot(full.as_bytes(), None).expect_err("bad int snap");
        assert_eq!(err, ErrCode::Format);
        format_hits += 1;
    }

    assert!(format_hits >= 15, "format_hits={format_hits} < 15");
    assert!(state_hits >= 15, "state_hits={state_hits} < 15");
    assert!(tamper_hits >= 5, "tamper_hits={tamper_hits} < 5");
}
