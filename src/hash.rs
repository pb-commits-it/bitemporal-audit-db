//! Pure-Rust FIPS 180-4 SHA-256 and tamper-evident `BT-AUDIT-CHAIN-V2`
//! retroactive backdate journal and hash-chain verification.

use std::collections::BTreeMap;
use std::hint::black_box;

use crate::domain::{
    checked_event_index, ErrCode, EventFkRow, EventRow, JournalMode, SegmentRow,
    MAX_JOURNAL_LINE_BYTES, MAX_OUTPUT_BYTES,
};

const SHA256_H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

#[derive(Debug, Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: SHA256_H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.total_bits = self
            .total_bits
            .wrapping_add((data.len() as u64).wrapping_mul(8));

        let mut offset = 0usize;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            offset += take;
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }

        while offset + 64 <= data.len() {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[offset..offset + 64]);
            Self::compress(&mut self.state, &block);
            offset += 64;
        }

        if offset < data.len() {
            let rem = data.len() - offset;
            self.buf[..rem].copy_from_slice(&data[offset..]);
            self.buf_len = rem;
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let total_bits = self.total_bits;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf = [0u8; 64];
            self.buf_len = 0;
        }

        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&total_bits.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (i, &word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn finalize_hex(self) -> String {
        encode_hex_lower(&self.finalize())
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
}

pub fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize_hex()
}

pub fn is_valid_hex64(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 64
        && b.iter()
            .all(|&c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// Constant-time comparison of two 64-character lowercase hexadecimal SHA-256 digests.
pub fn ct_eq_hex64(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != 64 || bb.len() != 64 {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..64 {
        diff |= ab[i] ^ bb[i];
    }
    black_box(diff) == 0
}

fn feed_field(hasher: &mut Sha256, field: &str) {
    let len_s = field.len().to_string();
    hasher.update(len_s.as_bytes());
    hasher.update(b":");
    hasher.update(field.as_bytes());
    hasher.update(b"\0");
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalClass {
    BackdateCorrection,
    BackdateInsert,
    ProspectiveCorrection,
    ForwardInsert,
}

impl JournalClass {
    pub fn as_str(self) -> &'static str {
        match self {
            JournalClass::BackdateCorrection => "BACKDATE_CORRECTION",
            JournalClass::BackdateInsert => "BACKDATE_INSERT",
            JournalClass::ProspectiveCorrection => "PROSPECTIVE_CORRECTION",
            JournalClass::ForwardInsert => "FORWARD_INSERT",
        }
    }

    pub fn is_backdate(self) -> bool {
        matches!(
            self,
            JournalClass::BackdateCorrection | JournalClass::BackdateInsert
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    pub n: i64,
    pub class: JournalClass,
    pub stamp: String,
    pub key: String,
    pub lo: String,
    pub hi: Option<String>,
    pub tag: String,
    pub closed_count: usize,
    pub born_count: usize,
    pub entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalSummary {
    pub tenant: String,
    pub head: i64,
    pub genesis_hash: String,
    pub head_hash: String,
    pub entries: Vec<JournalEntry>,
}

impl JournalSummary {
    pub fn hash_at_cut(&self, cut: i64) -> Result<&str, ErrCode> {
        if cut == 0 {
            return Ok(&self.genesis_hash);
        }
        let idx = checked_event_index(cut, self.entries.len())?;
        Ok(&self.entries[idx].entry_hash)
    }
}

fn append_field(buf: &mut Vec<u8>, field: &str) {
    buf.extend_from_slice(field.len().to_string().as_bytes());
    buf.push(b':');
    buf.extend_from_slice(field.as_bytes());
    buf.push(0);
}

/// Compute genesis hash `H_0(tenant)` under `BT-AUDIT-CHAIN-V2`.
pub fn genesis_hash(tenant: &str) -> String {
    let mut buf = Vec::with_capacity(64);
    append_field(&mut buf, "bt-audit/chain/v2/genesis");
    append_field(&mut buf, tenant);
    sha256_hex(&buf)
}

/// Build the full prefix-immutable `BT-AUDIT-CHAIN-V2` journal for a validated tenant history.
pub fn build_journal(
    tenant: &str,
    events: &[EventRow],
    segments: &[SegmentRow],
    event_fks: &[EventFkRow],
) -> Result<JournalSummary, ErrCode> {
    let head = events.len() as i64;
    let gen = genesis_hash(tenant);

    let mut parent_by_n: BTreeMap<i64, &str> = BTreeMap::new();
    for efk in event_fks {
        let _ = checked_event_index(efk.n, events.len())?;
        if parent_by_n.insert(efk.n, efk.parent_key.as_str()).is_some() {
            return Err(ErrCode::State);
        }
    }

    let mut closed_by_n: Vec<Vec<&SegmentRow>> = vec![Vec::new(); events.len()];
    let mut births_by_n: Vec<Vec<&SegmentRow>> = vec![Vec::new(); events.len()];

    for seg in segments {
        let born_idx = checked_event_index(seg.born, events.len())?;
        births_by_n[born_idx].push(seg);
        if let Some(d) = seg.dead {
            let dead_idx = checked_event_index(d, events.len())?;
            closed_by_n[dead_idx].push(seg);
        }
    }

    let mut prev_hash = gen.clone();
    let mut entries = Vec::with_capacity(events.len());

    for (idx, ev) in events.iter().enumerate() {
        let expected_n = (idx as i64) + 1;
        if ev.n != expected_n || ev.stamp.len() != 20 {
            return Err(ErrCode::State);
        }

        let closed = &mut closed_by_n[idx];
        closed.sort_by(|a, b| {
            a.key
                .as_bytes()
                .cmp(b.key.as_bytes())
                .then_with(|| a.lo.as_bytes().cmp(b.lo.as_bytes()))
                .then_with(|| a.born.cmp(&b.born))
        });

        let births = &mut births_by_n[idx];
        births.sort_by(|a, b| {
            a.key
                .as_bytes()
                .cmp(b.key.as_bytes())
                .then_with(|| a.lo.as_bytes().cmp(b.lo.as_bytes()))
        });

        let tx_day = &ev.stamp[0..10];
        let is_backdate = ev.lo.as_str() < tx_day;
        let has_closed = !closed.is_empty();
        let class = match (is_backdate, has_closed) {
            (true, true) => JournalClass::BackdateCorrection,
            (true, false) => JournalClass::BackdateInsert,
            (false, true) => JournalClass::ProspectiveCorrection,
            (false, false) => JournalClass::ForwardInsert,
        };

        let parent_key = parent_by_n.get(&ev.n).copied().unwrap_or("");
        let n_dec = ev.n.to_string();
        let hi_s = ev.hi.as_deref().unwrap_or("inf");
        let closed_count_dec = closed.len().to_string();
        let births_count_dec = births.len().to_string();

        let mut h = Sha256::new();
        feed_field(&mut h, "bt-audit/chain/v2/entry");
        feed_field(&mut h, &prev_hash);
        feed_field(&mut h, tenant);
        feed_field(&mut h, &n_dec);
        feed_field(&mut h, &ev.request);
        feed_field(&mut h, &ev.stamp);
        feed_field(&mut h, &ev.key);
        feed_field(&mut h, &ev.lo);
        feed_field(&mut h, hi_s);
        feed_field(&mut h, &ev.tag);
        feed_field(&mut h, parent_key);
        feed_field(&mut h, class.as_str());
        feed_field(&mut h, &closed_count_dec);
        for c in closed.iter() {
            let c_born = c.born.to_string();
            let c_hi = c.hi.as_deref().unwrap_or("inf");
            let c_origin = c.origin.to_string();
            feed_field(&mut h, &c_born);
            feed_field(&mut h, &c.key);
            feed_field(&mut h, &c.lo);
            feed_field(&mut h, c_hi);
            feed_field(&mut h, &c.tag);
            feed_field(&mut h, &c_origin);
        }
        feed_field(&mut h, &births_count_dec);
        for b in births.iter() {
            let b_hi = b.hi.as_deref().unwrap_or("inf");
            let b_origin = b.origin.to_string();
            feed_field(&mut h, &b.key);
            feed_field(&mut h, &b.lo);
            feed_field(&mut h, b_hi);
            feed_field(&mut h, &b.tag);
            feed_field(&mut h, &b_origin);
        }

        let entry_hash = h.finalize_hex();
        entries.push(JournalEntry {
            n: ev.n,
            class,
            stamp: ev.stamp.clone(),
            key: ev.key.clone(),
            lo: ev.lo.clone(),
            hi: ev.hi.clone(),
            tag: ev.tag.clone(),
            closed_count: closed.len(),
            born_count: births.len(),
            entry_hash: entry_hash.clone(),
        });
        prev_hash = entry_hash;
    }

    Ok(JournalSummary {
        tenant: tenant.to_owned(),
        head,
        genesis_hash: gen,
        head_hash: prev_hash,
        entries,
    })
}

pub fn format_journal(summary: &JournalSummary, mode: JournalMode) -> Result<String, ErrCode> {
    let mut out = String::new();
    let header = format!(
        "J {} {} {}\n",
        summary.tenant, summary.head, summary.head_hash
    );
    if header.len() > MAX_JOURNAL_LINE_BYTES || header.len() > MAX_OUTPUT_BYTES {
        return Err(ErrCode::State);
    }
    out.push_str(&header);

    for entry in &summary.entries {
        if mode == JournalMode::Backdates && !entry.class.is_backdate() {
            continue;
        }
        let hi_s = entry.hi.as_deref().unwrap_or("inf");
        let line = format!(
            "E {} {} {} {} {} {} {} {} {} {}\n",
            entry.n,
            entry.class.as_str(),
            entry.stamp,
            entry.key,
            entry.lo,
            hi_s,
            entry.tag,
            entry.closed_count,
            entry.born_count,
            entry.entry_hash
        );
        if line.len() > MAX_JOURNAL_LINE_BYTES || out.len() + line.len() > MAX_OUTPUT_BYTES {
            return Err(ErrCode::State);
        }
        out.push_str(&line);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{plan_patch, LiveSeg};

    #[test]
    fn nist_fips_180_4_sha256_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            sha256_hex(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            ),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
        // 1,000,000 repetitions of 'a'
        let mut h = Sha256::new();
        let chunk = [b'a'; 1000];
        for _ in 0..1000 {
            h.update(&chunk);
        }
        assert_eq!(
            h.finalize_hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn golden_chain_vectors_h0_and_h1() {
        let h0 = genesis_hash("a");
        assert_eq!(
            h0,
            "19c90a7fef88ba110b32f3a0b77642f9f7ab6578785ce21fba4358c910ee5186"
        );

        let ev1 = EventRow {
            n: 1,
            request: "r1".to_owned(),
            stamp: "2026-03-10T09:00:00Z".to_owned(),
            key: "x".to_owned(),
            lo: "2026-03-10".to_owned(),
            hi: Some("2026-04-01".to_owned()),
            tag: "BLUE".to_owned(),
        };
        let seg1 = SegmentRow {
            born: 1,
            dead: None,
            key: "x".to_owned(),
            lo: "2026-03-10".to_owned(),
            hi: Some("2026-04-01".to_owned()),
            tag: "BLUE".to_owned(),
            origin: 1,
        };
        let summary = build_journal("a", &[ev1], &[seg1], &[]).expect("valid journal");
        assert_eq!(summary.genesis_hash, h0);
        assert_eq!(
            summary.head_hash,
            "73f00b12f01f240c104c766cc3ee5f79a0c197e94039c636c9d2aca10bcaff35"
        );
        assert_eq!(summary.entries[0].class, JournalClass::ForwardInsert);
        assert_eq!(summary.hash_at_cut(0).expect("cut 0"), h0);
        assert_eq!(
            summary.hash_at_cut(1).expect("cut 1"),
            "73f00b12f01f240c104c766cc3ee5f79a0c197e94039c636c9d2aca10bcaff35"
        );
    }

    #[test]
    fn prefix_immutability_across_64_events_including_fk_bindings() {
        let mut events: Vec<EventRow> = Vec::new();
        let mut segments: Vec<SegmentRow> = Vec::new();
        let mut event_fks: Vec<EventFkRow> = Vec::new();
        let mut live_by_key: BTreeMap<String, Vec<LiveSeg>> = BTreeMap::new();
        let mut recorded_hashes: Vec<String> = vec![genesis_hash("a")];

        for step in 1..=64i64 {
            let key = if step == 1 {
                "p".to_owned()
            } else if step % 3 == 0 {
                "c".to_owned()
            } else {
                "x".to_owned()
            };
            let lo_day = ((step - 1) % 20) + 1;
            let hi_day = lo_day + 5;
            let (lo, hi) = if step == 1 {
                ("2026-03-01".to_owned(), Some("2026-04-01".to_owned()))
            } else {
                (
                    format!("2026-03-{lo_day:02}"),
                    Some(format!("2026-03-{hi_day:02}")),
                )
            };
            let stamp = format!("2026-03-15T00:00:{:02}Z", (step - 1) % 60);
            let tag = match step % 4 {
                0 => "RED",
                1 => "BLUE",
                2 => "GREEN",
                _ => "GOLD",
            };
            let ev = EventRow {
                n: step,
                request: format!("r{step}"),
                stamp,
                key: key.clone(),
                lo: lo.clone(),
                hi: hi.clone(),
                tag: tag.to_owned(),
            };
            let live = live_by_key.entry(key.clone()).or_default();
            let (hits, births) = plan_patch(live, &lo, hi.as_deref(), tag, step).expect("patch");
            for hit in &hits {
                for seg in &mut segments {
                    if seg.key == key
                        && seg.born == hit.born
                        && seg.lo == hit.lo
                        && seg.dead.is_none()
                    {
                        seg.dead = Some(step);
                    }
                }
            }
            live.retain(|s| !hits.iter().any(|h| h.born == s.born && h.lo == s.lo));
            for b in &births {
                live.push(LiveSeg {
                    born: step,
                    lo: b.lo.clone(),
                    hi: b.hi.clone(),
                    tag: b.tag.clone(),
                    origin: b.origin,
                });
                segments.push(SegmentRow {
                    born: step,
                    dead: None,
                    key: key.clone(),
                    lo: b.lo.clone(),
                    hi: b.hi.clone(),
                    tag: b.tag.clone(),
                    origin: b.origin,
                });
            }
            live.sort_by(|a, b| a.lo.cmp(&b.lo).then_with(|| a.born.cmp(&b.born)));
            events.push(ev);
            if key == "c" {
                event_fks.push(EventFkRow {
                    n: step,
                    parent_key: "p".to_owned(),
                });
            }

            let summary = build_journal("a", &events, &segments, &event_fks).expect("journal");
            for (cut, prev_h) in recorded_hashes.iter().enumerate() {
                assert_eq!(
                    summary.hash_at_cut(cut as i64).expect("cut"),
                    prev_h.as_str(),
                    "prefix hash diverged at cut {cut} after appending step {step}"
                );
            }
            recorded_hashes.push(summary.head_hash.clone());
        }
        assert_eq!(recorded_hashes.len(), 65);
    }

    #[test]
    fn single_field_avalanche_and_constant_time_eq() {
        let base_ev = EventRow {
            n: 1,
            request: "r1".to_owned(),
            stamp: "2026-03-10T09:00:00Z".to_owned(),
            key: "x".to_owned(),
            lo: "2026-03-10".to_owned(),
            hi: Some("2026-04-01".to_owned()),
            tag: "BLUE".to_owned(),
        };
        let base_seg = SegmentRow {
            born: 1,
            dead: None,
            key: "x".to_owned(),
            lo: "2026-03-10".to_owned(),
            hi: Some("2026-04-01".to_owned()),
            tag: "BLUE".to_owned(),
            origin: 1,
        };
        let base_h = build_journal(
            "a",
            std::slice::from_ref(&base_ev),
            std::slice::from_ref(&base_seg),
            &[],
        )
        .expect("base")
        .head_hash;

        // Mutating tenant, request, stamp, key, lo, hi, tag, or parent_key changes hash.
        assert_ne!(
            build_journal(
                "b",
                std::slice::from_ref(&base_ev),
                std::slice::from_ref(&base_seg),
                &[]
            )
            .expect("tenant")
            .head_hash,
            base_h
        );

        let mut ev_req = base_ev.clone();
        ev_req.request = "r2".to_owned();
        assert_ne!(
            build_journal("a", &[ev_req], std::slice::from_ref(&base_seg), &[])
                .expect("req")
                .head_hash,
            base_h
        );

        let mut ev_stamp = base_ev.clone();
        ev_stamp.stamp = "2026-03-10T09:00:01Z".to_owned();
        assert_ne!(
            build_journal("a", &[ev_stamp], std::slice::from_ref(&base_seg), &[])
                .expect("stamp")
                .head_hash,
            base_h
        );

        let mut ev_tag = base_ev.clone();
        ev_tag.tag = "RED".to_owned();
        let mut seg_tag = base_seg.clone();
        seg_tag.tag = "RED".to_owned();
        assert_ne!(
            build_journal("a", &[ev_tag], &[seg_tag], &[])
                .expect("tag")
                .head_hash,
            base_h
        );

        let fk = vec![EventFkRow {
            n: 1,
            parent_key: "p".to_owned(),
        }];
        assert_ne!(
            build_journal(
                "a",
                std::slice::from_ref(&base_ev),
                std::slice::from_ref(&base_seg),
                &fk
            )
            .expect("fk")
            .head_hash,
            base_h
        );

        assert!(is_valid_hex64(&base_h));
        assert!(!is_valid_hex64(&base_h.to_uppercase()));
        assert!(!is_valid_hex64(&base_h[..63]));
        assert!(ct_eq_hex64(&base_h, &base_h));
        let mut flipped = base_h.clone().into_bytes();
        flipped[63] = if flipped[63] == b'0' { b'1' } else { b'0' };
        let flipped_s = String::from_utf8(flipped).expect("ascii");
        assert!(!ct_eq_hex64(&base_h, &flipped_s));
        assert!(!ct_eq_hex64(&base_h, "short"));
    }
}
