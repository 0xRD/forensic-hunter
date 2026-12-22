//! Who opened each connection of a Cisco ASA log.
//!
//! `Built` lines say `outbound`; the `Teardown` line, which has the byte
//! count, names the two ends in the same order but not the direction. Lines
//! are parsed by units, in parallel, so the openings are indexed in one pass
//! over the file, the first time a closing line is met.

use std::hash::{BuildHasher, RandomState};

use forhunt_netlog::{Conn, F, Record};

use super::{MAX_LINE, UNIT_BYTES, clean, read_line};
use crate::io::Data;

/// `(device and connection, offset of the opening, outbound)`, sorted.
pub(super) struct Openings {
    list: Vec<(u64, u64, bool)>,
    hash: RandomState,
}

impl Openings {
    pub(super) fn read(data: &Data) -> Openings {
        let mut o = Openings {
            list: Vec::new(),
            hash: RandomState::new(),
        };
        let mut buf = Vec::new();
        let mut at = 0u64;
        while at < data.len() {
            let Ok(raw) = data.read_into(at, UNIT_BYTES + MAX_LINE, &mut buf) else {
                break;
            };
            // Whole lines only; the rest is read again with the next block.
            let whole = match memchr::memrchr(b'\n', raw) {
                Some(p) if at + (raw.len() as u64) < data.len() => p + 1,
                _ => raw.len(),
            };
            let mut from = 0;
            for hit in memchr::memmem::find_iter(&raw[..whole], b": Built ") {
                if hit < from {
                    continue;
                }
                let start = memchr::memrchr(b'\n', &raw[..hit]).map_or(0, |p| p + 1);
                let end = memchr::memchr(b'\n', &raw[hit..whole]).map_or(whole, |p| hit + p);
                from = end;
                let line = clean(&raw[start..end]);
                if let Some(r) = read_line(&line)
                    && let Some(Conn::Built(id, outbound)) = r.conn
                {
                    let k = o.key(&r, id);
                    o.list.push((k, at + start as u64, outbound));
                }
            }
            at += whole as u64;
        }
        o.list.sort_unstable();
        o
    }

    /// Numbers start again when a device does, and a file can mix devices
    /// without their names: the two ends are part of the key, in any order.
    fn key(&self, r: &Record, id: u64) -> u64 {
        let mut ends = [
            (r.get(F::SrcIp), r.get(F::SrcPort)),
            (r.get(F::DstIp), r.get(F::DstPort)),
        ];
        ends.sort_unstable();
        self.hash.hash_one((r.get(F::Computer), id, ends))
    }

    /// Direction of the last opening of connection `id` before `offset`.
    pub(super) fn outbound(&self, r: &Record, id: u64, offset: u64) -> Option<bool> {
        let k = self.key(r, id);
        let i = self.list.partition_point(|e| (e.0, e.1) < (k, offset));
        let e = self.list[..i].last()?;
        (e.0 == k).then_some(e.2)
    }
}
