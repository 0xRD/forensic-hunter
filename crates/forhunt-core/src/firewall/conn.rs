//! Who opened each connection of a Cisco ASA log.
//!
//! `Built` lines say `outbound`; the `Teardown` line, which has the byte
//! count, names the two ends in the same order but not the direction. Lines
//! are parsed by units, in parallel, so the openings are indexed in one pass
//! over the file, the first time a closing line is met.

use std::hash::{BuildHasher, RandomState};

use forhunt_netlog::Conn;

use super::{MAX_LINE, UNIT_BYTES, clean};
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
                if let Some(r) = forhunt_netlog::parse(&line)
                    && let Some(Conn::Built(id, outbound)) = r.conn
                {
                    let host = r.get(forhunt_netlog::F::Computer);
                    let k = o.key(host, id);
                    o.list.push((k, at + start as u64, outbound));
                }
            }
            at += whole as u64;
        }
        o.list.sort_unstable();
        o
    }

    fn key(&self, host: &str, id: u64) -> u64 {
        self.hash.hash_one((host, id))
    }

    /// Direction of the last opening of connection `id` before `offset`.
    pub(super) fn outbound(&self, host: &str, id: u64, offset: u64) -> Option<bool> {
        let k = self.key(host, id);
        let i = self.list.partition_point(|e| (e.0, e.1) < (k, offset));
        let e = self.list[..i].last()?;
        (e.0 == k).then_some(e.2)
    }
}
