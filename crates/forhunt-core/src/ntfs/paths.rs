//! Full paths of directories, resolved once per `$MFT` so that every record
//! (and every `$J` entry) gets its path with a table lookup.
//!
//! Built by a parallel pre-pass that keeps only directory records and the
//! extension records of large files (a small fraction of the table).
//! A parent whose sequence number does not match the reference (the entry
//! was reused) gives an orphan marker instead of a wrong path.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rayon::prelude::*;

use super::record::{self, FLAG_DIRECTORY, FLAG_IN_USE, FileName, FileRecord, Parsed, Times};
use crate::io::Data;

const ROOT: u64 = 5;
/// Records read per pre-pass task.
const BLOCK: usize = 1 << 20;

struct RawDir {
    entry: u64,
    seq: u16,
    in_use: bool,
    parent: u64,
    parent_seq: u16,
    name: Vec<u8>,
}

struct Dir {
    entry: u64,
    seq: u16,
    in_use: bool,
    parent: u64,
    parent_seq: u16,
    /// Index + 1 of the parent in `dirs`, 0 when it is not known.
    up: u32,
    name: (u32, u32),
}

/// A name kept from an extension record, UTF-16LE.
struct OwnedName {
    rank: u8,
    parent: u64,
    times: Times,
    name: Vec<u8>,
}

/// Attributes of a file held in extension records: a file with many
/// fragments, names or streams does not fit in its base record.
#[derive(Default)]
pub(crate) struct Extension {
    /// Sequence number of the base record they belong to.
    seq: u16,
    names: Vec<OwnedName>,
    size: Option<u64>,
    ads: Vec<Vec<u8>>,
    zone: Option<Vec<u8>>,
}

impl Extension {
    fn of(seq: u16, r: &FileRecord<'_>) -> Extension {
        Extension {
            seq,
            names: r
                .name
                .iter()
                .chain(&r.links)
                .map(|n| OwnedName {
                    rank: n.rank,
                    parent: n.parent,
                    times: n.times,
                    name: n.name.to_vec(),
                })
                .collect(),
            size: r.size,
            ads: r.ads.iter().map(|a| a.to_vec()).collect(),
            zone: r.zone.map(<[u8]>::to_vec),
        }
    }

    fn is_empty(&self) -> bool {
        self.names.is_empty() && self.size.is_none() && self.ads.is_empty()
    }

    /// Adds these attributes to the base record.
    fn complete<'a>(&'a self, r: &mut FileRecord<'a>) {
        for n in &self.names {
            r.add_name(FileName {
                rank: n.rank,
                parent: n.parent,
                times: n.times,
                name: &n.name,
            });
        }
        r.size = r.size.or(self.size);
        r.ads.extend(self.ads.iter().map(Vec::as_slice));
        r.zone = r.zone.or(self.zone.as_deref());
    }
}

/// What one block of the table holds for the pre-pass.
#[derive(Default)]
struct Found {
    dirs: Vec<RawDir>,
    /// Directories whose name is in an extension record.
    unnamed: Vec<RawDir>,
    ext: Vec<(u64, Extension)>,
    unread: bool,
}

pub(crate) struct DirTable {
    /// Entry number -> index + 1 into `dirs` (0: not a directory).
    slot: Vec<u32>,
    dirs: Vec<Dir>,
    names: Vec<u8>,
    ext: HashMap<u64, Vec<Extension>>,
    /// Blocks that could not be read: names in them are missing.
    pub(crate) unread: usize,
}

impl RawDir {
    fn set_name(&mut self, parent: u64, name: &[u8]) {
        (self.parent, self.parent_seq) = record::split_ref(parent);
        self.name.clear();
        record::push_utf16(&mut self.name, name);
    }
}

impl DirTable {
    pub(crate) fn build(data: &Data, rec_size: usize) -> DirTable {
        let len = data.len() as usize;
        let per_block = (BLOCK / rec_size).max(1);
        let blocks = len.div_ceil(per_block * rec_size);
        let found: Vec<Found> = (0..blocks)
            .into_par_iter()
            .map(|b| {
                let mut out = Found::default();
                let off = (b * per_block * rec_size) as u64;
                let Ok(bytes) = data.read(off, per_block * rec_size) else {
                    out.unread = true;
                    return out;
                };
                let mut rec = vec![0u8; rec_size];
                for (i, chunk) in bytes.chunks_exact(rec_size).enumerate() {
                    // Cheap filter before any work: directories and extension
                    // records.
                    let dir = record::u16_at(chunk, 0x16).is_some_and(|f| f & FLAG_DIRECTORY != 0);
                    let base = record::u64_at(chunk, 0x20).unwrap_or(0);
                    if !dir && base == 0 {
                        continue;
                    }
                    rec.copy_from_slice(chunk);
                    if record::fixup(&mut rec).is_err() {
                        continue;
                    }
                    let Parsed::Ok(r) = record::parse(&rec) else {
                        continue;
                    };
                    if r.base != 0 {
                        let (entry, seq) = record::split_ref(r.base);
                        let e = Extension::of(seq, &r);
                        if !e.is_empty() {
                            out.ext.push((entry, e));
                        }
                        continue;
                    }
                    let mut d = RawDir {
                        entry: (b * per_block + i) as u64,
                        seq: r.seq,
                        in_use: r.flags & FLAG_IN_USE != 0,
                        parent: 0,
                        parent_seq: 0,
                        name: Vec::new(),
                    };
                    // An 8.3 alias alone: the real name is elsewhere.
                    match &r.name {
                        Some(n) => {
                            d.set_name(n.parent, n.name);
                            if n.rank > 1 {
                                out.dirs.push(d);
                            } else {
                                out.unnamed.push(d);
                            }
                        }
                        None => out.unnamed.push(d),
                    }
                }
                out
            })
            .collect();
        let mut raw = Vec::new();
        let mut unnamed = Vec::new();
        let mut ext: HashMap<u64, Vec<Extension>> = HashMap::new();
        let mut unread = 0;
        for f in found {
            raw.extend(f.dirs);
            unnamed.extend(f.unnamed);
            unread += usize::from(f.unread);
            for (entry, e) in f.ext {
                ext.entry(entry).or_default().push(e);
            }
        }
        for mut d in unnamed {
            let names = ext
                .get(&d.entry)
                .into_iter()
                .flatten()
                .filter(|e| e.seq == d.seq)
                .flat_map(|e| &e.names);
            // The first of the best rank, like `FileRecord::add_name`.
            if let Some(n) = names.reduce(|a, b| if b.rank > a.rank { b } else { a }) {
                d.set_name(n.parent, &n.name);
            }
            if !d.name.is_empty() {
                raw.push(d);
            }
        }
        DirTable {
            ext,
            unread,
            ..Self::resolve(raw)
        }
    }

    fn resolve(raw: Vec<RawDir>) -> DirTable {
        let max = raw.iter().map(|d| d.entry).max().unwrap_or(0) as usize;
        let mut slot = vec![0u32; max + 1];
        let mut names = Vec::new();
        let mut dirs = Vec::with_capacity(raw.len());
        for (i, d) in raw.into_iter().enumerate() {
            slot[d.entry as usize] = i as u32 + 1;
            let at = names.len() as u32;
            names.extend_from_slice(&d.name);
            dirs.push(Dir {
                entry: d.entry,
                seq: d.seq,
                in_use: d.in_use,
                parent: d.parent,
                parent_seq: d.parent_seq,
                up: 0,
                name: (at, d.name.len() as u32),
            });
        }
        let mut t = DirTable {
            slot,
            dirs,
            names,
            ext: HashMap::new(),
            unread: 0,
        };
        for i in 0..t.dirs.len() {
            let d = &t.dirs[i];
            if d.entry != ROOT {
                t.dirs[i].up = t.lookup(d.parent, d.parent_seq).map_or(0, |p| p as u32 + 1);
            }
        }
        // Cut the loops only damage can make: 0 unseen, else the walk that
        // came by; a walk that meets itself has closed one.
        let mut walk = vec![0u32; t.dirs.len()];
        for start in 0..t.dirs.len() {
            let mut i = start;
            while walk[i] == 0 {
                walk[i] = start as u32 + 1;
                match t.dirs[i].up {
                    0 => break,
                    up if walk[up as usize - 1] == start as u32 + 1 => {
                        t.dirs[i].up = 0;
                        break;
                    }
                    up => i = up as usize - 1,
                }
            }
        }
        t
    }

    /// Adds the attributes that `r`, the base record `entry`, keeps in
    /// extension records.
    pub(crate) fn complete<'a>(&'a self, entry: u64, r: &mut FileRecord<'a>) {
        for e in self.ext.get(&entry).into_iter().flatten() {
            if e.seq == r.seq {
                e.complete(r);
            }
        }
    }

    /// Index of the directory a reference points to. A deleted directory
    /// had its sequence number bumped, so `seq - 1` also matches it.
    fn lookup(&self, entry: u64, seq: u16) -> Option<usize> {
        let i = *self.slot.get(entry as usize)? as usize;
        let d = self.dirs.get(i.checked_sub(1)?)?;
        (d.seq == seq || (!d.in_use && d.seq == seq.wrapping_add(1))).then_some(i - 1)
    }

    /// Appends the path of `dirs[i]`: names are written from the last one up,
    /// so that nothing is stored per directory but its own name.
    fn push_path(&self, out: &mut Vec<u8>, mut i: usize) {
        let mut len = 0;
        let mut top = i;
        loop {
            let d = &self.dirs[top];
            if d.entry == ROOT {
                break;
            }
            len += 1 + d.name.1 as usize;
            if d.up == 0 {
                break;
            }
            top = d.up as usize - 1;
        }
        let t = &self.dirs[top];
        if t.entry == ROOT {
            out.push(b'.');
        } else {
            out.extend_from_slice(&orphan(t.parent, t.parent_seq));
        }
        let mut end = out.len() + len;
        out.resize(end, 0);
        while self.dirs[i].entry != ROOT {
            let d = &self.dirs[i];
            let (s, l) = (d.name.0 as usize, d.name.1 as usize);
            end -= l;
            out[end..end + l].copy_from_slice(&self.names[s..s + l]);
            end -= 1;
            out[end] = b'\\';
            if d.up == 0 {
                break;
            }
            i = d.up as usize - 1;
        }
    }

    /// Appends the full path of a parent directory, or an orphan marker.
    pub(crate) fn push_parent(&self, out: &mut Vec<u8>, entry: u64, seq: u16) {
        match self.lookup(entry, seq) {
            Some(i) => self.push_path(out, i),
            None => out.extend_from_slice(&orphan(entry, seq)),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.dirs.len()
    }
}

fn orphan(entry: u64, seq: u16) -> Vec<u8> {
    format!(".\\[orphan 0x{entry:x}-{seq}]").into_bytes()
}

type Cache = Vec<(PathBuf, u64, Arc<DirTable>)>;
static CACHE: Mutex<Cache> = Mutex::new(Vec::new());

/// The table for an `$MFT` file, built once per run even when both the
/// `$MFT` and its `$J` are inputs.
pub(crate) fn cached(path: &Path, data: &Data, rec_size: usize) -> Arc<DirTable> {
    let canon = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let len = data.len();
    let hit = |c: &Cache| {
        c.iter()
            .find(|(p, l, _)| *p == canon && *l == len)
            .map(|(_, _, t)| t.clone())
    };
    if let Some(t) = hit(&CACHE.lock().unwrap_or_else(|e| e.into_inner())) {
        return t;
    }
    let t = Arc::new(DirTable::build(data, rec_size));
    let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(t) = hit(&c) {
        return t;
    }
    c.push((canon, len, t.clone()));
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(entry: u64, seq: u16, parent: u64, parent_seq: u16, name: &str) -> RawDir {
        RawDir {
            entry,
            seq,
            in_use: true,
            parent,
            parent_seq,
            name: name.as_bytes().to_vec(),
        }
    }

    #[test]
    fn resolves_paths_orphans_and_cycles() {
        let t = DirTable::resolve(vec![
            d(5, 5, 5, 5, "."),
            d(40, 1, 41, 1, "System32"),
            d(41, 1, 5, 5, "Windows"),
            d(50, 2, 41, 9, "Stale"),
            d(60, 1, 61, 1, "A"),
            d(61, 1, 60, 1, "B"),
        ]);
        let p = |e, s| {
            let mut o = Vec::new();
            t.push_parent(&mut o, e, s);
            String::from_utf8(o).unwrap()
        };
        assert_eq!(p(5, 5), ".");
        assert_eq!(p(40, 1), ".\\Windows\\System32");
        assert_eq!(p(50, 2), ".\\[orphan 0x29-9]\\Stale");
        assert_eq!(p(41, 2), ".\\[orphan 0x29-2]");
        assert!(p(60, 1).contains("[orphan"));
        // Deeper than any limit on the walk, without storing each path.
        let mut deep = vec![d(5, 5, 5, 5, ".")];
        deep.extend((0..40_000).map(|i| {
            let (up, seq) = if i == 0 { (5, 5) } else { (99 + i, 1) };
            d(100 + i, 1, up, seq, "a")
        }));
        let t = DirTable::resolve(deep);
        let mut o = Vec::new();
        t.push_parent(&mut o, 40_099, 1);
        assert_eq!(o.len(), 1 + 2 * 40_000);
        assert!(o.starts_with(b".\\a\\a"));
    }
}
