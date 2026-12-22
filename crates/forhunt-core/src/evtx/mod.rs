//! EVTX artifact: memory-maps the file and exposes each 64 KiB chunk as an
//! independent parse unit.

pub mod decode;
mod fast;

thread_local! {
    static PLANS: std::cell::RefCell<fast::PlanCache> = Default::default();
    /// Reused read buffer: allocated and zeroed once per thread.
    static CHUNK_BUF: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
}

use std::borrow::Cow;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context;
use evtx::{EvtxChunkData, EvtxChunkHeader, ParserSettings};

use crate::artifact::{Artifact, ParseOptions, Sink, Source, UnitReport};
use crate::event::EventView;
use crate::id::{EventRef, FileKey};
use crate::io::Data;
use crate::time::Ts;

pub const FILE_HEADER_SIZE: usize = 4096;
pub const CHUNK_SIZE: usize = 65536;
const MAGIC: &[u8; 8] = b"ElfFile\0";
const CHUNK_MAGIC: &[u8; 8] = b"ElfChnk\0";

pub struct EvtxArtifact;

impl Artifact for EvtxArtifact {
    fn name(&self) -> &'static str {
        "evtx"
    }
    fn sniff(&self, head: &[u8]) -> bool {
        head.starts_with(MAGIC)
            || head
                .get(FILE_HEADER_SIZE..)
                .is_some_and(|c| c.starts_with(CHUNK_MAGIC))
    }
    fn matches_name(&self, path: &Path) -> bool {
        path.extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("evtx"))
    }
    fn maybe_name(&self, path: &Path) -> bool {
        crate::artifact::name_has(path, &["evtx"])
    }
    fn open(&self, path: &Path, opts: &ParseOptions) -> anyhow::Result<Arc<dyn Source>> {
        Ok(Arc::new(EvtxSource::open(path, opts)?))
    }
}

pub struct EvtxSource {
    path: PathBuf,
    key: FileKey,
    data: Data,
    units: usize,
    settings: Arc<ParserSettings>,
    validate: bool,
    slow: bool,
    warnings: Vec<String>,
}

impl EvtxSource {
    pub fn open(path: &Path, opts: &ParseOptions) -> anyhow::Result<EvtxSource> {
        let file =
            std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        // Opened read-only: evidence is never written.
        let len = file.metadata()?.len();
        Self::from_data(path.to_path_buf(), Data::File { file, len }, opts)
    }

    pub fn from_bytes(
        path: PathBuf,
        bytes: Vec<u8>,
        opts: &ParseOptions,
    ) -> anyhow::Result<EvtxSource> {
        Self::from_data(path, Data::Owned(bytes), opts)
    }

    fn from_data(path: PathBuf, data: Data, opts: &ParseOptions) -> anyhow::Result<EvtxSource> {
        let len = data.len();
        let mut warnings = Vec::new();
        if len < FILE_HEADER_SIZE as u64 {
            anyhow::bail!(
                "{}: too small to be an EVTX file ({len} bytes)",
                path.display()
            );
        }
        let sample = FILE_HEADER_SIZE + CHUNK_SIZE;
        let (head_r, tail_r) = FileKey::sample_ranges(len, sample);
        let head = data.read(head_r.0, (head_r.1 - head_r.0) as usize)?;
        let bytes: &[u8] = &head;
        // A "dirty" header flag is normal for a log copied from a live system,
        // so it is not reported.
        match evtx::EvtxFileHeader::from_bytes(bytes) {
            Ok(_) => {}
            Err(e) => {
                if !bytes.starts_with(MAGIC) && !bytes[FILE_HEADER_SIZE..].starts_with(CHUNK_MAGIC)
                {
                    anyhow::bail!("{}: not an EVTX file ({e})", path.display());
                }
                warnings.push(format!("invalid file header, scanning chunks anyway: {e}"));
            }
        }
        let body = (len - FILE_HEADER_SIZE as u64) as usize;
        let mut units = body / CHUNK_SIZE;
        let tail = body % CHUNK_SIZE;
        if tail > 0 {
            warnings.push(format!("file truncated: last chunk has {tail} of {CHUNK_SIZE} bytes, recovering what parses"));
            units += 1;
        }
        let tail = match tail_r {
            Some((a, b)) => Some(data.read(a, (b - a) as usize)?),
            None => None,
        };
        let key = opts
            .key
            .unwrap_or_else(|| FileKey::from_samples(len, bytes, tail.as_deref()));
        drop(tail);
        drop(head);
        let settings = ParserSettings::new()
            .validate_checksums(opts.validate_checksums)
            .num_threads(1);
        Ok(EvtxSource {
            path,
            key,
            data,
            units,
            settings: Arc::new(settings),
            validate: opts.validate_checksums,
            slow: opts.slow_decoder,
            warnings,
        })
    }

    fn chunk_bytes(&self, unit: usize) -> std::io::Result<Cow<'_, [u8]>> {
        self.data
            .read((FILE_HEADER_SIZE + unit * CHUNK_SIZE) as u64, CHUNK_SIZE)
    }

    fn parse_chunk(&self, unit: usize, sink: &mut dyn Sink, rep: &mut UnitReport) {
        let mut buf = CHUNK_BUF.take();
        let off = (FILE_HEADER_SIZE + unit * CHUNK_SIZE) as u64;
        match self.data.read_into(off, CHUNK_SIZE, &mut buf) {
            Ok(raw) => self.parse_raw(unit, raw, sink, rep),
            Err(e) => {
                rep.bad_unit = true;
                rep.note(|| format!("chunk {unit}: read error: {e}"));
            }
        }
        CHUNK_BUF.set(buf);
    }

    fn parse_raw(&self, unit: usize, raw: &[u8], sink: &mut dyn Sink, rep: &mut UnitReport) {
        if raw.iter().all(|&b| b == 0) {
            return; // preallocated, never written
        }
        let partial = raw.len() < CHUNK_SIZE;
        // A truncated chunk ends in the middle of a record: the loop below
        // reads it up to the cut.
        let layout = if partial || !raw.starts_with(CHUNK_MAGIC) {
            Layout::default()
        } else {
            Layout::of(raw)
        };
        for g in &layout.gaps {
            rep.bad_records += g.lost;
            rep.note(|| {
                format!(
                    "chunk {unit}: damaged record header at offset {}, about {} record(s) lost",
                    g.start, g.lost
                )
            });
        }
        if !self.slow && !partial {
            let checked = !self.validate
                || EvtxChunkData::new(raw.to_vec(), true).is_ok_and(|c| c.validate_checksum());
            if checked {
                let done = PLANS.with(|c| {
                    let mut cache = c.borrow_mut();
                    fast::decode_chunk(raw, &layout, self.key, &mut cache, sink, &mut rep.records)
                });
                if done {
                    rep.fast = true;
                    return;
                }
            }
        }
        let mut buf = Vec::with_capacity(CHUNK_SIZE);
        buf.extend_from_slice(raw);
        buf.resize(CHUNK_SIZE, 0);
        // A truncated chunk can never pass its checksum, but the records
        // before the cut are intact.
        let mut validate = self.validate && !partial;
        if layout.repair(&mut buf) {
            // Like a cut cycle below: the edited copy fails its checksum.
            if validate
                && !EvtxChunkData::new(raw.to_vec(), true).is_ok_and(|c| c.validate_checksum())
            {
                rep.bad_unit = true;
                rep.note(|| format!("chunk {unit}: checksum mismatch"));
                return;
            }
            validate = false;
        }
        if break_string_cycles(&mut buf) {
            // The edited copy no longer matches its checksum: check the original.
            if validate
                && !EvtxChunkData::new(raw.to_vec(), true).is_ok_and(|c| c.validate_checksum())
            {
                rep.bad_unit = true;
                rep.note(|| format!("chunk {unit}: checksum mismatch"));
                return;
            }
            validate = false;
            rep.bad_unit = true;
            rep.note(|| format!("chunk {unit}: cyclic string table, cycle cut"));
        }
        let mut chunk = match EvtxChunkData::new(buf, validate) {
            Ok(c) => c,
            Err(e) => {
                rep.bad_unit = true;
                rep.note(|| format!("chunk {unit}: {e}"));
                return;
            }
        };
        // A damaged string table makes the whole chunk unparseable, but names
        // can still be resolved by offset: retry with the table index cleared.
        if chunk.parse(Arc::clone(&self.settings)).is_err() {
            let mut retry = Vec::with_capacity(CHUNK_SIZE);
            retry.extend_from_slice(raw);
            retry.resize(CHUNK_SIZE, 0);
            layout.repair(&mut retry);
            break_string_cycles(&mut retry);
            retry[128..384].fill(0);
            if let Ok(mut c) = EvtxChunkData::new(retry, false)
                && c.parse(Arc::clone(&self.settings)).is_ok()
            {
                rep.bad_unit = true;
                rep.note(|| {
                    format!("chunk {unit}: damaged string table, recovered records by offset")
                });
                chunk = c;
            }
        }
        let mut parsed = match chunk.parse(Arc::clone(&self.settings)) {
            Ok(p) => p,
            Err(e) => {
                rep.bad_unit = true;
                rep.note(|| format!("chunk {unit}: {e}"));
                return;
            }
        };
        let mut spare: Vec<crate::event::Field<'static>> = Vec::new();
        for rec in parsed.iter() {
            let rec = match rec {
                Ok(r) => r,
                // The filler of a gap, already counted.
                Err(evtx::err::EvtxError::FailedToParseRecord { record_id, .. })
                    if record_id == FILLER_ID =>
                {
                    continue;
                }
                Err(e) => {
                    rep.bad_records += 1;
                    rep.note(|| format!("chunk {unit}: {e}"));
                    if partial {
                        break;
                    }
                    continue;
                }
            };
            let record_id = rec.event_record_id;
            if record_id == FILLER_ID {
                continue;
            }
            // In a truncated chunk, anything reaching past the real data was
            // decoded from the zero padding.
            if partial && rec.binxml_offset as usize + rec.binxml_size as usize + 4 > raw.len() {
                rep.bad_records += 1;
                rep.note(|| format!("chunk {unit}: record {record_id} cut by truncation"));
                break;
            }
            // No time pre-check here: the header time is the write time,
            // TimeCreated is only known once rendered (D-008).
            let header_ts = Ts::from_jiff(rec.timestamp);
            let json = match rec.into_json_bytes() {
                Ok(j) => j.data,
                Err(e) => {
                    rep.bad_records += 1;
                    rep.note(|| format!("chunk {unit} record {record_id}: {e}"));
                    continue;
                }
            };
            // Reuse the field vector's allocation across records. The
            // borrow of `json` ends with this iteration, so the vector is
            // emptied and re-lifetimed before the next one.
            let mut view = EventView {
                fields: recycle(std::mem::take(&mut spare)),
                ..EventView::default()
            };
            view.id = EventRef {
                file: self.key,
                record: record_id,
            };
            view.ts = header_ts;
            match decode::decode(&json, &mut view) {
                Ok(()) => {
                    rep.records += 1;
                    sink.event(&view);
                }
                Err(e) => {
                    rep.bad_records += 1;
                    rep.note(|| format!("chunk {unit} record {record_id}: undecodable JSON: {e}"));
                }
            }
            spare = recycle(view.fields);
        }
    }
}

/// Empties a vector and gives it a new element lifetime. The in-place
/// `collect` specialisation keeps the allocation (same layout), so the field
/// buffer is allocated once per chunk instead of once per record.
fn recycle<'b>(mut v: Vec<crate::event::Field<'_>>) -> Vec<crate::event::Field<'b>> {
    v.clear();
    v.into_iter().map(|_| unreachable!()).collect()
}

impl Source for EvtxSource {
    fn key(&self) -> FileKey {
        self.key
    }
    fn path(&self) -> &Path {
        &self.path
    }
    fn units(&self) -> usize {
        self.units
    }
    fn byte_len(&self) -> u64 {
        self.data.len()
    }
    fn open_warnings(&self) -> &[String] {
        &self.warnings
    }
    fn unit_record_range(&self, unit: usize) -> Option<(u64, u64)> {
        let raw = self.chunk_bytes(unit).ok()?;
        if raw.len() < 512 || !raw.starts_with(CHUNK_MAGIC) {
            return None;
        }
        let h = EvtxChunkHeader::from_bytes(&raw[..512]).ok()?;
        // The header of a log copied live can be older than its records.
        let last = Layout::of(&raw).last_id.unwrap_or(0);
        Some((h.first_event_record_id, h.last_event_record_id.max(last)))
    }
    fn raw_record(&self, unit: usize, record: u64) -> Option<anyhow::Result<String>> {
        let raw = match self.chunk_bytes(unit) {
            Ok(r) => r,
            Err(e) => return Some(Err(e.into())),
        };
        let mut buf = raw.to_vec();
        buf.resize(CHUNK_SIZE, 0);
        if buf.starts_with(CHUNK_MAGIC) {
            Layout::of(&buf).repair(&mut buf);
        }
        break_string_cycles(&mut buf);
        let res = catch_unwind(AssertUnwindSafe(|| -> Option<anyhow::Result<String>> {
            let mut chunk = EvtxChunkData::new(buf, false).ok()?;
            let mut parsed = chunk.parse(Arc::clone(&self.settings)).ok()?;
            for rec in parsed.iter().flatten() {
                if rec.event_record_id == record {
                    return Some(rec.into_xml().map(|r| r.data).map_err(anyhow::Error::from));
                }
            }
            None
        }));
        res.unwrap_or_else(|_| Some(Err(anyhow::anyhow!("decoder panicked on chunk {unit}"))))
    }

    fn parse_unit(&self, unit: usize, sink: &mut dyn Sink) -> UnitReport {
        let mut rep = UnitReport::default();
        let res = catch_unwind(AssertUnwindSafe(|| self.parse_chunk(unit, sink, &mut rep)));
        if let Err(p) = res {
            let msg = p
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| p.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".into());
            rep.bad_unit = true;
            rep.note(|| format!("chunk {unit}: decoder panicked: {msg}"));
        }
        rep
    }
}

const RECORD_MAGIC: &[u8] = &[0x2a, 0x2a, 0, 0];
const CHUNK_HEADER: usize = 512;
/// Record header, plus the copy of the size that ends a record.
const MIN_RECORD: usize = 28;
/// Record id of the filler [`Layout::repair`] lays over a gap.
const FILLER_ID: u64 = u64::MAX;

/// 9999-12-31.
const MAX_FILETIME: u64 = 2_650_467_743_999_999_999;

/// Bytes of a chunk where no record starts although the chunk goes on.
#[derive(Debug, PartialEq)]
struct Gap {
    start: usize,
    end: usize,
    /// Records lost, from the ids around the gap (at least 1).
    lost: u64,
}

/// Where the records of a chunk are, from their headers. A damaged header
/// hides every record after it, and the free space offset of a log copied
/// live can be older than its last records: neither may lose events silently.
#[derive(Debug, Default)]
pub(crate) struct Layout {
    gaps: Vec<Gap>,
    /// End of the last record, when it is not where the header says.
    end: Option<usize>,
    last_id: Option<u64>,
    /// Records whose write time is no date.
    undated: Vec<usize>,
}

impl Layout {
    fn of(b: &[u8]) -> Layout {
        let u32_at = |i: usize| Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?));
        let u64_at = |i: usize| Some(u64::from_le_bytes(b.get(i..i + 8)?.try_into().ok()?));
        // Size and id of the record at `i`; `strict` also wants the size
        // repeated at the end of the record.
        let record = |i: usize, limit: usize, strict: bool| -> Option<(usize, u64)> {
            if b.get(i..i + 4)? != RECORD_MAGIC {
                return None;
            }
            let size = u32_at(i + 4)? as usize;
            let next = i.checked_add(size)?;
            if size < MIN_RECORD || next > limit {
                return None;
            }
            let copied = u32_at(next - 4)? as usize == size;
            let chained = next == limit || b.get(next..next + 4) == Some(RECORD_MAGIC);
            (copied || (chained && !strict)).then_some((size, u64_at(i + 8)?))
        };
        let mut out = Layout::default();
        let free = u32_at(48).unwrap_or(0) as usize;
        let header_last = u64_at(32).unwrap_or(0);
        let limit = free.clamp(CHUNK_HEADER, b.len().max(CHUNK_HEADER));
        let mut at = CHUNK_HEADER;
        while at < limit {
            if let Some((size, id)) = record(at, limit, false) {
                out.last_id = Some(id);
                if u64_at(at + 16).is_some_and(|t| t > MAX_FILETIME) {
                    out.undated.push(at);
                }
                at += size;
                continue;
            }
            let rest = &b[at..limit];
            if rest.iter().all(|&x| x == 0) && out.last_id == Some(header_last) {
                // Unused space: only the free space offset is wrong.
                out.end = Some(at);
                break;
            }
            let next =
                (at + MIN_RECORD..limit).find_map(|i| record(i, limit, true).map(|r| (i, r.1)));
            let before = out.last_id;
            // Ids can jump in an exported log: believe only what fits.
            let room = |end: usize| ((end - at) / MIN_RECORD).max(1) as u64;
            let lost = |upto: Option<u64>, end: usize| {
                before
                    .and_then(|p| upto?.checked_sub(p))
                    .filter(|n| (1..=room(end)).contains(n))
                    .unwrap_or(1)
            };
            match next {
                Some((i, id)) => {
                    out.gaps.push(Gap {
                        start: at,
                        end: i,
                        lost: lost(id.checked_sub(1), i),
                    });
                    at = i;
                }
                None => {
                    out.gaps.push(Gap {
                        start: at,
                        end: limit,
                        lost: lost(Some(header_last), limit),
                    });
                    out.end = Some(at);
                    return out;
                }
            }
        }
        if out.end.is_some() {
            return out;
        }
        // Records written after the header was: they follow without a hole.
        // Older records of a reused chunk do not continue the numbering.
        let mut end = at;
        while let Some((size, id)) = record(end, b.len(), true) {
            let follows = match out.last_id {
                Some(last) => last.checked_add(1) == Some(id),
                None => u64_at(24) == Some(id),
            };
            if !follows {
                break;
            }
            out.last_id = Some(id);
            end += size;
        }
        if end != at {
            out.end = Some(end);
        }
        out
    }

    /// End of the records, given what the header says.
    fn end(&self, free: usize) -> usize {
        self.end.unwrap_or(free)
    }

    /// End of the gap starting at `at`.
    fn skip(&self, at: usize) -> Option<usize> {
        self.gaps.iter().find(|g| g.start == at).map(|g| g.end)
    }

    /// Edits a copy of the chunk so that the `evtx` crate, which stops at the
    /// first bad header, reads the records around the gaps.
    fn repair(&self, buf: &mut [u8]) -> bool {
        if let Some(end) = self.end {
            buf[48..52].copy_from_slice(&(end as u32).to_le_bytes());
        }
        // The crate also stops at the record the header calls the last one,
        // and at a write time that is no date (TimeCreated is read later).
        let stale = self
            .last_id
            .map(u64::to_le_bytes)
            .filter(|id| buf[32..40] != *id);
        if let Some(id) = stale {
            buf[32..40].copy_from_slice(&id);
        }
        for at in &self.undated {
            buf[at + 16..at + 24].fill(0);
        }
        for g in self.gaps.iter().filter(|g| Some(g.start) != self.end) {
            let h = &mut buf[g.start..g.start + MIN_RECORD];
            h[..4].copy_from_slice(RECORD_MAGIC);
            h[4..8].copy_from_slice(&((g.end - g.start) as u32).to_le_bytes());
            h[8..16].copy_from_slice(&FILLER_ID.to_le_bytes());
            h[16..].fill(0);
        }
        self.end.is_some() || stale.is_some() || !(self.gaps.is_empty() && self.undated.is_empty())
    }
}

/// Cuts cycles in the chunk's string table chains (64 bucket heads at
/// 128..384, each entry starting with the u32 offset of the next one).
/// `evtx` follows these chains until a 0 or self-link, so a longer cycle in
/// a corrupt chunk would make it loop forever. Returns true if `buf` changed.
fn break_string_cycles(buf: &mut [u8]) -> bool {
    let u32_at = |b: &[u8], i: usize| -> Option<u32> {
        Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?))
    };
    let mut seen = vec![0u64; CHUNK_SIZE / 64];
    let mut marked: Vec<usize> = Vec::new();
    let mut changed = false;
    for head in 0..64 {
        let Some(mut pos) = u32_at(buf, 128 + head * 4).map(|o| o as usize) else {
            break;
        };
        let mut prev: Option<usize> = None;
        while pos != 0 && pos < buf.len() {
            if seen[pos / 64] & (1 << (pos % 64)) != 0 {
                // Revisited: drop the link that closed the loop (or the head).
                let at = prev.unwrap_or(128 + head * 4);
                buf[at..at + 4].fill(0);
                changed = true;
                break;
            }
            seen[pos / 64] |= 1 << (pos % 64);
            marked.push(pos);
            let Some(next) = u32_at(buf, pos).map(|o| o as usize) else {
                break;
            };
            if next == pos {
                break;
            }
            prev = Some(pos);
            pos = next;
        }
        for p in marked.drain(..) {
            seen[p / 64] &= !(1 << (p % 64));
        }
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Vec<u8> {
        std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/synthetic/System.evtx"
        ))
        .unwrap()
    }

    /// (offset in the file, size, id) of the records of the first chunk.
    fn records(d: &[u8]) -> Vec<(usize, usize, u64)> {
        let mut out = Vec::new();
        let mut at = FILE_HEADER_SIZE + CHUNK_HEADER;
        while d[at..].starts_with(RECORD_MAGIC) {
            let size = u32::from_le_bytes(d[at + 4..at + 8].try_into().unwrap()) as usize;
            let id = u64::from_le_bytes(d[at + 8..at + 16].try_into().unwrap());
            out.push((at, size, id));
            at += size;
        }
        out
    }

    fn read(d: &[u8], slow: bool) -> (Vec<u64>, u64) {
        let opts = ParseOptions {
            slow_decoder: slow,
            ..ParseOptions::default()
        };
        let s = EvtxSource::from_bytes("x.evtx".into(), d.to_vec(), &opts).unwrap();
        let mut ids = Vec::new();
        let mut bad = 0;
        for u in 0..s.units() {
            bad += s
                .parse_unit(u, &mut |ev: &EventView<'_>| ids.push(ev.id.record))
                .bad_records;
        }
        (ids, bad)
    }

    #[test]
    fn a_damaged_record_header_loses_one_record_and_says_so() {
        let clean = fixture();
        let (all, bad) = read(&clean, false);
        assert_eq!(bad, 0);
        let recs = records(&clean);
        // The first record holds the template the others use.
        for (k, field) in [(10, 0), (10, 5), (recs.len() - 1, 0)] {
            let mut d = clean.clone();
            d[recs[k].0 + field] ^= 0x41;
            let want: Vec<u64> = all.iter().copied().filter(|i| *i != recs[k].2).collect();
            for slow in [false, true] {
                assert_eq!(read(&d, slow), (want.clone(), 1), "{k} {field} {slow}");
            }
        }
        // Three records in a row, zeroed.
        let mut d = clean.clone();
        d[recs[10].0..recs[13].0].fill(0);
        for slow in [false, true] {
            let (ids, bad) = read(&d, slow);
            assert_eq!((ids.len(), bad), (all.len() - 3, 3), "{slow}");
        }
    }

    #[test]
    fn header_fields_do_not_stop_the_slow_path() {
        let clean = fixture();
        let (all, _) = read(&clean, true);
        let recs = records(&clean);
        let mut d = clean.clone();
        d[FILE_HEADER_SIZE + 32..FILE_HEADER_SIZE + 40].copy_from_slice(&recs[5].2.to_le_bytes());
        d[recs[20].0 + 16..recs[20].0 + 24].fill(0xFF);
        for slow in [false, true] {
            assert_eq!(read(&d, slow), (all.clone(), 0), "{slow}");
        }
    }

    #[test]
    fn records_newer_than_the_chunk_header_are_read() {
        let clean = fixture();
        let (all, _) = read(&clean, false);
        let recs = records(&clean);
        for k in [0usize, 10] {
            let mut d = clean.clone();
            let h = FILE_HEADER_SIZE;
            let free = (recs[k].0 - h) as u32;
            d[h + 48..h + 52].copy_from_slice(&free.to_le_bytes());
            let last = recs[k].2 - 1;
            d[h + 16..h + 24].copy_from_slice(&last.to_le_bytes());
            d[h + 32..h + 40].copy_from_slice(&last.to_le_bytes());
            for slow in [false, true] {
                assert_eq!(read(&d, slow), (all.clone(), 0), "{k} {slow}");
            }
            let s = EvtxSource::from_bytes("x.evtx".into(), d, &ParseOptions::default()).unwrap();
            let id = recs[recs.len() - 1].2;
            assert!(s.unit_record_range(0).unwrap().1 >= id);
            assert!(s.raw_record(0, id).unwrap().unwrap().contains("<Event"));
        }
    }
}
