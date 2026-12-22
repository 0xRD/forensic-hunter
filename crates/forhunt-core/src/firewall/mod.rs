//! Firewall and VPN logs: text files of syslog lines, `key=value` pairs, CEF,
//! LEEF or CSV as the devices, or the syslog server they report to, write them.
//!
//! One line is one event on channel [`CHANNEL`]. The provider is the product
//! and the event id says what happened, whatever the vendor (see the `EID_*`
//! constants), so one query works on every device. `forhunt_netlog` turns a
//! line into a record; this module finds the files, splits them, dates the
//! lines that name no year or time zone, and gives the event ids
//! ([`classify`]).
//!
//! Files are read in 256 KiB units: a line belongs to the unit it starts in.
//! Event ids are `<file key>:<byte offset of the line>`. A line of a
//! recognised file that no parser understands becomes an [`EID_OTHER`] event
//! holding its text: nothing is dropped but the `#Fields:` lines that name
//! the columns of the Windows firewall's log.
//!
//! UTF-16 files, and those whose lines end with a lone carriage return, are
//! converted in memory when opened: offsets are then those of the UTF-8 text.

mod classify;
mod conn;

use std::borrow::Cow;
use std::cell::RefCell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use anyhow::Context;
use forhunt_netlog::time::Stamp;
use forhunt_netlog::{Conn, F, Record};
use rayon::prelude::*;

use crate::artifact::{Artifact, ParseOptions, Sink, Source, UnitReport};
use crate::event::{EventView, Field, Val};
use crate::id::{EventRef, FileKey};
use crate::io::Data;
use crate::time::Ts;
use conn::Openings;

pub const CHANNEL: &str = "Firewall";

/// Traffic let through (or its end, with the byte counts).
pub const EID_ALLOWED: u32 = 1;
/// Traffic denied, dropped or reset.
pub const EID_DENIED: u32 = 2;
/// Traffic whose outcome the line does not give.
pub const EID_TRAFFIC: u32 = 3;
/// IPS, antivirus, anti-bot, sandbox detections.
pub const EID_THREAT: u32 = 10;
/// Web, DNS and application control.
pub const EID_WEB: u32 = 11;
/// VPN tunnel or session opened, closed, refused, anything else.
pub const EID_VPN_UP: u32 = 20;
pub const EID_VPN_DOWN: u32 = 21;
pub const EID_VPN_FAILED: u32 = 22;
pub const EID_VPN: u32 = 23;
/// User authentication (portal, VPN, identity).
pub const EID_AUTH_OK: u32 = 30;
pub const EID_AUTH_FAILED: u32 = 31;
pub const EID_AUTH: u32 = 32;
/// Administration of the device itself.
pub const EID_ADMIN_OK: u32 = 40;
pub const EID_ADMIN_FAILED: u32 = 41;
pub const EID_CONFIG: u32 = 42;
pub const EID_ADMIN: u32 = 43;
/// Device health, updates, HA...
pub const EID_SYSTEM: u32 = 50;
/// A line no parser understands: its text only.
pub const EID_OTHER: u32 = 99;

const UNIT_BYTES: usize = 256 * 1024;
/// Longest line read; the rest of a longer one is cut and counted as damage.
const MAX_LINE: usize = 256 * 1024;
/// Lines looked at to recognise a file.
const SNIFF_LINES: usize = 40;
/// Extensions of text logs. Such a file is only taken from a folder when its
/// content is recognised: collections are full of other `.log` files.
const EXTENSIONS: &[&str] = &["log", "txt", "csv", "syslog", "cef", "leef", "out"];

thread_local! {
    static BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// `internal` for an address of a reserved range (private, loopback,
/// link-local, shared, multicast, broadcast), `external` for any other, `None`
/// for what is not an address.
fn scope(ip: &str) -> Option<&'static str> {
    use std::net::IpAddr;
    let internal = match ip.trim().parse().ok()? {
        IpAddr::V4(a) => {
            let o = a.octets();
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || a.is_multicast()
                || a.is_broadcast()
                || a.is_unspecified()
                || (o[0] == 100 && o[1] & 0xC0 == 64)
        }
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => return scope(&v4.to_string()),
            None => {
                let s = a.segments()[0];
                a.is_loopback()
                    || a.is_unspecified()
                    || s & 0xFE00 == 0xFC00
                    || s & 0xFFC0 == 0xFE80
                    || s & 0xFF00 == 0xFF00
            }
        },
    };
    Some(if internal { "internal" } else { "external" })
}

/// `line` as text, without its end nor the NUL bytes that a crash or a
/// rotation leaves in a log.
fn clean(line: &[u8]) -> Cow<'_, str> {
    if memchr::memchr(0, line).is_some() {
        let kept: Vec<u8> = line.iter().copied().filter(|b| *b != 0).collect();
        let text = String::from_utf8_lossy(kept.trim_ascii_end()).into_owned();
        return Cow::Owned(text);
    }
    String::from_utf8_lossy(line.trim_ascii_end())
}

/// One line through the vendors' parsers. A line that makes one fail is a
/// line nobody understands: it must cost neither its file nor the others.
fn read_line(line: &str) -> Option<Record> {
    catch_unwind(|| forhunt_netlog::parse(line)).unwrap_or_default()
}

/// The lines that name the columns of `pfirewall.log`, or its version.
fn is_column_header(line: &str) -> bool {
    ["#Version:", "#Software:", "#Time Format:", "#Fields:"]
        .iter()
        .any(|p| line.trim_start_matches('\u{feff}').starts_with(p))
}

/// How the bytes of a text file must be converted before its lines are read.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Encoding {
    Utf16Le,
    Utf16Be,
    /// Lines end with a lone `\r`.
    Cr,
}

/// `None`: read as it is.
fn encoding(head: &[u8]) -> Option<Encoding> {
    match head {
        [0xFF, 0xFE, ..] => return Some(Encoding::Utf16Le),
        [0xFE, 0xFF, ..] => return Some(Encoding::Utf16Be),
        _ => {}
    }
    // Without a mark: every other byte of ASCII text is zero.
    let pairs = &head[..head.len().min(512) & !1];
    if pairs.len() >= 32 {
        let zeros = |at: usize| {
            pairs
                .iter()
                .skip(at)
                .step_by(2)
                .filter(|b| **b == 0)
                .count()
        };
        let (even, odd, most) = (zeros(0), zeros(1), pairs.len() / 2 * 9 / 10);
        if odd >= most && even == 0 {
            return Some(Encoding::Utf16Le);
        }
        if even >= most && odd == 0 {
            return Some(Encoding::Utf16Be);
        }
    }
    (memchr::memchr(b'\n', head).is_none()
        && memchr::memchr(b'\r', head.trim_ascii_end()).is_some())
    .then_some(Encoding::Cr)
}

fn convert(bytes: &[u8], e: Encoding) -> Vec<u8> {
    let read: fn([u8; 2]) -> u16 = match e {
        Encoding::Utf16Le => u16::from_le_bytes,
        Encoding::Utf16Be => u16::from_be_bytes,
        Encoding::Cr => {
            return bytes
                .iter()
                .map(|b| if *b == b'\r' { b'\n' } else { *b })
                .collect();
        }
    };
    let units = bytes.chunks_exact(2).map(|c| read([c[0], c[1]]));
    char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .skip_while(|c| *c == '\u{feff}')
        .collect::<String>()
        .into_bytes()
}

/// True if one of the first lines is a firewall's or a VPN's. One is enough:
/// a syslog server mixes them with the lines of other programs.
fn is_firewall_log(head: &[u8]) -> bool {
    let converted;
    let head = match encoding(head) {
        Some(e) => {
            converted = convert(head, e);
            &converted
        }
        None => head,
    };
    // A program or a database, whatever text it holds.
    let control = head
        .iter()
        .filter(|b| **b < 0x20 && !matches!(**b, 0 | b'\t' | b'\r' | b'\n' | 0x1B))
        .count();
    if control * 50 > head.len() {
        return false;
    }
    let text = clean(head);
    if catch_unwind(|| forhunt_netlog::sniff(&text)).unwrap_or_default() {
        return true;
    }
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    // A row of names: a table made by another tool, whose cells may quote
    // such lines.
    let header = lines
        .clone()
        .next()
        .is_none_or(|l| !l.contains(|c: char| c.is_ascii_digit()))
        || catch_unwind(|| forhunt_netlog::is_export(&text)).unwrap_or(true);
    !header
        && lines
            .by_ref()
            .take(SNIFF_LINES)
            .any(|l| read_line(l).is_some())
}

/// The name of a log without what rotation and copies add to it:
/// `traffic.log.1`, `traffic.log-20240311`, `pfirewall.log.old`.
fn unrotated(name: &str) -> &str {
    let mut base = name;
    loop {
        let mut b =
            base.trim_end_matches(|c: char| c.is_ascii_digit() || matches!(c, '-' | '.' | '_'));
        for end in [".old", ".bak", ".orig", ".prev"] {
            b = b.strip_suffix(end).unwrap_or(b);
        }
        if b.len() == base.len() {
            return base;
        }
        base = b;
    }
}

pub struct FirewallArtifact;

impl Artifact for FirewallArtifact {
    fn name(&self) -> &'static str {
        "firewall"
    }
    fn sniff(&self, head: &[u8]) -> bool {
        is_firewall_log(head)
    }
    /// Never by name alone: see [`Artifact::maybe_name`].
    fn matches_name(&self, _path: &Path) -> bool {
        false
    }
    fn maybe_name(&self, path: &Path) -> bool {
        let Some(name) = path.file_name() else {
            return false;
        };
        let name = name.to_string_lossy().to_ascii_lowercase();
        let base = unrotated(&name);
        match base.rsplit_once('.') {
            Some((_, ext)) => EXTENSIONS.contains(&ext),
            // `fw01/20240311`: a file a day, named by its date alone.
            None => base.is_empty() || matches!(base, "syslog" | "messages"),
        }
    }
    fn open(&self, path: &Path, opts: &ParseOptions) -> anyhow::Result<Arc<dyn Source>> {
        Ok(Arc::new(FirewallSource::open(path, opts)?))
    }
}

/// Dates the lines that leave out the year or the time zone.
struct Clock {
    tz: jiff::tz::TimeZone,
    /// When the log ends, in seconds since the epoch.
    end: i64,
    /// Offsets of the lines where a year starts, in a log without years.
    new_years: Vec<u64>,
}

/// 29 December at 23:59:59 UTC: `with_year` allows two days more, the last
/// second of the year.
fn year_end(year: i16) -> Option<i64> {
    let t = jiff::civil::date(year, 12, 29).at(23, 59, 59, 0);
    let z = t.to_zoned(jiff::tz::TimeZone::UTC).ok()?;
    Some(z.timestamp().as_second())
}

impl Clock {
    /// The time of the line at offset `at`, and whether it is in the hour that
    /// comes twice when clocks go back (the first one is then given).
    fn resolve(&self, s: Stamp, at: u64) -> Option<(Ts, bool)> {
        // Years started after this line.
        let since = self.new_years.len() - self.new_years.partition_point(|o| *o <= at);
        let latest = if s.year || since == 0 {
            // A log over New Year: December comes before `end`.
            self.end
        } else {
            let end = jiff::Timestamp::from_second(self.end).ok()?;
            let year = end.to_zoned(jiff::tz::TimeZone::UTC).year();
            year_end(year.checked_sub(i16::try_from(since).ok()?)?)?
        };
        let s = s.with_year(latest);
        let t = jiff::Timestamp::new(s.utc(), s.nanos as i32).ok()?;
        if s.offset.is_some() {
            return Some((Ts::from_jiff(t), false));
        }
        let wall = t.to_zoned(jiff::tz::TimeZone::UTC).datetime();
        let z = self.tz.to_ambiguous_zoned(wall);
        let twice = matches!(z.offset(), jiff::tz::AmbiguousOffset::Fold { .. });
        Some((Ts::from_jiff(z.compatible().ok()?.timestamp()), twice))
    }
}

/// The date a line gives, whoever wrote it.
fn stamp_of(line: &[u8]) -> Option<Stamp> {
    let l = clean(line);
    match read_line(&l) {
        Some(r) => r.stamp,
        None => forhunt_netlog::text::header(&l).stamp,
    }
}

const DAY: i64 = 86_400;

/// The lines of one unit that matter to find the years: its first and last
/// dates without a year, and both sides of any jump over a month.
fn date_jumps(data: &Data, unit: usize) -> Vec<(u64, i64)> {
    let lead = usize::from(unit > 0);
    let from = (unit * UNIT_BYTES - lead) as u64;
    let Ok(raw) = data.read(from, lead + UNIT_BYTES + MAX_LINE) else {
        return Vec::new();
    };
    let end = raw.len().min(lead + UNIT_BYTES);
    let mut out: Vec<(u64, i64)> = Vec::new();
    let mut last: Option<(u64, i64)> = None;
    let mut off = 0;
    if unit > 0 {
        match memchr::memchr(b'\n', &raw[..end]) {
            Some(p) => off = p + 1,
            None => return out,
        }
    }
    while off < end {
        let stop = memchr::memchr(b'\n', &raw[off..]).map_or(raw.len(), |p| off + p);
        if let Some(s) = stamp_of(&raw[off..stop]).filter(|s| !s.year) {
            let here = (from + off as u64, s.secs);
            match last {
                Some(l) if (l.1 - here.1).abs() > 30 * DAY => out.extend([l, here]),
                Some(_) => {}
                None => out.push(here),
            }
            last = Some(here);
        }
        off = stop + 1;
    }
    out.extend(last);
    out
}

/// Where years start, from dates in file order: December, then January. A
/// date that comes back to where it was (lines out of order at New Year, a
/// device that started with its clock unset) starts none.
fn new_years(dates: impl IntoIterator<Item = (u64, i64)>) -> Vec<u64> {
    let mut out = Vec::new();
    // The dates on both sides of each start.
    let mut sides: Vec<(i64, i64)> = Vec::new();
    // The last start taken back: the true one if the year does start there.
    let mut undone: Option<(u64, (i64, i64))> = None;
    let mut last: Option<i64> = None;
    for (at, secs) in dates {
        let from = last.unwrap_or(secs);
        let back = |&(before, after): &(i64, i64)| {
            (-2 * DAY..31 * DAY).contains(&(secs - before)) && (from - after).abs() < 31 * DAY
        };
        if secs - from < -183 * DAY {
            let near = |a: i64, b: i64| (a - b).abs() < 31 * DAY;
            let again = undone.filter(|(_, (b, a))| near(*b, from) && near(*a, secs));
            out.push(again.map_or(at, |u| u.0));
            sides.push((from, secs));
        } else if secs - from > 183 * DAY && sides.last().is_some_and(back) {
            undone = out.pop().zip(sides.pop());
        }
        last = Some(secs);
    }
    out
}

pub struct FirewallSource {
    path: PathBuf,
    key: FileKey,
    data: Data,
    units: usize,
    clock: Clock,
    /// Who opened each connection, read on the first line that needs it.
    openings: OnceLock<Openings>,
    warnings: Vec<String>,
}

impl FirewallSource {
    pub fn open(path: &Path, opts: &ParseOptions) -> anyhow::Result<FirewallSource> {
        let file =
            std::fs::File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        let meta = file.metadata()?;
        let len = meta.len();
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| jiff::Timestamp::try_from(t).ok());
        Self::from_data(path.to_path_buf(), Data::File { file, len }, modified, opts)
    }

    pub fn from_bytes(path: PathBuf, bytes: Vec<u8>, opts: &ParseOptions) -> anyhow::Result<Self> {
        Self::from_data(path, Data::Owned(bytes), None, opts)
    }

    fn from_data(
        path: PathBuf,
        data: Data,
        modified: Option<jiff::Timestamp>,
        opts: &ParseOptions,
    ) -> anyhow::Result<Self> {
        let len = data.len();
        let sample = 64 * 1024;
        let (h, t) = FileKey::sample_ranges(len, sample);
        let head = data.read(h.0, (h.1 - h.0) as usize)?;
        let tail = match t {
            Some((a, b)) => Some(data.read(a, (b - a) as usize)?),
            None => None,
        };
        let key = opts
            .key
            .unwrap_or_else(|| FileKey::from_samples(len, &head, tail.as_deref()));
        let converted = encoding(&head[..head.len().min(8192)]);
        drop((head, tail));
        let data = match converted {
            Some(e) => Data::Owned(convert(&data.read(0, len as usize)?, e)),
            None => data,
        };
        let len = data.len();
        let head = data.read(0, sample)?;
        let tail = data.read(len.saturating_sub(sample as u64), sample)?;
        let modified = modified.unwrap_or_else(jiff::Timestamp::now).as_second();
        let tz = opts.log_tz.clone().unwrap_or(jiff::tz::TimeZone::UTC);

        // The first and last lines say what the clock must guess.
        // (any line: those of other programs get their date the same way).
        let stamps = |bytes: &[u8]| -> Vec<Stamp> {
            bytes.split(|&b| b == b'\n').filter_map(stamp_of).collect()
        };
        let mut seen = stamps(&head[..head.len().min(16 * 1024)]);
        let last = stamps(&tail[tail.len().saturating_sub(16 * 1024)..]).pop();
        seen.extend(last);
        let no_zone = seen.iter().any(|s| s.offset.is_none());
        let no_year = seen.iter().any(|s| !s.year);
        let latest = match opts.log_year {
            Some(y) => year_end(y).context("year out of range")?,
            None => modified,
        };
        let end = last.map_or(latest, |s| {
            // `--log-year` is the year the device wrote, in its own zone.
            let offset = s.offset.filter(|_| opts.log_year.is_some());
            let s = Stamp {
                offset: s.offset.filter(|_| offset.is_none()),
                ..s
            };
            s.with_year(latest).utc() - i64::from(offset.unwrap_or(0))
        });
        let mut warnings = Vec::new();
        if no_zone && opts.log_tz.is_none() {
            warnings.push(
                "times carry no time zone: read as UTC (set the device's with --log-tz)".into(),
            );
        }
        if no_year && opts.log_year.is_none() {
            warnings.push(format!(
                "times carry no year: the last line is dated {} from the file's date (set the \
                 year with --log-year)",
                &Ts::from_jiff(jiff::Timestamp::from_second(end)?).iso()[..10]
            ));
        }
        drop((head, tail));
        let units = (len as usize).div_ceil(UNIT_BYTES);
        let mut clock = Clock {
            tz,
            end,
            new_years: Vec::new(),
        };
        if no_year {
            let jumps: Vec<_> = (0..units)
                .into_par_iter()
                .map(|u| catch_unwind(AssertUnwindSafe(|| date_jumps(&data, u))))
                .collect();
            let dates: Vec<_> = jumps
                .into_iter()
                .flat_map(Result::unwrap_or_default)
                .collect();
            clock.new_years = new_years(dates.iter().copied());
            // One New Year goes without saying.
            if clock.new_years.len() > 1
                && let Some(first) = seen.iter().find(|s| !s.year)
                && let Some((t, _)) = clock.resolve(*first, 0)
            {
                warnings.push(format!(
                    "times carry no year and the dates start over {} times: the first line is \
                     dated {}",
                    clock.new_years.len(),
                    &t.iso()[..10]
                ));
            }
        }
        Ok(FirewallSource {
            units,
            path,
            key,
            data,
            clock,
            openings: OnceLock::new(),
            warnings,
        })
    }

    fn parse_block(&self, unit: usize, sink: &mut dyn Sink, rep: &mut UnitReport) {
        BUF.with(|b| {
            let buf = &mut *b.borrow_mut();
            let start = (unit * UNIT_BYTES) as u64;
            // One byte before the unit tells whether a line starts at `start`.
            let lead = usize::from(unit > 0);
            let from = start - lead as u64;
            let raw = match self.data.read_into(from, lead + UNIT_BYTES + MAX_LINE, buf) {
                Ok(r) => r,
                Err(e) => {
                    rep.bad_unit = true;
                    rep.note(|| format!("unit {unit}: read error: {e}"));
                    return;
                }
            };
            let end = raw.len().min(lead + UNIT_BYTES);
            let mut off = 0;
            if unit > 0 {
                // The line in progress belongs to a previous unit.
                match memchr::memchr(b'\n', &raw[..end]) {
                    Some(p) => off = p + 1,
                    None => return,
                }
            }
            while off < end {
                let stop = memchr::memchr(b'\n', &raw[off..]).map(|p| off + p);
                let line = &raw[off..stop.unwrap_or(raw.len())];
                let at = from + off as u64;
                if !line.iter().all(|b| b.is_ascii_whitespace() || *b == 0) {
                    let first = line.iter().find(|b| !matches!(b, 0 | 0xEF | 0xBB | 0xBF));
                    if first == Some(&b'#') && is_column_header(&clean(line)) {
                        match stop {
                            Some(p) => off = p + 1,
                            None => break,
                        }
                        continue;
                    }
                    rep.records += 1;
                    if stop.is_none() && from + (raw.len() as u64) < self.data.len() {
                        rep.bad_records += 1;
                        rep.note(|| format!("offset {at}: line longer than {MAX_LINE} bytes, cut"));
                    }
                    self.emit(line, at, sink);
                }
                match stop {
                    Some(p) => off = p + 1,
                    None => break,
                }
            }
        });
    }

    fn emit(&self, line: &[u8], at: u64, sink: &mut dyn Sink) {
        let text = clean(line);
        let mut rec = read_line(&text);
        let eid = rec.as_ref().map_or(EID_OTHER, classify::event_id);
        // A line of another program still has the syslog server's date and host.
        let header = forhunt_netlog::text::header(&text);
        let ts = rec
            .as_ref()
            .map_or(header.stamp, |r| r.stamp)
            .and_then(|s| self.clock.resolve(s, at));
        let (ts, twice) = (ts.map(|t| t.0), ts.is_some_and(|t| t.1));
        if !sink.want_event_id(eid) || !sink.want_time(ts.unwrap_or_default()) {
            return;
        }
        let mut fields = Vec::with_capacity(24);
        let mut add = |name: &'static str, value: Val<'static>| {
            fields.push(Field {
                name: Cow::Borrowed(name),
                value,
            });
        };
        if let Some(r) = &mut rec {
            // Cisco ASA: the closing line does not say who opened.
            let mut unknown = false;
            if let Some(Conn::Teardown(id)) = r.conn {
                // An ICMP exchange without a number: nothing to look up.
                let outbound = (id != u64::MAX).then(|| {
                    let openings = self.openings.get_or_init(|| Openings::read(&self.data));
                    openings.outbound(r, id, at)
                });
                match outbound.flatten() {
                    Some(true) => r.swap_ends(),
                    Some(false) => {}
                    None => unknown = true,
                }
            }
            for f in F::ALL {
                let v = r.get(*f);
                if v.is_empty() || *f == F::Computer {
                    continue;
                }
                let number = matches!(
                    f,
                    F::SrcPort
                        | F::DstPort
                        | F::NatSrcPort
                        | F::NatDstPort
                        | F::BytesSent
                        | F::BytesReceived
                        | F::Bytes
                ) && canonical_number(v);
                let v = Cow::Owned(v.to_string());
                add(f.name(), if number { Val::Num(v) } else { Val::Str(v) });
            }
            for (name, f) in [("SrcScope", F::SrcIp), ("DstScope", F::DstIp)] {
                if let Some(s) = scope(r.get(f)) {
                    add(name, Val::Str(Cow::Borrowed(s)));
                }
            }
            if unknown {
                add("DirectionUnknown", Val::Bool(true));
            }
        } else {
            add("Message", Val::Str(Cow::Owned(text.to_string())));
        }
        if ts.is_none() {
            add("NoTime", Val::Bool(true));
        }
        if twice {
            add("AmbiguousTime", Val::Bool(true));
        }
        let (mut provider, mut computer) = ("Unknown".to_string(), header.host.to_string());
        if let Some(r) = rec {
            provider = r.product_name().to_string();
            computer = r.get(F::Computer).to_string();
            // A vendor's own field can be named like one of ours, or come
            // twice: `Protocol`, then `Protocol_2`.
            for (name, value) in r.extra {
                let taken = |n: &str| fields.iter().any(|f: &Field| f.name == n);
                let name = if taken(&name) {
                    (2..)
                        .map(|i| format!("{name}_{i}"))
                        .find(|n| !taken(n))
                        .unwrap_or(name)
                } else {
                    name
                };
                fields.push(Field {
                    name: Cow::Owned(name),
                    value: Val::Str(Cow::Owned(value)),
                });
            }
        }
        sink.event(&EventView {
            id: EventRef {
                file: self.key,
                record: at,
            },
            ts: ts.unwrap_or_default(),
            event_id: eid,
            provider: Cow::Owned(provider),
            channel: Cow::Borrowed(CHANNEL),
            computer: Cow::Owned(computer),
            fields,
            ..EventView::default()
        });
    }
}

/// Digits that JSON can hold as a number (`007` is not one).
fn canonical_number(v: &str) -> bool {
    v.len() < 20 && v.bytes().all(|b| b.is_ascii_digit()) && (v == "0" || !v.starts_with('0'))
}

impl Source for FirewallSource {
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
    /// Record ids are byte offsets: gaps between them mean nothing.
    fn is_log(&self) -> bool {
        false
    }
    fn unit_record_range(&self, unit: usize) -> Option<(u64, u64)> {
        let s = (unit * UNIT_BYTES) as u64;
        Some((s, s + UNIT_BYTES as u64 - 1))
    }
    /// The line as the file holds it.
    fn raw_record(&self, unit: usize, record: u64) -> Option<anyhow::Result<String>> {
        let (a, b) = self.unit_record_range(unit)?;
        if record < a || record > b {
            return None;
        }
        Some(
            self.data
                .read(record, MAX_LINE)
                .map(|raw| clean(raw.split(|&b| b == b'\n').next().unwrap_or_default()).into())
                .map_err(Into::into),
        )
    }
    fn parse_unit(&self, unit: usize, sink: &mut dyn Sink) -> UnitReport {
        let mut rep = UnitReport::default();
        if catch_unwind(AssertUnwindSafe(|| self.parse_block(unit, sink, &mut rep))).is_err() {
            rep.bad_unit = true;
            rep.note(|| format!("unit {unit}: parser panicked"));
        }
        rep
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_over_new_year_keeps_its_order() {
        let text = "Dec 31 23:59:59 gw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.5 DST=192.0.2.1 \
                    PROTO=TCP SPT=4000 DPT=22\n\
                    Jan  1 00:00:01 gw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.5 DST=192.0.2.1 \
                    PROTO=TCP SPT=4001 DPT=22\n";
        let opts = ParseOptions {
            log_year: Some(2024),
            log_tz: Some(jiff::tz::TimeZone::fixed(jiff::tz::offset(1))),
            ..ParseOptions::default()
        };
        let s = FirewallSource::from_bytes("a.log".into(), text.into(), &opts).unwrap();
        let mut times = Vec::new();
        s.parse_unit(0, &mut |ev: &EventView<'_>| times.push(ev.ts.iso()));
        assert_eq!(
            times,
            ["2023-12-31T22:59:59.000000Z", "2023-12-31T23:00:01.000000Z"]
        );
    }

    /// A closing line takes its direction from the opening one, even in
    /// another unit; without one it says so.
    #[test]
    fn asa_teardown_direction() {
        let line = |s: &str| format!("Mar 11 2024 08:00:00 fw1 : {s}\n");
        let close = |id| {
            line(&format!(
                "%ASA-6-302014: Teardown TCP connection {id} for outside:203.0.113.9/443 to \
                 inside:10.0.0.5/51000 duration 0:01:00 bytes 900 TCP FINs"
            ))
        };
        let mut text = line(
            "%ASA-6-302013: Built outbound TCP connection 7 for outside:203.0.113.9/443 \
             (203.0.113.9/443) to inside:10.0.0.5/51000 (192.0.2.1/51000)",
        );
        while text.len() < UNIT_BYTES + 10 {
            text += &line("%ASA-5-111009: User 'admin' executed cmd: show version");
        }
        text += &close(7);
        text += &close(8);
        let s = FirewallSource::from_bytes("a.log".into(), text.into(), &ParseOptions::default())
            .unwrap();
        let mut got = Vec::new();
        s.parse_unit(1, &mut |ev: &EventView<'_>| {
            if ev.event_id != EID_ADMIN {
                let v = |n| ev.field(n).map(|v| v.as_str().to_string());
                got.push((v("SrcIp").unwrap(), v("DirectionUnknown").is_some()));
            }
        });
        assert_eq!(
            got,
            [("10.0.0.5".into(), false), ("203.0.113.9".into(), true)]
        );
    }

    /// The same number on another connection, in a file that mixes devices or
    /// after a restart, says nothing.
    #[test]
    fn asa_numbers_start_again() {
        let text = "Mar 11 2024 08:00:00: %ASA-6-302013: Built outbound TCP connection 7 for \
                    outside:203.0.113.9/443 (203.0.113.9/443) to inside:10.0.0.5/51000 (10.0.0.5/51000)\n\
                    Mar 11 2024 09:00:00: %ASA-6-302014: Teardown TCP connection 7 for \
                    outside:203.0.113.77/40000 to inside:10.0.0.8/3389 duration 0:01:00 bytes 900 TCP FINs\n";
        let got = read(text.as_bytes(), &ParseOptions::default());
        assert_eq!(got[0].2, "10.0.0.5");
        assert_eq!(got[1].2, "203.0.113.77");
    }

    /// Tables and JSON that quote a firewall's lines are not its log.
    #[test]
    fn exports_are_not_logs() {
        let asa = "%ASA-5-111009: User 'admin' executed cmd: show version";
        for head in [
            "Time (UTC+01:00),Host,Message",
            ",Time,Message",
            "sep=;\nTime;Host;Text",
            "{\"a\":1}",
        ] {
            let t = format!("{head}\n2024-03-01 08:00:00,fw,{asa}\n");
            assert!(!is_firewall_log(t.as_bytes()), "{head}");
        }
        let t = format!("Mar  1 2024 08:00:00 fw : {asa}\n");
        assert!(is_firewall_log(t.as_bytes()));
    }

    #[test]
    fn scopes() {
        for ip in [
            "10.0.0.1",
            "172.31.0.1",
            "100.64.3.4",
            "fe80::1",
            "fd00::1",
            "::ffff:10.0.0.1",
        ] {
            assert_eq!(scope(ip), Some("internal"), "{ip}");
        }
        for ip in ["203.0.113.50", "172.32.0.1", "100.128.0.1", "2001:db8::1"] {
            assert_eq!(scope(ip), Some("external"), "{ip}");
        }
        assert_eq!(scope("fw.example.com"), None);
    }

    #[test]
    fn names_worth_a_look() {
        let a = FirewallArtifact;
        for n in [
            "fw.log",
            "traffic.log.1",
            "traffic.log-20240311",
            "X.SYSLOG",
            "messages",
            "pfirewall.log.old",
            "fw.log.1.old",
            "fw.log.bak",
        ] {
            assert!(a.maybe_name(Path::new(n)), "{n}");
        }
        for n in ["Security.evtx", "notes.docx", "$MFT", "log"] {
            assert!(!a.maybe_name(Path::new(n)), "{n}");
        }
    }

    #[test]
    fn years_are_counted_back_from_the_end() {
        let log = |dates: &[&str]| -> Vec<u8> {
            dates
                .iter()
                .map(|d| {
                    format!(
                        "{d} gw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.5 DST=192.0.2.1 \
                         PROTO=TCP SPT=1 DPT=22\n"
                    )
                })
                .collect::<String>()
                .into_bytes()
        };
        let opts = ParseOptions {
            log_year: Some(2024),
            ..ParseOptions::default()
        };
        let years = |dates: &[&str]| -> Vec<String> {
            let got = read(&log(dates), &opts);
            got.into_iter().map(|e| e.1[..4].to_string()).collect()
        };
        assert_eq!(
            years(&[
                "Mar  1 10:00:00",
                "Dec 31 10:00:00",
                "Jan  2 10:00:00",
                "Jun  1 10:00:00",
                "Dec 31 10:00:00",
                "Jan  3 10:00:00",
                "Mar  5 10:00:00",
            ]),
            ["2022", "2022", "2023", "2023", "2023", "2024", "2024"]
        );
        // Out of order at New Year.
        assert_eq!(
            years(&[
                "Dec 31 23:59:58",
                "Jan  1 00:00:00",
                "Dec 31 23:59:59",
                "Jan  1 00:00:01"
            ]),
            ["2023", "2024", "2023", "2024"]
        );
        // A device that starts with its clock unset.
        assert_eq!(
            years(&["Nov  5 10:00:00", "Jan  1 00:00:05", "Nov  5 10:05:00"]),
            ["2024", "2024", "2024"]
        );
        // Over many units.
        let days = ["Mar  1 10:00:00", "Dec 30 10:00:00", "Mar  1 10:00:00"];
        let big: Vec<&str> = days
            .iter()
            .flat_map(|d| std::iter::repeat_n(*d, UNIT_BYTES / 50))
            .collect();
        let got = years(&big);
        assert_eq!(
            (got[0].as_str(), got[got.len() - 1].as_str()),
            ("2023", "2024")
        );
        assert_eq!(got.iter().filter(|y| *y == "2024").count(), UNIT_BYTES / 50);
    }

    #[test]
    fn the_hour_that_comes_twice_is_marked() {
        let line = |t: &str| {
            format!(
                "2024-10-27T{t} gw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.5 \
                 DST=192.0.2.1 PROTO=TCP SPT=1 DPT=22\n"
            )
        };
        let text =
            line("01:59:59") + &line("02:30:00") + &line("02:30:00+01:00") + &line("03:00:00");
        let opts = ParseOptions {
            log_tz: Some(jiff::tz::TimeZone::get("Europe/Paris").unwrap()),
            ..ParseOptions::default()
        };
        let s = FirewallSource::from_bytes("a.log".into(), text.into(), &opts).unwrap();
        let mut got = Vec::new();
        s.parse_unit(0, &mut |ev: &EventView<'_>| {
            got.push((
                ev.ts.iso()[11..16].to_string(),
                ev.field("AmbiguousTime").is_some(),
            ));
        });
        let want = [
            ("23:59", false),
            ("00:30", true),
            ("01:30", false),
            ("02:00", false),
        ];
        assert_eq!(got, want.map(|(t, a)| (t.to_string(), a)));
    }

    /// Lines cut by a unit border come out once, whole.
    #[test]
    fn units_share_no_line() {
        let line = "date=2024-03-11 time=09:00:00 devname=\"FW\" devid=\"FGT1\" tz=\"+0100\" \
                    logid=\"0000000013\" type=\"traffic\" subtype=\"forward\" srcip=10.0.0.1 \
                    dstip=192.0.2.1 action=\"accept\"\n";
        let n = UNIT_BYTES * 3 / line.len();
        let bytes = line.repeat(n).into_bytes();
        let s =
            FirewallSource::from_bytes("a.log".into(), bytes, &ParseOptions::default()).unwrap();
        assert!(s.units() >= 3);
        let mut ids = Vec::new();
        for u in 0..s.units() {
            let (a, b) = s.unit_record_range(u).unwrap();
            let rep = s.parse_unit(u, &mut |ev: &EventView<'_>| {
                assert!((a..=b).contains(&ev.id.record));
                assert_eq!(ev.event_id, EID_ALLOWED);
                ids.push(ev.id.record);
            });
            assert_eq!(rep.bad_records, 0);
        }
        let want: Vec<u64> = (0..n as u64).map(|i| i * line.len() as u64).collect();
        assert_eq!(ids, want);
    }

    /// `(event id, time, message or source)` of each line.
    fn read(bytes: &[u8], opts: &ParseOptions) -> Vec<(u32, String, String)> {
        let s = FirewallSource::from_bytes("a.log".into(), bytes.into(), opts).unwrap();
        let mut got = Vec::new();
        for u in 0..s.units() {
            let rep = s.parse_unit(u, &mut |ev: &EventView<'_>| {
                let v = |n| ev.field(n).map(|v| v.as_str().to_string());
                let mut names: Vec<_> = ev.fields.iter().map(|f| f.name.clone()).collect();
                names.sort_unstable();
                names.dedup();
                assert_eq!(names.len(), ev.fields.len(), "a name twice");
                let what = v("SrcIp").or(v("Message")).unwrap_or_default();
                got.push((ev.event_id, ev.ts.iso()[..19].to_string(), what));
            });
            assert!(!rep.bad_unit);
        }
        got
    }

    fn ids(lines: &[&str]) -> Vec<u32> {
        read(lines.join("\n").as_bytes(), &ParseOptions::default())
            .into_iter()
            .map(|e| e.0)
            .collect()
    }

    const DROP: &str =
        "2024-03-01 08:00:00 DROP TCP 203.0.113.9 192.0.2.1 4000 22 60 S 1 0 1 - - - RECEIVE 4";

    /// UTF-16 with and without its mark, lone carriage returns, NUL bytes,
    /// the lines that name the columns.
    #[test]
    fn text_as_windows_writes_it() {
        let text = format!(
            "#Version: 1.5\r\n#Software: Microsoft Windows Firewall\r\n#Fields: date time action\r\n\r\n{DROP}\r\n{DROP}\r\n"
        );
        let want = vec![
            (
                EID_DENIED,
                "2024-03-01T08:00:00".into(),
                "203.0.113.9".into()
            );
            2
        ];
        let le: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let be: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        let mut nul = vec![0u8; 700];
        nul.extend(text.as_bytes());
        nul.extend([0; 50]);
        for bytes in [
            text.clone().into_bytes(),
            [&[0xFF, 0xFE], &*le].concat(),
            [&[0xFE, 0xFF], &*be].concat(),
            le,
            be,
            text.replace("\r\n", "\r").into_bytes(),
            nul,
        ] {
            assert!(is_firewall_log(&bytes));
            assert_eq!(read(&bytes, &ParseOptions::default()), want);
        }
        assert!(!is_firewall_log(&[0; 8192]));
        assert!(!is_firewall_log(
            &(0..=255).cycle().take(8192).collect::<Vec<u8>>()
        ));
        let mut program = vec![1u8; 4000];
        program.extend(format!("\n{DROP}\n").as_bytes());
        assert!(!is_firewall_log(&program));
    }

    /// One line no parser survives costs neither the file nor its neighbours.
    #[test]
    fn a_strange_line_is_an_event() {
        let odd =
            "2024-03-01 08:00:01 - ive - [203.0.113.9] x(y)[z] - aaéaaaa: (Users)[] - Login failed";
        assert_eq!(ids(&[DROP, odd, "hello", DROP])[..2], [2, 31]);
        assert_eq!(ids(&[DROP, odd, "hello", DROP])[2..], [99, 2]);
    }

    #[test]
    fn years_and_zones() {
        let year = |y| ParseOptions {
            log_year: Some(y),
            ..ParseOptions::default()
        };
        // The last line is another program's: it dates the file all the same.
        let line = |d: &str| {
            format!(
                "{d} gw kernel: IN=eth0 OUT= SRC=203.0.113.5 DST=192.0.2.1 PROTO=TCP SPT=1 DPT=2"
            )
        };
        let text = format!(
            "{}\n{}\nJan  9 00:00:00 gw sshd[1]: hello\n",
            line("Dec 30 23:00:00"),
            line("Jan  4 00:00:00")
        );
        let times: Vec<String> = read(text.as_bytes(), &year(2024))
            .into_iter()
            .map(|e| e.1)
            .collect();
        assert_eq!(
            times,
            [
                "2023-12-30T23:00:00",
                "2024-01-04T00:00:00",
                "2024-01-09T00:00:00"
            ]
        );
        // Already next year in UTC: `--log-year` is the device's.
        let asa = "Dec 31 23:30:00.000 EST: %ASA-4-401004: Shunned packet: 203.0.113.9 ==> 192.0.2.1 on interface outside";
        assert_eq!(
            read(asa.as_bytes(), &year(2024))[0].1,
            "2025-01-01T04:30:00"
        );
    }

    /// A user called administrator is no administrator of the device.
    #[test]
    fn administrators_and_users() {
        let asa = |m: &str| format!("Mar  1 2024 08:00:00 fw1 : %ASA-{m}");
        let user = [
            asa("6-716001: Group <G> User <administrator> IP <203.0.113.9> WebVPN session started."),
            asa("4-722051: Group <G> User <administrator> IP <203.0.113.9> IPv4 Address <10.9.9.9> IPv6 address <::> assigned to session"),
            asa("6-113005: AAA user authentication Rejected : reason = AAA failure : server = 10.1.1.1 : user = administrator : user IP = 203.0.113.9"),
            "2024-03-01 08:00:01 - ive - [203.0.113.9] administrator(Users)[] - AUT24327: Primary authentication failed for administrator/LDAP from 203.0.113.9".into(),
        ];
        let got = ids(&user.iter().map(String::as_str).collect::<Vec<_>>());
        assert!(got.iter().all(|e| (20..40).contains(e)), "{got:?}");
        assert_eq!(got[2..], [EID_AUTH_FAILED, EID_AUTH_FAILED]);
        let admin = [
            asa("6-605005: Login permitted from 10.1.1.9/5000 to inside:10.1.1.1/ssh for user \"administrator\""),
            "1,2021/08/10 12:00:00,0072,SYSTEM,general,2561,2021/08/10 12:00:01,,general,,0,0,general,informational,\"User admin logged in via Web from 203.0.113.9 using https\",12,0x0".into(),
            r#"id=firewall sn=0000 time="2024-03-02 09:15:30" fw=203.0.113.1 pri=5 c=16 m=30 msg="Administrator login denied due to bad credentials" n=1 usr="admin" src=203.0.113.9:4000:X1 dst=203.0.113.1:443:X1 proto=tcp/https"#.into(),
            r#"date=2023-05-01 time=10:00:00 devname="FG" devid="FGT60" logid="0100032001" type="event" subtype="system" vd="root" logdesc="Admin login successful" user="administrator" ui="https(203.0.113.9)" action="login" status="success" msg="Administrator administrator logged in successfully from https(203.0.113.9)""#.into(),
        ];
        let got = ids(&admin.iter().map(String::as_str).collect::<Vec<_>>());
        assert_eq!(got, [40, 40, 41, 40]);
    }
}
