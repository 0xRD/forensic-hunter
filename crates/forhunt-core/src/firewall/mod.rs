//! Firewall and VPN logs: text files of syslog lines, `key=value` pairs, CEF,
//! LEEF or CSV as the devices, or the syslog server they report to, write them.
//!
//! One line is one event on channel [`CHANNEL`]. The provider is the vendor's
//! product and the event id says what happened, whatever the vendor (see the
//! `EID_*` constants), so one query works on every device. [`parse`] turns a
//! line into a [`Record`]; this module finds the files, splits them, and
//! dates the lines that name no year or time zone.
//!
//! Files are read in 256 KiB units: a line belongs to the unit it starts in.
//! Event ids are `<file key>:<byte offset of the line>`. A line of a
//! recognised file that no parser understands becomes an [`EID_OTHER`] event
//! holding its text: nothing is dropped.

pub mod parse;

use std::borrow::Cow;
use std::cell::RefCell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context;

use crate::artifact::{Artifact, ParseOptions, Sink, Source, UnitReport};
use crate::event::{EventView, Field, Val};
use crate::id::{EventRef, FileKey};
use crate::io::Data;
use crate::time::Ts;
use parse::{Category, Format, Outcome, Record, When};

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

/// The event id of a record: its category, then how it ended.
fn event_id(r: &Record<'_>) -> u32 {
    use Outcome::*;
    match (r.category, r.outcome) {
        (Category::Traffic, Allowed) => EID_ALLOWED,
        (Category::Traffic, Denied) => EID_DENIED,
        (Category::Traffic, _) => EID_TRAFFIC,
        (Category::Threat, _) => EID_THREAT,
        (Category::Web, _) => EID_WEB,
        (Category::VpnUp, _) => EID_VPN_UP,
        (Category::VpnDown, _) => EID_VPN_DOWN,
        (Category::Vpn, Denied) => EID_VPN_FAILED,
        (Category::Vpn, _) => EID_VPN,
        (Category::Auth, Allowed) => EID_AUTH_OK,
        (Category::Auth, Denied) => EID_AUTH_FAILED,
        (Category::Auth, Unknown) => EID_AUTH,
        (Category::Admin, Denied) => EID_ADMIN_FAILED,
        (Category::Admin, _) => EID_ADMIN_OK,
        (Category::Config, _) => EID_CONFIG,
        (Category::System, _) => EID_SYSTEM,
    }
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

/// `text` without the byte order mark and line end.
fn clean(line: &[u8]) -> Cow<'_, str> {
    let line = line.strip_prefix(b"\xef\xbb\xbf").unwrap_or(line);
    String::from_utf8_lossy(line.trim_ascii_end())
}

/// The format of the first line of `head` that a parser recognises.
fn sniff_format(head: &[u8]) -> Option<Format> {
    // Binary files never hold a NUL-free first kilobyte of text lines.
    if head.iter().take(1024).any(|&b| b == 0) {
        return None;
    }
    head.split(|&b| b == b'\n')
        .take(SNIFF_LINES)
        .find_map(|l| Format::of(&clean(l)))
}

pub struct FirewallArtifact;

impl Artifact for FirewallArtifact {
    fn name(&self) -> &'static str {
        "firewall"
    }
    fn sniff(&self, head: &[u8]) -> bool {
        sniff_format(head).is_some()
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
        // Rotated logs: `traffic.log.1`, `traffic.log-20240311`.
        let base = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '-' || c == '.');
        match base.rsplit_once('.') {
            Some((_, ext)) => EXTENSIONS.contains(&ext),
            None => matches!(base, "syslog" | "messages"),
        }
    }
    fn open(&self, path: &Path, opts: &ParseOptions) -> anyhow::Result<Arc<dyn Source>> {
        Ok(Arc::new(FirewallSource::open(path, opts)?))
    }
}

/// How to date lines that leave out the year or the time zone.
struct Clock {
    tz: jiff::tz::TimeZone,
    /// Year, month and day of the last dated line.
    end: (i16, i8, i8),
}

impl Clock {
    /// Syslog's `Mar 11 10:00:00` names no year. The log ends in `end`'s
    /// year, so a day later in the year than its last one is a year earlier.
    fn year_of(&self, month: i8, day: i8) -> i16 {
        let (y, m, d) = self.end;
        // One day of slack: lines are not strictly in order.
        if (month as i32) * 31 + day as i32 > (m as i32) * 31 + d as i32 + 1 {
            y - 1
        } else {
            y
        }
    }

    fn resolve(&self, w: &When) -> Option<Ts> {
        match *w {
            When::Utc(ts) => Some(ts),
            When::Local {
                year,
                month,
                day,
                hour,
                minute,
                second,
                nanos,
            } => {
                let year = year.unwrap_or_else(|| self.year_of(month, day));
                let dt =
                    jiff::civil::DateTime::new(year, month, day, hour, minute, second, nanos)
                        .ok()?;
                let z = self.tz.to_ambiguous_zoned(dt).compatible().ok()?;
                Some(Ts::from_jiff(z.timestamp()))
            }
        }
    }
}

pub struct FirewallSource {
    path: PathBuf,
    key: FileKey,
    data: Data,
    units: usize,
    format: Format,
    clock: Clock,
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
        let format = sniff_format(&head)
            .with_context(|| format!("{}: no known firewall or VPN format", path.display()))?;
        let tz = opts.log_tz.clone().unwrap_or(jiff::tz::TimeZone::UTC);
        let modified = modified
            .unwrap_or_else(jiff::Timestamp::now)
            .to_zoned(tz.clone())
            .date();

        // The last and first dated lines say what the clock must guess.
        let whens = |bytes: &[u8]| -> Vec<When> {
            bytes
                .split(|&b| b == b'\n')
                .filter_map(|l| parse::parse(format, &clean(l)).and_then(|r| r.when))
                .collect()
        };
        let last = whens(tail.as_deref().unwrap_or(&head)).pop();
        let mut no_zone = false;
        let mut no_year = false;
        for w in whens(&head[..head.len().min(16 * 1024)]).iter().chain(&last) {
            if let When::Local { year, .. } = w {
                no_zone = true;
                no_year |= year.is_none();
            }
        }
        let mut end = (modified.year(), modified.month(), modified.day());
        if let Some(When::Local {
            year, month, day, ..
        }) = last
        {
            // Without --log-year: the latest year that does not put the last
            // line after the file's own date.
            let guess = Clock {
                tz: tz.clone(),
                end,
            }
            .year_of(month, day);
            end = (year.or(opts.log_year).unwrap_or(guess), month, day);
        }
        let mut warnings = Vec::new();
        if no_zone && opts.log_tz.is_none() {
            warnings.push(
                "times carry no time zone: read as UTC (set the device's with --log-tz)".into(),
            );
        }
        if no_year && opts.log_year.is_none() {
            warnings.push(format!(
                "times carry no year: the last line is taken as {} from the file's date \
                 (set it with --log-year)",
                end.0
            ));
        }
        drop((head, tail));
        Ok(FirewallSource {
            units: (len as usize).div_ceil(UNIT_BYTES),
            path,
            key,
            data,
            format,
            clock: Clock { tz, end },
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
                if !line.trim_ascii().is_empty() {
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
        let rec = parse::parse(self.format, &text);
        let eid = rec.as_ref().map_or(EID_OTHER, event_id);
        let ts = rec
            .as_ref()
            .and_then(|r| r.when.as_ref())
            .and_then(|w| self.clock.resolve(w));
        if !sink.want_event_id(eid) || !sink.want_time(ts.unwrap_or_default()) {
            return;
        }
        let mut ev = EventView {
            id: EventRef {
                file: self.key,
                record: at,
            },
            ts: ts.unwrap_or_default(),
            event_id: eid,
            channel: Cow::Borrowed(CHANNEL),
            ..EventView::default()
        };
        match rec {
            Some(r) => {
                ev.provider = Cow::Borrowed(r.product);
                ev.computer = r.device;
                ev.fields = r
                    .fields
                    .into_iter()
                    .map(|(name, value)| Field {
                        name,
                        value: Val::Str(value),
                    })
                    .collect();
            }
            None => {
                ev.provider = Cow::Borrowed(self.format.product());
                ev.fields.push(Field {
                    name: Cow::Borrowed("Message"),
                    value: Val::Str(Cow::Borrowed(&text)),
                });
            }
        }
        if ts.is_none() {
            ev.fields.push(Field {
                name: Cow::Borrowed("NoTime"),
                value: Val::Bool(true),
            });
        }
        sink.event(&ev);
    }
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

    fn clock(end: (i16, i8, i8)) -> Clock {
        Clock {
            tz: jiff::tz::TimeZone::UTC,
            end,
        }
    }

    #[test]
    fn a_log_over_new_year_keeps_its_order() {
        let c = clock((2024, 1, 5));
        assert_eq!(c.year_of(12, 31), 2023);
        assert_eq!(c.year_of(1, 1), 2024);
        // Slightly out of order lines stay in the same year.
        assert_eq!(c.year_of(1, 6), 2024);
        assert_eq!(c.year_of(1, 7), 2023);
    }

    #[test]
    fn scopes() {
        for ip in ["10.0.0.1", "172.31.0.1", "100.64.3.4", "fe80::1", "fd00::1", "::ffff:10.0.0.1"] {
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
        for n in ["fw.log", "traffic.log.1", "traffic.log-20240311", "X.SYSLOG", "messages"] {
            assert!(a.maybe_name(Path::new(n)), "{n}");
        }
        for n in ["Security.evtx", "notes.docx", "$MFT", "log"] {
            assert!(!a.maybe_name(Path::new(n)), "{n}");
        }
    }

    /// Lines cut by a unit border come out once, whole.
    #[test]
    fn units_share_no_line() {
        let line = "date=2024-03-11 time=09:00:00 devname=\"FW\" devid=\"FGT1\" tz=\"+0100\" \
                    logid=\"0000000013\" type=\"traffic\" subtype=\"forward\" srcip=10.0.0.1 \
                    dstip=192.0.2.1 action=\"accept\"\n";
        let n = UNIT_BYTES * 3 / line.len();
        let bytes = line.repeat(n).into_bytes();
        let s = FirewallSource::from_bytes("a.log".into(), bytes, &ParseOptions::default()).unwrap();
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
}
