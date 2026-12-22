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
//! holding its text: nothing is dropped.

mod classify;
mod conn;

use std::borrow::Cow;
use std::cell::RefCell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use anyhow::Context;
use forhunt_netlog::time::Stamp;
use forhunt_netlog::{Conn, F};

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

/// `line` as text, without its end.
fn clean(line: &[u8]) -> Cow<'_, str> {
    String::from_utf8_lossy(line.trim_ascii_end())
}

/// True if one of the first lines is a firewall's or a VPN's. One is enough:
/// a syslog server mixes them with the lines of other programs.
fn is_firewall_log(head: &[u8]) -> bool {
    if head.contains(&0) {
        return false;
    }
    let text = String::from_utf8_lossy(head);
    if forhunt_netlog::sniff(&text) {
        return true;
    }
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    // A row of names: a table made by another tool, whose cells may quote
    // such lines.
    let header = lines
        .clone()
        .next()
        .is_none_or(|l| !l.contains(|c: char| c.is_ascii_digit()));
    !header
        && lines
            .by_ref()
            .take(SNIFF_LINES)
            .any(|l| forhunt_netlog::parse(l).is_some())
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

/// Dates the lines that leave out the year or the time zone.
struct Clock {
    tz: jiff::tz::TimeZone,
    /// When the log ends, in seconds since the epoch.
    end: i64,
}

impl Clock {
    fn resolve(&self, s: Stamp) -> Option<Ts> {
        // A log over New Year: December comes before `end`.
        let s = s.with_year(self.end);
        let t = jiff::Timestamp::new(s.utc(), s.nanos as i32).ok()?;
        if s.offset.is_some() {
            return Some(Ts::from_jiff(t));
        }
        let wall = t.to_zoned(jiff::tz::TimeZone::UTC).datetime();
        let z = self.tz.to_ambiguous_zoned(wall).compatible().ok()?;
        Some(Ts::from_jiff(z.timestamp()))
    }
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
        let modified = modified.unwrap_or_else(jiff::Timestamp::now).as_second();
        let tz = opts.log_tz.clone().unwrap_or(jiff::tz::TimeZone::UTC);

        // The first and last lines say what the clock must guess.
        let stamps = |bytes: &[u8]| -> Vec<Stamp> {
            bytes
                .split(|&b| b == b'\n')
                .filter_map(|l| forhunt_netlog::parse(&clean(l))?.stamp)
                .collect()
        };
        let mut seen = stamps(&head[..head.len().min(16 * 1024)]);
        let from = tail.as_deref().unwrap_or(&head);
        let last = stamps(&from[from.len().saturating_sub(16 * 1024)..]).pop();
        seen.extend(last);
        let no_zone = seen.iter().any(|s| s.offset.is_none());
        let no_year = seen.iter().any(|s| !s.year);
        let latest = match opts.log_year {
            // `with_year` allows two days more: the last second of the year.
            Some(y) => jiff::civil::date(y, 12, 29)
                .at(23, 59, 59, 0)
                .to_zoned(jiff::tz::TimeZone::UTC)?
                .timestamp()
                .as_second(),
            None => modified,
        };
        let end = last.map_or(latest, |s| s.with_year(latest).utc());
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
        Ok(FirewallSource {
            units: (len as usize).div_ceil(UNIT_BYTES),
            path,
            key,
            data,
            clock: Clock { tz, end },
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
        let mut rec = forhunt_netlog::parse(&text);
        let eid = rec.as_ref().map_or(EID_OTHER, classify::event_id);
        // A line of another program still has the syslog server's date and host.
        let header = forhunt_netlog::text::header(&text);
        let ts = rec
            .as_ref()
            .map_or(header.stamp, |r| r.stamp)
            .and_then(|s| self.clock.resolve(s));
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
                let openings = self.openings.get_or_init(|| Openings::read(&self.data));
                match openings.outbound(r.get(F::Computer), id, at) {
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
        let (mut provider, mut computer) = ("Unknown".to_string(), header.host.to_string());
        if let Some(r) = rec {
            provider = r.product_name().to_string();
            computer = r.get(F::Computer).to_string();
            fields.extend(r.extra.into_iter().map(|(name, value)| Field {
                name: Cow::Owned(name),
                value: Val::Str(Cow::Owned(value)),
            }));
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
        ] {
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
}
