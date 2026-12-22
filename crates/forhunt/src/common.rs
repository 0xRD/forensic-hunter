//! Plumbing shared by the commands: input discovery, the worker pool,
//! output sinks, progress and run totals.

use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context;
use forhunt_core::artifact::{self, ParseOptions, Source, UnitReport};
use forhunt_core::filter::{FieldCond, Filter, RegexCond, parse_event_ids};
use forhunt_core::id::FileKey;
use forhunt_core::normalize::FieldMap;
use forhunt_core::{Ts, input};

use crate::cli::{Common, FilterArgs};

/// Exit codes (see `forhunt --help`).
pub mod exit {
    pub const ERROR: i32 = 1;
    pub const USAGE: i32 = 2;
    pub const NO_INPUT: i32 = 3;
    pub const CORRUPT: i32 = 4;
}

#[derive(Debug)]
pub struct Fail {
    pub code: i32,
    pub msg: String,
}

impl std::fmt::Display for Fail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for Fail {}

pub fn fail(code: i32, msg: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(Fail {
        code,
        msg: msg.into(),
    })
}

pub struct Ctx {
    pub common: Common,
    pub pool: rayon::ThreadPool,
    pub map: FieldMap,
    pub tz: Option<jiff::tz::TimeZone>,
    pub log_tz: Option<jiff::tz::TimeZone>,
    pub progress: bool,
}

impl Ctx {
    pub fn new(common: &Common) -> anyhow::Result<Ctx> {
        let pool = forhunt_core::engine::build_pool(common.threads, num_cpus::get_physical())?;
        let mut map = FieldMap::default_map().clone();
        if let Some(p) = &common.map {
            let src = std::fs::read_to_string(p)
                .with_context(|| format!("cannot read map {}", p.display()))?;
            map.extend(&src)
                .with_context(|| format!("invalid map {}", p.display()))?;
        }
        let zone = |name: &String| {
            jiff::tz::TimeZone::get(name).with_context(|| format!("unknown time zone `{name}`"))
        };
        let tz = match &common.tz {
            Some(name) if !name.eq_ignore_ascii_case("utc") => Some(zone(name)?),
            _ => None,
        };
        let log_tz = common.log_tz.as_ref().map(zone).transpose()?;
        let progress = !common.no_progress && !common.quiet && io::stderr().is_terminal();
        Ok(Ctx {
            common: common.clone(),
            pool,
            map,
            tz,
            log_tz,
            progress,
        })
    }

    /// Expands paths and opens every input in parallel. Unreadable or
    /// non-artifact files are reported and skipped; byte-identical inputs
    /// (same file key) are opened once.
    fn parse_options(&self) -> ParseOptions {
        ParseOptions {
            validate_checksums: self.common.checksums,
            slow_decoder: self.common.slow_decoder,
            registry_keys: self.common.registry_keys,
            log_tz: self.log_tz.clone(),
            log_year: self.common.log_year,
            key: None,
        }
    }

    /// Opens one file under an explicit key (full-content key fallback).
    pub fn open_keyed(&self, path: &Path, key: FileKey) -> anyhow::Result<Arc<dyn Source>> {
        let o = ParseOptions {
            key: Some(key),
            ..self.parse_options()
        };
        input::open_one(&artifact::registry(), path, &o)
    }

    pub fn open(&self, paths: &[String]) -> anyhow::Result<Inputs> {
        let o = input::open_all(paths, &self.parse_options(), &self.pool)?;
        for w in &o.warnings {
            self.warn(w);
        }
        if o.found == 0 {
            return Err(fail(exit::NO_INPUT, "no input files found"));
        }
        if o.sources.is_empty() {
            return Err(fail(exit::NO_INPUT, "no readable input files"));
        }
        Ok(Inputs {
            sources: o.sources,
            failed: o.failed,
            bytes: o.bytes,
            warnings: o.warnings,
        })
    }

    pub fn warn(&self, msg: &str) {
        if !self.common.quiet {
            let mut e = io::stderr().lock();
            let _ = writeln!(e, "forhunt: warning: {msg}");
        }
    }

    pub fn filter(&self, f: &FilterArgs) -> anyhow::Result<Filter> {
        let ts = |s: &Option<String>, what: &str| -> anyhow::Result<Option<Ts>> {
            match s {
                None => Ok(None),
                Some(s) => Ts::parse(s).map(Some).ok_or_else(|| {
                    anyhow::anyhow!(
                        "--{what} `{s}`: not a valid time (use ISO 8601, e.g. 2024-05-01T10:00:00Z)"
                    )
                }),
            }
        };
        let fields: Vec<FieldCond> = f
            .field
            .iter()
            .map(|s| FieldCond::parse(s))
            .collect::<anyhow::Result<_>>()?;
        let regexes: Vec<RegexCond> = f
            .regex
            .iter()
            .map(|s| RegexCond::parse(s))
            .collect::<anyhow::Result<_>>()?;
        // `--computer "$HOST"` with `HOST` unset must not search every host.
        for (flag, list) in [("channel", &f.channel), ("computer", &f.computer)] {
            if list
                .iter()
                .any(|v| v.split(',').all(|p| p.trim().is_empty()))
            {
                return Err(fail(exit::USAGE, format!("--{flag} is empty")));
            }
        }
        // A short name matches nothing, and `!~` is then true on every event.
        let names = fields
            .iter()
            .map(|c| c.name.as_str())
            .chain(regexes.iter().filter_map(|r| r.field.as_deref()));
        for name in names {
            let full = self.map.full_fields(name);
            if !full.is_empty() {
                self.warn(&format!(
                    "`{name}` is a short output name, filters need the field name: {}",
                    full.join(", ")
                ));
            }
        }
        Ok(Filter::new()
            .event_ids(parse_event_ids(&f.event_id)?)
            .channels(f.channel.clone())
            .computers(f.computer.clone())
            .time(ts(&f.since, "since")?, ts(&f.until, "until")?)
            .fields(fields)
            .regexes(regexes))
    }

    pub fn writer(
        &self,
        format: crate::cli::OutFormat,
        out: &crate::cli::OutputArgs,
    ) -> forhunt_output::Writer<'_> {
        forhunt_output::Writer::new(
            format.into(),
            forhunt_output::WriteOptions {
                tz: self.tz.clone(),
                max_value_len: out.max_value_len,
                all_fields: out.all_fields,
                only: out.fields.clone(),
            },
            &self.map,
        )
    }
}

pub struct Inputs {
    pub sources: Vec<Arc<dyn Source>>,
    pub failed: usize,
    pub bytes: u64,
    /// What went wrong while opening, already sent to stderr (unless `-q`).
    pub warnings: Vec<String>,
}

/// Totals over a run, updated from the consumer thread.
#[derive(Debug, Default)]
pub struct Totals {
    pub records: u64,
    pub bad_records: u64,
    pub bad_units: u64,
    pub matched: u64,
    pub fast_units: u64,
    pub units: u64,
    pub errors: Vec<String>,
    /// Messages left out of `errors`.
    pub more_errors: u64,
}

impl Totals {
    const MAX_ERRORS: usize = 20;

    pub fn add(&mut self, path: &Path, rep: &UnitReport) {
        self.records += rep.records;
        self.bad_records += rep.bad_records;
        if rep.bad_unit {
            self.bad_units += 1;
        }
        self.units += 1;
        if rep.fast {
            self.fast_units += 1;
        }
        for e in &rep.errors {
            if self.errors.len() < Self::MAX_ERRORS {
                self.errors.push(format!("{}: {e}", path.display()));
            } else {
                self.more_errors += 1;
            }
        }
    }

    pub fn corrupt(&self) -> bool {
        self.bad_records > 0 || self.bad_units > 0
    }

    /// Reports errors and the run summary on stderr; enforces `--strict`.
    pub fn finish(
        &self,
        ctx: &Ctx,
        inputs: &Inputs,
        started: Instant,
        what: &str,
    ) -> anyhow::Result<()> {
        if !ctx.common.quiet {
            let mut e = io::stderr().lock();
            for msg in &self.errors {
                let _ = writeln!(e, "forhunt: corrupt: {msg}");
            }
            if self.more_errors > 0 {
                let _ = writeln!(e, "forhunt: corrupt: {} more not shown", self.more_errors);
            }
            let secs = started.elapsed().as_secs_f64().max(1e-9);
            let mb = inputs.bytes as f64 / (1024.0 * 1024.0);
            let _ = writeln!(
                e,
                "forhunt: {} files, {:.1} MiB, {} events, {} {what}, {} bad chunks, {} bad records, {:.2}s ({:.0} MiB/s, {:.0} events/s)",
                inputs.sources.len(),
                mb,
                self.records,
                self.matched,
                self.bad_units,
                self.bad_records,
                secs,
                mb / secs,
                self.records as f64 / secs
            );
            if std::env::var_os("FORHUNT_DEBUG").is_some() {
                let _ = writeln!(
                    e,
                    "forhunt: debug: {} of {} chunks on the fast path",
                    self.fast_units, self.units
                );
            }
        }
        if ctx.common.strict && self.corrupt() {
            return Err(fail(
                exit::CORRUPT,
                format!(
                    "--strict: {} bad chunks, {} bad records",
                    self.bad_units, self.bad_records
                ),
            ));
        }
        if inputs.failed > 0 && ctx.common.strict {
            return Err(fail(
                exit::CORRUPT,
                format!("--strict: {} unreadable input files", inputs.failed),
            ));
        }
        Ok(())
    }
}

/// Resolves `p` to an absolute path with symlinks followed as far as the
/// path exists; the part that does not exist yet is appended as is, so the
/// answer is right for a file or directory about to be created.
fn resolve_future(p: &Path) -> std::path::PathBuf {
    use std::path::Component;
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    };
    let mut out = std::path::PathBuf::new();
    for c in abs.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            c => {
                out.push(c);
                if let Ok(real) = out.canonicalize() {
                    out = real;
                }
            }
        }
    }
    out
}

#[cfg(unix)]
fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(x), Ok(y)) => x.dev() == y.dev() && x.ino() == y.ino(),
        _ => false,
    }
}

#[cfg(not(unix))]
fn same_file(_: &Path, _: &Path) -> bool {
    false
}

/// Refuses an output (`-o` file or `--output-dir`) that lies inside the
/// evidence, so that a run can never alter or add to what it reads.
///
/// The evidence is every file or directory named in `evidence` (a directory
/// counts with everything under it) and every file in `files` (the inputs
/// that were actually opened, which also covers globs and links met during
/// a walk). An existing file that is itself an artifact is refused wherever it
/// is: the log next to the one that was named, the `.LOG1` of a hive. Paths are compared after resolving symlinks, and an output that
/// is a hard link to an input is refused too. `-` (stdout) is always fine.
pub fn guard_output(output: &Path, evidence: &[String], files: &[&Path]) -> anyhow::Result<()> {
    if output.as_os_str() == "-" {
        return Ok(());
    }
    let out = resolve_future(output);
    let mut roots: Vec<std::path::PathBuf> = evidence
        .iter()
        .map(Path::new)
        .filter(|p| p.is_dir() || p.is_file())
        .map(resolve_future)
        .collect();
    roots.extend(files.iter().map(|p| resolve_future(p)));
    let hit = roots
        .iter()
        .find(|r| out.starts_with(r))
        .cloned()
        .or_else(|| {
            files
                .iter()
                .find(|f| same_file(output, f))
                .map(|f| f.to_path_buf())
        });
    if hit.is_none() && is_evidence(output) {
        return Err(fail(
            exit::USAGE,
            format!(
                "refusing to overwrite {}: it is a log or another artifact; choose another output",
                output.display()
            ),
        ));
    }
    match hit {
        Some(r) => Err(fail(
            exit::USAGE,
            format!(
                "refusing to write {} inside the evidence ({}); choose an output outside it",
                output.display(),
                r.display()
            ),
        )),
        None => Ok(()),
    }
}

/// An existing file that forhunt could read, or the transaction log of a hive.
fn is_evidence(p: &Path) -> bool {
    use std::io::Read;
    // Not a pipe or a terminal, which would block.
    if !std::fs::metadata(p).is_ok_and(|m| m.is_file()) {
        return false;
    }
    let mut head = Vec::new();
    let read = std::fs::File::open(p).and_then(|f| f.take(8192).read_to_end(&mut head));
    if read.is_err() || head.starts_with(b"regf") {
        return true;
    }
    // An earlier output of forhunt may quote firewall lines.
    let own = head.starts_with(b"{") || head.starts_with(b"RecordNumber,");
    artifact::registry()
        .iter()
        .any(|a| a.sniff(&head) && !(own && a.name() == "firewall"))
}

/// Opens the output: a file or stdout, with a large buffer.
pub fn output(path: &str) -> anyhow::Result<Box<dyn Write>> {
    const BUF: usize = 1 << 20;
    if path == "-" {
        Ok(Box::new(io::BufWriter::with_capacity(
            BUF,
            io::stdout().lock(),
        )))
    } else {
        let f = std::fs::File::create(path).with_context(|| format!("cannot create {path}"))?;
        Ok(Box::new(io::BufWriter::with_capacity(BUF, f)))
    }
}

/// Writes all of `buf`, treating a closed pipe (`| head`) as a normal stop.
pub fn write_out(w: &mut dyn Write, buf: &[u8]) -> anyhow::Result<bool> {
    match w.write_all(buf) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(e) => Err(e.into()),
    }
}

pub fn flush(w: &mut dyn Write) -> anyhow::Result<()> {
    match w.flush() {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e.into()),
        _ => Ok(()),
    }
}

/// A throttled progress line on stderr, driven by bytes of input processed.
pub struct Progress {
    enabled: bool,
    total: u64,
    done: AtomicU64,
    started: Instant,
    last: std::sync::Mutex<Instant>,
}

impl Progress {
    pub fn new(enabled: bool, total: u64) -> Self {
        let now = Instant::now();
        Progress {
            enabled,
            total,
            done: AtomicU64::new(0),
            started: now,
            last: std::sync::Mutex::new(now),
        }
    }

    pub fn add(&self, bytes: u64, events: u64) {
        if !self.enabled {
            return;
        }
        let done = self.done.fetch_add(bytes, Ordering::Relaxed) + bytes;
        let mut last = self.last.lock().unwrap();
        if last.elapsed() < Duration::from_millis(250) {
            return;
        }
        *last = Instant::now();
        let secs = self.started.elapsed().as_secs_f64().max(1e-9);
        let pct = if self.total > 0 {
            done as f64 * 100.0 / self.total as f64
        } else {
            100.0
        };
        let _ = write!(
            io::stderr(),
            "\r\x1b[2Kforhunt: {:5.1}% {:>8.1} MiB  {:>6.0} MiB/s  {} events in last unit",
            pct,
            done as f64 / 1048576.0,
            done as f64 / 1048576.0 / secs,
            events
        );
    }

    pub fn clear(&self) {
        if self.enabled {
            let _ = write!(io::stderr(), "\r\x1b[2K");
        }
    }
}

/// Size of one unit, for progress accounting.
pub fn unit_bytes(src: &dyn Source) -> u64 {
    let u = src.units().max(1) as u64;
    src.byte_len() / u
}

/// Folds host-name variants into one entry: a short name (`AD01`) goes into
/// the single FQDN that extends it (`AD01.corp.local`), and names differing
/// only in case are merged. Windows writes both forms (Application events
/// often carry the NetBIOS name), and they are one machine.
pub fn merge_host_aliases(hosts: &mut std::collections::HashMap<String, u64>) {
    use std::collections::HashMap;
    // Linear: one lowercase key per name, then one lookup per short name.
    let mut by_lower: HashMap<String, Vec<String>> = HashMap::new();
    for n in hosts.keys() {
        by_lower
            .entry(n.to_lowercase())
            .or_default()
            .push(n.clone());
    }
    // Case variants: keep the greatest spelling.
    for names in by_lower.values_mut() {
        names.sort();
        let keep = names.pop().expect("non-empty");
        for n in names.drain(..) {
            if let Some(c) = hosts.remove(&n) {
                *hosts.entry(keep.clone()).or_default() += c;
            }
        }
        names.push(keep);
    }
    // Short names: into the FQDN that extends them, when unambiguous.
    let lower: Vec<&str> = by_lower.keys().map(String::as_str).collect();
    for (short, fqdn) in short_name_targets(&lower) {
        let (short, fqdn) = (by_lower[short][0].clone(), by_lower[fqdn][0].clone());
        if let Some(c) = hosts.remove(&short) {
            *hosts.entry(fqdn).or_default() += c;
        }
    }
}

/// For lowercase host names: each short name (no dot) paired with the
/// single FQDN whose first label it is (`ad01` -> `ad01.corp.local`); a
/// short name matching several FQDNs is left alone. Linear.
pub fn short_name_targets<'a>(lower: &[&'a str]) -> Vec<(&'a str, &'a str)> {
    use std::collections::HashMap;
    let mut fqdn_by_label: HashMap<&str, Vec<&str>> = HashMap::new();
    for n in lower {
        if let Some((label, _)) = n.split_once('.') {
            fqdn_by_label.entry(label).or_default().push(n);
        }
    }
    lower
        .iter()
        .filter(|n| !n.is_empty() && !n.contains('.'))
        .filter_map(|n| match fqdn_by_label.get(n).map(Vec::as_slice) {
            Some([fqdn]) => Some((*n, *fqdn)),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod host_tests {
    use super::merge_host_aliases;

    #[test]
    fn folds_short_names_into_fqdn() {
        let mut h: std::collections::HashMap<String, u64> = [
            ("AD01.corp.local".to_string(), 10),
            ("AD01".to_string(), 1),
            ("PC01.corp.local".to_string(), 5),
            ("WS9".to_string(), 2),
        ]
        .into();
        merge_host_aliases(&mut h);
        assert_eq!(h.len(), 3);
        assert_eq!(h["AD01.corp.local"], 11);
        assert_eq!(h["WS9"], 2);
        // Ambiguous short name (two domains): left alone.
        let mut h: std::collections::HashMap<String, u64> = [
            ("DC.a.local".to_string(), 1),
            ("DC.b.local".to_string(), 1),
            ("DC".to_string(), 1),
        ]
        .into();
        merge_host_aliases(&mut h);
        assert_eq!(h.len(), 3);
        // Case variants become one entry.
        let mut h: std::collections::HashMap<String, u64> =
            [("ws1.corp".to_string(), 1), ("WS1.corp".to_string(), 2)].into();
        merge_host_aliases(&mut h);
        assert_eq!(h.values().copied().collect::<Vec<_>>(), vec![3]);
        // Many hosts stay fast (linear).
        let mut h: std::collections::HashMap<String, u64> = (0..50_000)
            .map(|i| (format!("H{i}.corp.local"), 1))
            .collect();
        h.extend((0..50_000).map(|i| (format!("H{i}"), 1)));
        let t = std::time::Instant::now();
        merge_host_aliases(&mut h);
        assert_eq!(h.len(), 50_000);
        assert!(t.elapsed().as_secs() < 5);
    }
}

#[cfg(test)]
mod guard_tests {
    use super::guard_output;

    #[test]
    fn refuses_outputs_inside_the_evidence() {
        let d = tempfile::tempdir().unwrap();
        let ev = d.path().join("ev");
        std::fs::create_dir_all(ev.join("sub")).unwrap();
        let f = ev.join("sub/a.evtx");
        std::fs::write(&f, b"x").unwrap();
        let evs = vec![ev.to_string_lossy().into_owned()];
        let refused = |o: &std::path::Path| guard_output(o, &evs, &[f.as_path()]).is_err();
        assert!(refused(&ev.join("out.jsonl")));
        assert!(refused(&ev.join("new/deeper/out.jsonl")));
        assert!(refused(&ev.join("sub/../out.jsonl")));
        assert!(refused(&f));
        assert!(refused(&ev));
        assert!(!refused(&d.path().join("out.jsonl")));
        assert!(!refused(&d.path().join("ev2/out.jsonl")));
        assert!(!refused(std::path::Path::new("-")));
        // Not named, but evidence all the same.
        let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/");
        for n in ["synthetic/System.evtx", "firewall/HQ/fortigate.log"] {
            let copy = d.path().join("copy");
            std::fs::copy(format!("{fixtures}{n}"), &copy).unwrap();
            assert!(refused(&copy), "{n}");
        }
        std::fs::write(d.path().join("SOFTWARE.LOG1"), b"regf....").unwrap();
        assert!(refused(&d.path().join("SOFTWARE.LOG1")));
        std::fs::write(d.path().join("out.jsonl"), b"{\"id\":1}").unwrap();
        assert!(!refused(&d.path().join("out.jsonl")));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&ev, d.path().join("link")).unwrap();
            assert!(refused(&d.path().join("link/out.jsonl")));
            std::fs::hard_link(&f, d.path().join("hard")).unwrap();
            assert!(refused(&d.path().join("hard")));
        }
    }
}
