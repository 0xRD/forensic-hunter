//! `checklist`: evaluates every check of the skill's detection checklists in
//! a single pass over the evidence and pre-fills the checklist status.
//!
//! Each `forhunt search` query of a check is evaluated with its own channel,
//! event ids and fields. A query is *covered* when the evidence holds events
//! of its source that also carry the fields it tests (4688 without
//! command-line auditing does not cover a `CommandLine~` query). Any match
//! gives `HIT?` (to be confirmed by the analyst, with match counts and sample
//! event ids); no match on covered queries gives `NO_HIT`; nothing covered
//! gives `LOG_SOURCE_MISSING`. A clean answer from a damaged file says so
//! (`PARTIAL SOURCE`), and so does the head of the report. Queries using `stats`/`timeline`, and judgement
//! calls (thresholds, correlations, `NOT_APPLICABLE`), stay with the analyst.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use anyhow::Context;
use clap::Parser;
use forhunt_core::artifact::{Sink, UnitReport};
use forhunt_core::engine::Engine;
use forhunt_core::normalize::channel_matches;
use forhunt_core::{EventRef, EventView, Filter, Ts};
use serde::{Deserialize, Serialize};

use crate::cli::{ChecklistArgs, ChecklistFormat, Cli, Cmd};
use crate::common::{self, Ctx, Totals};

#[derive(Deserialize)]
struct File {
    /// Oldest forhunt release these checklists work with.
    #[serde(default)]
    min_forhunt: Option<String>,
    checks: Vec<Check>,
}

#[derive(Deserialize, Clone)]
struct Check {
    id: String,
    title: String,
    tactic: String,
    channels: Vec<String>,
    event_ids: Vec<u32>,
    #[serde(default)]
    forhunt: Vec<String>,
    #[serde(default)]
    severity: Option<String>,
    #[serde(default)]
    verified: bool,
    /// The event is always written when it happens: with its channel
    /// present, not seeing it is a `NO_HIT`, not a coverage gap.
    #[serde(default)]
    absence_is_no_hit: bool,
}

struct Query {
    text: String,
    filter: Option<Filter>,
}

/// Splits a command line like a POSIX shell (quotes and backslashes).
fn shell_split(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                in_word = true;
                for d in chars.by_ref() {
                    if d == '\'' {
                        break;
                    }
                    cur.push(d);
                }
            }
            '"' => {
                in_word = true;
                while let Some(d) = chars.next() {
                    match d {
                        '"' => break,
                        '\\' if matches!(chars.peek(), Some('"' | '\\' | '$' | '`')) => {
                            cur.push(chars.next().unwrap_or('\\'))
                        }
                        _ => cur.push(d),
                    }
                }
            }
            '\\' => {
                in_word = true;
                if let Some(d) = chars.next() {
                    cur.push(d);
                }
            }
            c if c.is_whitespace() => {
                if in_word {
                    out.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            _ => {
                in_word = true;
                cur.push(c);
            }
        }
    }
    if in_word {
        out.push(cur);
    }
    out
}

/// What a query line of a check is to the sweep.
enum Compiled {
    /// A `forhunt search` the sweep evaluates.
    Search(Filter),
    /// Left to the analyst: `stats` / `timeline`, or a pivot with example
    /// values to replace.
    Manual,
    /// A `forhunt search` this forhunt cannot parse: checklists written for
    /// a later release, or a mistake in the checklist.
    Invalid(String),
}

/// Compiles a `forhunt search ...` line into a filter; other commands
/// (stats, timeline) are left to the analyst.
fn compile(ctx: &Ctx, text: &str) -> Compiled {
    let mut argv = shell_split(text);
    // Drop pipes and redirections.
    if let Some(i) = argv.iter().position(|a| a == "|" || a == ">") {
        argv.truncate(i);
    }
    if argv.first().map(String::as_str) != Some("forhunt")
        || argv.get(1).map(String::as_str) != Some("search")
    {
        return Compiled::Manual;
    }
    if argv.iter().any(|a| is_placeholder(a)) {
        return Compiled::Manual;
    }
    for a in argv.iter_mut().skip(2) {
        if a.starts_with('<') && a.ends_with('>') {
            *a = ".".into();
        }
    }
    let first_line = |e: String| e.lines().next().unwrap_or_default().to_string();
    match Cli::try_parse_from(&argv) {
        Ok(Cli {
            cmd: Cmd::Search(s),
        }) => match ctx.filter(&s.filter) {
            Ok(f) => Compiled::Search(f),
            Err(e) => Compiled::Invalid(first_line(format!("{e:#}"))),
        },
        Ok(_) => Compiled::Manual,
        Err(e) => Compiled::Invalid(first_line(e.to_string())),
    }
}

/// `a.b.c` as numbers; a pre-release suffix (`-rc1`) is ignored.
fn version_triple(v: &str) -> Option<[u64; 3]> {
    let core = v.trim().trim_start_matches('v');
    let core = core.split(['-', '+']).next()?;
    let mut it = core.split('.').map(|p| p.parse::<u64>().ok());
    let t = [it.next()??, it.next()??, it.next()??];
    it.next().is_none().then_some(t)
}

/// Checklists name the oldest forhunt that understands all their queries.
/// An older one would leave the newer queries out without a word, and a
/// check that was never run would read as `REVIEW` or `NO_HIT`.
fn require_version(min: Option<&str>, own: &str) -> anyhow::Result<()> {
    let Some(min) = min else {
        return Ok(());
    };
    let need = version_triple(min).ok_or_else(|| {
        common::fail(
            common::exit::USAGE,
            format!("checklists: min_forhunt `{min}` is not a version"),
        )
    })?;
    if version_triple(own).is_some_and(|have| have < need) {
        return Err(common::fail(
            common::exit::USAGE,
            format!(
                "these checklists need forhunt {min} or later, this is forhunt {own}: update \
                 forhunt (`brew upgrade 0xrd/tap/forhunt`, or the skill's scripts/install.sh) \
                 or use the checklists released with {own}"
            ),
        ));
    }
    Ok(())
}

/// A query's own `--channel` / `--event-id` win; what it leaves out comes
/// from its check, so `-f TargetUserName~x` alone stays within the check's
/// source instead of matching every event. The check's event ids say nothing
/// about another channel: a query on `UsnJrnl` in a check on `MFT` reads all
/// of it when it names no id.
fn scope(f: Filter, c: &Check) -> Filter {
    let f = if f.channel_list().is_empty() {
        f.channels(c.channels.clone())
    } else {
        f
    };
    let same = f
        .channel_list()
        .iter()
        .any(|a| c.channels.iter().any(|b| same_channel(a, b)));
    if same && f.event_id_list().is_none() {
        f.event_ids(c.event_ids.clone())
    } else {
        f
    }
}

fn same_channel(a: &str, b: &str) -> bool {
    channel_matches(a, b) || channel_matches(b, a)
}

/// Pivot queries carry example values to replace with case data
/// (documentation IPs, sample accounts, fixed time windows): a sweep cannot
/// evaluate them, and a miss on them would read as a false `NO_HIT`.
fn is_placeholder(arg: &str) -> bool {
    const EXAMPLES: [&str; 7] = [
        "192.0.2.",
        "198.51.100.",
        "203.0.113.",
        "example.com",
        "example.local",
        "jdoe",
        "--since",
    ];
    let a = arg.to_ascii_lowercase();
    EXAMPLES.iter().any(|e| a.contains(e)) || a.starts_with("--until")
}

#[derive(Default, Clone)]
struct Counts {
    /// Events of the check's declared channels and event ids.
    source: u64,
    /// Per query: events of its source; of those, with its fields; matches.
    q_source: Vec<u64>,
    q_covered: Vec<u64>,
    hits: Vec<u64>,
    samples: Vec<Vec<(Ts, EventRef)>>,
}

struct Part {
    counts: Vec<Counts>,
    channels: Channels,
}

/// The channels met, each with the times of its first and last event.
#[derive(Default)]
struct Channels {
    list: Vec<(String, Ts, Ts)>,
    last: usize,
}

impl Channels {
    fn add(&mut self, name: &str, first: Ts, last: Ts) {
        // Events of a channel come in a row: look at the previous one first.
        if self.list.get(self.last).is_none_or(|c| c.0 != name) {
            self.last = match self.list.iter().position(|c| c.0 == name) {
                Some(i) => i,
                None => {
                    self.list.push((name.to_string(), first, last));
                    self.list.len() - 1
                }
            };
        }
        let c = &mut self.list[self.last];
        c.1 = c.1.min(first);
        c.2 = c.2.max(last);
    }

    /// First and last event of the channels `want` names.
    fn span(&self, want: &[String]) -> Option<(Ts, Ts)> {
        self.list
            .iter()
            .filter(|(c, ..)| want.iter().any(|w| channel_matches(w, c)))
            .map(|(_, a, b)| (*a, *b))
            .reduce(|x, y| (x.0.min(y.0), x.1.max(y.1)))
    }
}

struct PartSink<'a> {
    checks: &'a [Check],
    queries: &'a [Vec<Query>],
    by_eid: &'a HashMap<u32, Vec<usize>>,
    /// Compiled queries by event id, and those without event ids.
    q_by_eid: &'a HashMap<u32, Vec<(usize, usize)>>,
    q_any: &'a [(usize, usize)],
    window: &'a Filter,
    part: &'a mut Part,
}

impl Sink for PartSink<'_> {
    fn event(&mut self, ev: &EventView<'_>) {
        self.part.channels.add(&ev.channel, ev.ts, ev.ts);
        let in_window = self.window.want_time(ev.ts);
        if let Some(idx) = self.by_eid.get(&ev.event_id) {
            for &ci in idx {
                let c = &self.checks[ci];
                if c.channels.iter().any(|ch| channel_matches(ch, &ev.channel)) {
                    self.part.counts[ci].source += 1;
                }
            }
        }
        let qs = self
            .q_by_eid
            .get(&ev.event_id)
            .map(Vec::as_slice)
            .unwrap_or_default();
        for &(ci, qi) in qs.iter().chain(self.q_any) {
            let Some(f) = &self.queries[ci][qi].filter else {
                continue;
            };
            if !f.matches_source(ev) {
                continue;
            }
            let k = &mut self.part.counts[ci];
            k.q_source[qi] += 1;
            if f.fields_present(ev) {
                k.q_covered[qi] += 1;
            }
            if in_window && f.matches(ev) {
                k.hits[qi] += 1;
                let s = &mut k.samples[qi];
                s.push((ev.ts, ev.id));
                if s.len() > 6 {
                    s.sort();
                    s.truncate(3);
                }
            }
        }
    }
}

#[derive(Serialize)]
struct QueryResult {
    query: String,
    evaluated: bool,
    /// Events of the query's channel / event ids, and of those, the ones
    /// carrying every field it tests (0: the query cannot match here).
    source_events: u64,
    covered_events: u64,
    matches: u64,
    samples: Vec<String>,
    /// How the log of the query sits outside the asked window, if it does.
    #[serde(skip_serializing_if = "Option::is_none")]
    outside_window: Option<String>,
}

#[derive(Serialize)]
struct CheckResult {
    id: String,
    title: String,
    tactic: String,
    channels: Vec<String>,
    event_ids: Vec<u32>,
    severity: Option<String>,
    verified: bool,
    status: String,
    source_events: u64,
    /// Damaged files that hold the logs of this check: what was lost there
    /// could have matched.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    partial_source: Vec<String>,
    queries: Vec<QueryResult>,
}

/// What the run could not read, for the head of the report.
struct Reading {
    files: usize,
    events: u64,
    failed: usize,
    damaged: Vec<String>,
    bad_units: u64,
    bad_records: u64,
    problems: Vec<String>,
}

pub fn run(a: ChecklistArgs) -> anyhow::Result<()> {
    let ctx = Ctx::new(&a.common)?;
    let started = Instant::now();
    let text = std::fs::read_to_string(&a.checks)
        .with_context(|| format!("cannot read {}", a.checks.display()))?;
    let file: File = serde_json::from_str(&text)
        .with_context(|| format!("invalid checklists file {}", a.checks.display()))?;
    require_version(file.min_forhunt.as_deref(), env!("CARGO_PKG_VERSION"))?;
    let mut tactics: Vec<&str> = file.checks.iter().map(|c| c.tactic.as_str()).collect();
    tactics.sort_unstable();
    tactics.dedup();
    if let Some(t) = a
        .tactic
        .iter()
        .find(|t| !tactics.iter().any(|k| k.eq_ignore_ascii_case(t)))
    {
        return Err(common::fail(
            common::exit::USAGE,
            format!("--tactic `{t}`: unknown; one of {}", tactics.join(", ")),
        ));
    }
    let checks: Vec<Check> = file
        .checks
        .into_iter()
        .filter(|c| {
            a.tactic.is_empty() || a.tactic.iter().any(|t| t.eq_ignore_ascii_case(&c.tactic))
        })
        .collect();
    // A query that does not parse is never silently skipped.
    let mut invalid: Vec<String> = Vec::new();
    let queries: Vec<Vec<Query>> = checks
        .iter()
        .map(|c| {
            c.forhunt
                .iter()
                .map(|t| Query {
                    text: t.clone(),
                    filter: match compile(&ctx, t) {
                        Compiled::Search(f) => Some(scope(f, c)),
                        Compiled::Manual => None,
                        Compiled::Invalid(why) => {
                            invalid.push(format!("{}: `{t}`: {why}", c.id));
                            None
                        }
                    },
                })
                .collect()
        })
        .collect();
    for (i, msg) in invalid.iter().enumerate() {
        if i == 5 {
            ctx.warn(&format!("... and {} more", invalid.len() - 5));
            break;
        }
        ctx.warn(&format!("query not understood, left for review: {msg}"));
    }
    if !invalid.is_empty() {
        ctx.warn(&format!(
            "{} checklist queries were not run: this forhunt ({}) may be older than the checklists",
            invalid.len(),
            env!("CARGO_PKG_VERSION")
        ));
    }
    let mut by_eid: HashMap<u32, Vec<usize>> = HashMap::new();
    for (i, c) in checks.iter().enumerate() {
        for e in &c.event_ids {
            by_eid.entry(*e).or_default().push(i);
        }
    }
    for v in by_eid.values_mut() {
        v.dedup();
    }
    let mut q_by_eid: HashMap<u32, Vec<(usize, usize)>> = HashMap::new();
    let mut q_any: Vec<(usize, usize)> = Vec::new();
    for (ci, qs) in queries.iter().enumerate() {
        for (qi, q) in qs.iter().enumerate() {
            match q.filter.as_ref().map(Filter::event_id_list) {
                None => {}
                Some(None) => q_any.push((ci, qi)),
                Some(Some(ids)) => {
                    for e in ids {
                        q_by_eid.entry(*e).or_default().push((ci, qi));
                    }
                }
            }
        }
    }
    let window = ctx.filter(&crate::cli::FilterArgs {
        since: a.since.clone(),
        until: a.until.clone(),
        ..Default::default()
    })?;
    let inputs = ctx.open(&a.paths)?;
    {
        let mut files: Vec<&std::path::Path> = inputs.sources.iter().map(|s| s.path()).collect();
        files.push(&a.checks);
        common::guard_output(std::path::Path::new(&a.output), &a.paths, &files)?;
    }
    let progress = common::Progress::new(ctx.progress, inputs.bytes);
    let empty = || Part {
        counts: queries
            .iter()
            .map(|q| Counts {
                source: 0,
                q_source: vec![0; q.len()],
                q_covered: vec![0; q.len()],
                hits: vec![0; q.len()],
                samples: vec![Vec::new(); q.len()],
            })
            .collect(),
        channels: Channels::default(),
    };
    let mut total = empty();
    // Per input: its channels, and whether something in it was unreadable.
    let mut by_file: Vec<(BTreeSet<String>, bool)> = vec![Default::default(); inputs.sources.len()];
    let mut totals = Totals::default();
    let stop = AtomicBool::new(false);
    Engine::new(&ctx.pool).run(
        &inputs.sources,
        &stop,
        |u, src| {
            let mut part = empty();
            let rep: UnitReport = {
                let mut sink = PartSink {
                    checks: &checks,
                    queries: &queries,
                    by_eid: &by_eid,
                    q_by_eid: &q_by_eid,
                    q_any: &q_any,
                    window: &window,
                    part: &mut part,
                };
                src.parse_unit(u.unit, &mut sink)
            };
            progress.add(common::unit_bytes(src), rep.records);
            (part, rep)
        },
        |u, (part, rep)| {
            totals.add(inputs.sources[u.source].path(), &rep);
            let file = &mut by_file[u.source];
            file.1 |= rep.bad_unit || rep.bad_records > 0 || !rep.errors.is_empty();
            for (name, first, last) in part.channels.list {
                total.channels.add(&name, first, last);
                file.0.insert(name);
            }
            for (t, p) in total.counts.iter_mut().zip(part.counts) {
                t.source += p.source;
                for (qi, h) in p.hits.iter().enumerate() {
                    t.hits[qi] += h;
                    t.q_source[qi] += p.q_source[qi];
                    t.q_covered[qi] += p.q_covered[qi];
                }
                for (qi, s) in p.samples.into_iter().enumerate() {
                    t.samples[qi].extend(s);
                    t.samples[qi].sort();
                    t.samples[qi].truncate(3);
                }
            }
        },
    );
    progress.clear();

    let damaged: BTreeMap<String, &BTreeSet<String>> = inputs
        .sources
        .iter()
        .zip(&by_file)
        .filter(|(_, (_, bad))| *bad)
        .map(|(s, (channels, _))| (s.path().display().to_string(), channels))
        .collect();
    let results: Vec<CheckResult> = checks
        .iter()
        .zip(&queries)
        .zip(&total.counts)
        .map(|((c, qs), k)| {
            // NO_HIT only when every query was evaluated: a check whose
            // pivot or stats/timeline queries were skipped needs review.
            let all_eval = !qs.is_empty() && qs.iter().all(|q| q.filter.is_some());
            let hit = k.hits.iter().any(|h| *h > 0);
            // A log that starts after the asked window says nothing about it.
            let outside: Vec<Option<(bool, String)>> = qs
                .iter()
                .map(|q| {
                    let span = total.channels.span(q.filter.as_ref()?.channel_list())?;
                    outside_window(&window, span)
                })
                .collect();
            let after = |qi: usize| matches!(outside[qi], Some((true, _)));
            let covered = (0..qs.len()).any(|qi| k.q_covered[qi] > 0 && !after(qi));
            let too_late = !qs.is_empty()
                && (0..qs.len()).all(|qi| after(qi) || k.q_covered[qi] == 0)
                && (0..qs.len()).any(after);
            // Every log the check reads is there: silence is an answer.
            let silence = c.absence_is_no_hit
                && qs
                    .iter()
                    .filter_map(|q| q.filter.as_ref())
                    .flat_map(Filter::channel_list)
                    .chain(&c.channels)
                    .all(|ch| total.channels.span(std::slice::from_ref(ch)).is_some())
                && !(0..qs.len()).any(after);
            let any_eval = qs.iter().any(|q| q.filter.is_some());
            let status = if hit {
                "HIT?"
            } else if silence {
                "NO_HIT"
            } else if c.absence_is_no_hit && k.source == 0 && !too_late {
                // One of its logs is there and silent, another is missing.
                if total.channels.span(&c.channels).is_some() && all_eval {
                    "REVIEW"
                } else {
                    "LOG_SOURCE_MISSING"
                }
            } else if too_late {
                "LOG_SOURCE_MISSING"
            } else if k.source == 0 && !covered {
                "LOG_SOURCE_MISSING"
            } else if any_eval && !covered && all_eval {
                // Source events exist but none carries the tested fields.
                "LOG_SOURCE_MISSING"
            } else if all_eval {
                "NO_HIT"
            } else {
                "REVIEW"
            };
            let partial_source = damaged
                .iter()
                .filter(|(_, channels)| {
                    qs.iter()
                        .filter_map(|q| q.filter.as_ref())
                        .flat_map(Filter::channel_list)
                        .chain(&c.channels)
                        .any(|w| channels.iter().any(|ch| channel_matches(w, ch)))
                })
                .map(|(path, _)| path.clone())
                .collect();
            CheckResult {
                partial_source,
                id: c.id.clone(),
                title: c.title.clone(),
                tactic: c.tactic.clone(),
                channels: c.channels.clone(),
                event_ids: c.event_ids.clone(),
                severity: c.severity.clone(),
                verified: c.verified,
                status: status.into(),
                source_events: k.source,
                queries: qs
                    .iter()
                    .enumerate()
                    .map(|(qi, q)| QueryResult {
                        query: q.text.clone(),
                        evaluated: q.filter.is_some(),
                        source_events: k.q_source[qi],
                        covered_events: k.q_covered[qi],
                        matches: k.hits[qi],
                        samples: k.samples[qi].iter().map(|(_, id)| id.to_string()).collect(),
                        outside_window: outside[qi].as_ref().map(|(_, why)| why.clone()),
                    })
                    .collect(),
            }
        })
        .collect();

    let mut out = common::output(&a.output)?;
    let body = match a.format {
        ChecklistFormat::Json => serde_json::to_string_pretty(&results)? + "\n",
        ChecklistFormat::Md => {
            let reading = Reading {
                files: inputs.sources.len(),
                events: totals.records,
                failed: inputs.failed,
                damaged: damaged.keys().cloned().collect(),
                bad_units: totals.bad_units,
                bad_records: totals.bad_records,
                problems: inputs.warnings.clone(),
            };
            markdown(&results, &a.paths, a.actionable, &reading)
        }
    };
    common::write_out(&mut *out, body.as_bytes())?;
    common::flush(&mut *out)?;
    totals.matched = totals.records;
    totals.finish(&ctx, &inputs, started, "checked")
}

/// How a log that runs from `span.0` to `span.1` misses the asked window:
/// `true` if it starts after it (nothing can be said about the window),
/// `false` if its last event is before (a quiet log, or one that stops).
fn outside_window(w: &Filter, span: (Ts, Ts)) -> Option<(bool, String)> {
    if w.until.is_some_and(|u| span.0 > u) {
        Some((
            true,
            format!("the log starts at {}, after the window", span.0),
        ))
    } else if w.since.is_some_and(|s| span.1 < s) {
        Some((
            false,
            format!("the last event of the log is {}, before the window", span.1),
        ))
    } else {
        None
    }
}

/// The head of the report: what was read, and what was not.
fn reading_lines(r: &Reading) -> String {
    use std::fmt::Write;
    const MAX: usize = 20;
    let mut s = String::new();
    let _ = writeln!(s, "Read: {} files, {} events.\n", r.files, r.events);
    if r.failed == 0 && r.damaged.is_empty() && r.problems.is_empty() {
        return s;
    }
    let _ = writeln!(
        s,
        "**Reading problems: {} unreadable files, {} damaged files ({} bad chunks, {} bad records).** \
         What could not be read may hold events a check looks for: say so in the report.\n",
        r.failed,
        r.damaged.len(),
        r.bad_units,
        r.bad_records
    );
    let lines: Vec<String> = r
        .damaged
        .iter()
        .map(|p| format!("damaged: {p}"))
        .chain(r.problems.iter().map(|p| p.replace('\n', " ")))
        .collect();
    for l in lines.iter().take(MAX) {
        let _ = writeln!(s, "- {l}");
    }
    if lines.len() > MAX {
        let _ = writeln!(
            s,
            "- {} more, listed on stderr without `-q`",
            lines.len() - MAX
        );
    }
    s.push('\n');
    s
}

fn markdown(
    results: &[CheckResult],
    paths: &[String],
    actionable: bool,
    reading: &Reading,
) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let _ = writeln!(s, "# Checklist status\n");
    let _ = writeln!(
        s,
        "Pre-filled by `forhunt checklist` over `{}`. Review every `HIT?` (confirm as HIT or downgrade to \
         NO_HIT with the reason), resolve `REVIEW` rows by hand, and change `LOG_SOURCE_MISSING` to \
         `NOT_APPLICABLE` where the check cannot apply (for example DC-only checks on a workstation).\n",
        paths.join(" ")
    );
    s.push_str(&reading_lines(reading));
    let mut tactic = "";
    let mut summary: Vec<(String, [u32; 5])> = Vec::new();
    if actionable {
        let _ = writeln!(
            s,
            "Only `HIT?` and `REVIEW` rows are listed (`--actionable`); every other check is counted in the summary.\n"
        );
    }
    for r in results {
        let listed = !actionable || matches!(r.status.as_str(), "HIT?" | "REVIEW");
        if r.tactic != tactic {
            tactic = &r.tactic;
            summary.push((r.tactic.clone(), [0; 5]));
            let any = results
                .iter()
                .filter(|o| o.tactic == r.tactic)
                .any(|o| !actionable || matches!(o.status.as_str(), "HIT?" | "REVIEW"));
            if any {
                let _ = writeln!(s, "\n## {}\n", r.tactic);
                let _ = writeln!(s, "| Id | Check | Source | Status | Evidence / reason |");
                let _ = writeln!(s, "|---|---|---|---|---|");
            }
        }
        let slot = match r.status.as_str() {
            "HIT?" => 0,
            "NO_HIT" => 1,
            "LOG_SOURCE_MISSING" => 3,
            _ => 4,
        };
        if let Some(last) = summary.last_mut() {
            last.1[slot] += 1;
        }
        if !listed {
            continue;
        }
        let ids = r
            .event_ids
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let mut evidence = match r.status.as_str() {
            "LOG_SOURCE_MISSING" if r.queries.iter().any(|q| q.outside_window.is_some()) => r
                .queries
                .iter()
                .find_map(|q| q.outside_window.clone())
                .unwrap_or_default(),
            "LOG_SOURCE_MISSING" if r.source_events > 0 => format!(
                "{} {} {} events, but none with the fields the queries test (e.g. 4688 without CommandLine)",
                r.source_events,
                r.channels.join("/"),
                ids
            ),
            "LOG_SOURCE_MISSING" => {
                format!("no {} {} events in the evidence", r.channels.join("/"), ids)
            }
            "REVIEW" if r.queries.iter().any(|q| !q.evaluated) => format!(
                "{} source events; queries need manual evaluation",
                r.source_events
            ),
            _ => r
                .queries
                .iter()
                .filter(|q| q.evaluated)
                .map(|q| {
                    let query = q.query.replace('|', "\\|");
                    if q.matches > 0 {
                        format!("{} match(es), e.g. {}", q.matches, q.samples.join(" "))
                    } else if q.source_events == 0 {
                        format!("not covered (no source events): `{query}`")
                    } else if q.covered_events == 0 {
                        format!("not covered (tested fields absent): `{query}`")
                    } else if let Some(why) = &q.outside_window {
                        format!("0 matches ({why}): `{query}`")
                    } else {
                        format!("0 matches: `{query}`")
                    }
                })
                .collect::<Vec<_>>()
                .join("; "),
        };
        if r.status == "REVIEW" && r.queries.iter().all(|q| q.evaluated) {
            evidence = format!("one of its logs is not in the evidence; {evidence}");
        }
        if r.status == "NO_HIT" && !r.partial_source.is_empty() {
            evidence = format!(
                "PARTIAL SOURCE (damaged: {}); {evidence}",
                r.partial_source.join(", ").replace('|', "\\|")
            );
        }
        let _ = writeln!(
            s,
            "| {} | {} | {} {} | {} | {} |",
            r.id,
            r.title.replace('|', "/"),
            r.channels.join(", "),
            ids,
            r.status,
            evidence
        );
    }
    let _ = writeln!(s, "\n## Summary\n");
    let _ = writeln!(
        s,
        "| Tactic | HIT? | NO_HIT | NOT_APPLICABLE | LOG_SOURCE_MISSING | REVIEW |"
    );
    let _ = writeln!(s, "|---|---|---|---|---|---|");
    for (t, c) in summary {
        let _ = writeln!(
            s,
            "| {t} | {} | {} | {} | {} | {} |",
            c[0], c[1], c[2], c[3], c[4]
        );
    }
    s
}

#[cfg(test)]
mod tests {
    use super::{require_version, shell_split, version_triple};

    #[test]
    fn checklists_refuse_an_older_forhunt() {
        assert_eq!(version_triple("v0.7.0-rc1"), Some([0, 7, 0]));
        assert_eq!(version_triple("0.7"), None);
        assert!(require_version(None, "0.1.0").is_ok());
        assert!(require_version(Some("0.7.0"), "0.7.0").is_ok());
        assert!(require_version(Some("0.7.0"), "0.10.2").is_ok());
        let e = require_version(Some("0.7.0"), "0.6.1").unwrap_err();
        assert!(e.to_string().contains("need forhunt 0.7.0 or later"), "{e}");
        assert!(require_version(Some("soon"), "0.6.1").is_err());
    }

    #[test]
    fn splits_like_a_shell() {
        assert_eq!(
            shell_split(r#"forhunt search <paths> --field 'CommandLine~-enc ' -r "a\"b" x\ y"#),
            vec![
                "forhunt",
                "search",
                "<paths>",
                "--field",
                "CommandLine~-enc ",
                "-r",
                "a\"b",
                "x y"
            ]
        );
    }
}
