//! Event filters. Cheap checks (event id, channel, time) run first; field
//! comparisons and regexes only run on events that survive them.

use regex::{Regex, RegexBuilder};

use crate::event::EventView;
use crate::normalize::channel_matches;
use crate::time::Ts;

#[derive(Debug, Clone)]
pub enum FieldOp {
    /// Case-insensitive equality.
    Eq(String),
    /// Case-insensitive inequality (also true when the field is absent).
    Ne(String),
    /// Case-insensitive substring (needle stored lowercased).
    Contains(String),
    /// `Name!~text`: no case-insensitive substring (also true when the
    /// field is absent).
    NotContains(String),
    /// `Name>N`, `>=`, `<`, `<=` (decimal or `0x` hex). False when the field
    /// is absent or not a number.
    Cmp(&'static str, u64),
}

#[derive(Debug, Clone)]
pub struct FieldCond {
    pub name: String,
    pub op: FieldOp,
}

impl FieldCond {
    /// Parses `Name=value`, `Name!=value`, `Name~substring`, `Name!~substring`
    /// or `Name>N`, `Name>=N`, `Name<N`, `Name<=N`.
    pub fn parse(s: &str) -> anyhow::Result<FieldCond> {
        let idx = s.find(['=', '~', '!', '<', '>']).ok_or_else(|| {
            anyhow::anyhow!(
                "--field `{s}`: expected Name=value, Name!=value, Name~substring, Name!~substring or Name>N"
            )
        })?;
        let (name, rest) = s.split_at(idx);
        let name = name.trim();
        if name.is_empty() {
            anyhow::bail!("--field `{s}`: empty field name");
        }
        let cmp = [">=", "<=", ">", "<"]
            .into_iter()
            .find_map(|o| rest.strip_prefix(o).map(|v| (o, v)));
        let op = if let Some((o, v)) = cmp {
            let n = parse_num(v)
                .ok_or_else(|| anyhow::anyhow!("--field `{s}`: `{v}` is not a number"))?;
            FieldOp::Cmp(o, n)
        } else if let Some(v) = rest.strip_prefix("!~") {
            FieldOp::NotContains(v.to_lowercase())
        } else if let Some(v) = rest.strip_prefix("!=") {
            FieldOp::Ne(v.to_string())
        } else if let Some(v) = rest.strip_prefix('=') {
            FieldOp::Eq(v.to_string())
        } else if let Some(v) = rest.strip_prefix('~') {
            FieldOp::Contains(v.to_lowercase())
        } else {
            anyhow::bail!(
                "--field `{s}`: expected Name=value, Name!=value, Name~substring, Name!~substring or Name>N"
            );
        };
        Ok(FieldCond {
            name: name.to_string(),
            op,
        })
    }

    fn matches(&self, ev: &EventView<'_>) -> bool {
        let mut vs = ev.values_ci(&self.name).peekable();
        match &self.op {
            FieldOp::Eq(want) if vs.peek().is_none() => want.trim().is_empty(),
            FieldOp::Eq(want) => vs.any(|v| value_eq(&v, want)),
            FieldOp::Ne(want) => !vs.any(|v| value_eq(&v, want)),
            FieldOp::Contains(n) => vs.any(|v| value_contains(&v, n)),
            FieldOp::NotContains(n) => !vs.any(|v| value_contains(&v, n)),
            FieldOp::Cmp(o, n) => vs.any(|v| {
                parse_num(&v).is_some_and(|x| match *o {
                    ">" => x > *n,
                    ">=" => x >= *n,
                    "<" => x < *n,
                    _ => x <= *n,
                })
            }),
        }
    }
}

/// Parses decimal or `0x` hexadecimal integers.
pub fn parse_num(s: &str) -> Option<u64> {
    let s = s.trim();
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) if !h.is_empty() => u64::from_str_radix(h, 16).ok(),
        _ if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
        _ => None,
    }
}

/// Numeric equality, so `0x17` matches `0x00000017` and `23`. Only applies when
/// the wanted value is written in hex: plain decimal strings are compared as text.
fn num_eq(have: &str, want: &str) -> bool {
    let w = want.trim();
    if !(w.starts_with("0x") || w.starts_with("0X"))
        && !(have.starts_with("0x") || have.starts_with("0X"))
    {
        return false;
    }
    matches!((parse_num(have), parse_num(want)), (Some(a), Some(b)) if a == b)
}

/// Equality as an analyst means it: text ignoring case, numbers across hex
/// and decimal, GUIDs with or without braces (`{42e0bcd9-...}`, as Windows
/// shows them), timestamps at microsecond precision (Windows shows 7 digits).
/// A multi-line value also equals its `llm` rendering (whitespace runs as
/// one space), and blanks at either end do not count: Windows pads some
/// values (`LogonProcessName` is `NtLmSsp ` with a space).
fn value_eq(have: &str, want: &str) -> bool {
    eq_ci(have.trim(), want.trim())
        || num_eq(have, want)
        || guid_eq(have, want)
        || time_eq(have, want)
        || (is_multiline(have) && eq_ci(&squash(have), &squash(want)))
}

/// Case-insensitive substring; a GUID value also contains its braces, a
/// multi-line value also contains snippets of its `llm` rendering
/// (whitespace runs as one space: `a\r\n\tb` contains `a b`).
fn value_contains(have: &str, needle: &str) -> bool {
    contains_ci(have, needle)
        || (needle.contains(['{', '}'])
            && braced_guid(have).is_some_and(|b| contains_ci(&b, needle)))
        || (is_multiline(have) && contains_ci(&squash(have), &squash(needle)))
}

/// Values the `llm` format collapses (see `forhunt_output::llm`).
fn is_multiline(s: &str) -> bool {
    s.contains(['\r', '\n', '\t'])
}

/// Whitespace runs become one space, ends trimmed.
fn squash(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for w in s.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(w);
    }
    out
}

/// `8-4-4-4-12` hexadecimal digits, as evtx renders GUID values.
fn is_guid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// `{GUID}` for a bare GUID value (the Windows form), else `None`.
fn braced_guid(s: &str) -> Option<String> {
    is_guid(s).then(|| format!("{{{s}}}"))
}

fn strip_braces(s: &str) -> &str {
    let s = s.trim();
    s.strip_prefix('{')
        .and_then(|x| x.strip_suffix('}'))
        .unwrap_or(s)
}

fn guid_eq(have: &str, want: &str) -> bool {
    let (a, b) = (strip_braces(have), strip_braces(want));
    is_guid(a) && is_guid(b) && a.eq_ignore_ascii_case(b)
}

fn time_eq(have: &str, want: &str) -> bool {
    let looks = |s: &str| {
        let b = s.as_bytes();
        b.len() >= 19
            && b[4] == b'-'
            && b[7] == b'-'
            && matches!(b[10], b'T' | b' ')
            && b[13] == b':'
    };
    let want = want.trim();
    if !looks(have) || !looks(want) {
        return false;
    }
    match (Ts::parse(have), Ts::parse(want)) {
        (Some(a), Some(b)) => a.0.div_euclid(10) == b.0.div_euclid(10),
        _ => false,
    }
}

pub fn eq_ci(a: &str, b: &str) -> bool {
    if a.is_ascii() && b.is_ascii() {
        a.eq_ignore_ascii_case(b)
    } else {
        a.to_lowercase() == b.to_lowercase()
    }
}

/// `needle` must already be lowercase.
pub fn contains_ci(hay: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    if hay.is_ascii() && needle.is_ascii() {
        let (h, n) = (hay.as_bytes(), needle.as_bytes());
        if n.len() > h.len() {
            return false;
        }
        // Candidate positions of the first byte (either case), then compare.
        let (lo, up) = (n[0], n[0].to_ascii_uppercase());
        let last = h.len() - n.len();
        let mut i = 0;
        while i <= last {
            match memchr::memchr2(lo, up, &h[i..=last]) {
                Some(p) if h[i + p..i + p + n.len()].eq_ignore_ascii_case(n) => return true,
                Some(p) => i += p + 1,
                None => return false,
            }
        }
        return false;
    }
    hay.to_lowercase().contains(needle)
}

#[derive(Debug, Clone)]
pub struct RegexCond {
    /// `None`: match against any payload value and the System strings.
    pub field: Option<String>,
    pub re: Regex,
    /// With `field`: the whole argument as a pattern, used on events that
    /// have no such field (`pAA==$` is a pattern, not field `pAA`).
    whole: Option<Regex>,
}

impl RegexCond {
    /// `Name=PATTERN` targets field `Name` on events that have it; on other
    /// events the whole argument is matched against every value, so patterns
    /// containing `=` (base64 padding...) still work. Case-insensitive.
    pub fn parse(s: &str) -> anyhow::Result<RegexCond> {
        let build = |pat: &str| {
            RegexBuilder::new(pat)
                .case_insensitive(true)
                .size_limit(32 << 20)
                .build()
        };
        let err = |e: regex::Error| anyhow::anyhow!("--regex `{s}`: {e}");
        match s.split_once('=') {
            Some((n, p)) if is_field_name(n) && (build(p).is_ok() || build(s).is_err()) => {
                Ok(RegexCond {
                    field: Some(n.to_string()),
                    re: build(p).map_err(err)?,
                    whole: build(s).ok(),
                })
            }
            _ => Ok(RegexCond {
                field: None,
                re: build(s).map_err(err)?,
                whole: None,
            }),
        }
    }

    fn matches(&self, ev: &EventView<'_>) -> bool {
        match &self.field {
            Some(f) => {
                let mut vs = ev.values_ci(f).peekable();
                match vs.peek() {
                    Some(_) => vs.any(|v| re_match(&self.re, &v)),
                    None => self.whole.as_ref().is_some_and(|w| any_value(w, ev)),
                }
            }
            None => any_value(&self.re, ev),
        }
    }
}

/// A GUID value also matches in its Windows form, `{guid}`.
fn re_match(re: &Regex, v: &str) -> bool {
    re.is_match(v) || braced_guid(v).is_some_and(|b| re.is_match(&b))
}

fn any_value(re: &Regex, ev: &EventView<'_>) -> bool {
    ev.fields.iter().any(|f| re_match(re, f.value.as_str()))
        || re.is_match(&ev.computer)
        || re.is_match(&ev.provider)
}

fn is_field_name(s: &str) -> bool {
    let mut c = s.chars();
    matches!(c.next(), Some(ch) if ch.is_ascii_alphabetic() || ch == '_')
        && c.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '[' | ']' | '-'))
}

/// `--computer` semantics (both sides lowercase): exact, short name of an
/// FQDN, or (event logged under its short name) the first label of the
/// wanted FQDN.
pub fn computer_matches(want: &str, host: &str) -> bool {
    host == want
        || host.strip_prefix(want).is_some_and(|r| r.starts_with('.'))
        || (!host.is_empty()
            && !host.contains('.')
            && want.split_once('.').is_some_and(|(short, _)| short == host))
}

/// A compiled filter. The default filter matches everything.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    event_ids: Option<Vec<u32>>,
    channels: Vec<String>,
    computers: Vec<String>,
    pub since: Option<Ts>,
    pub until: Option<Ts>,
    fields: Vec<FieldCond>,
    regexes: Vec<RegexCond>,
}

impl Filter {
    pub fn new() -> Self {
        Filter::default()
    }

    pub fn event_ids(mut self, ids: Vec<u32>) -> Self {
        if !ids.is_empty() {
            let mut ids = ids;
            ids.sort_unstable();
            ids.dedup();
            self.event_ids = Some(ids);
        }
        self
    }

    /// Channel names, aliases or globs; each value may be a comma list.
    pub fn channels(mut self, c: Vec<String>) -> Self {
        self.channels = split_list(c);
        self
    }

    /// Host names; each value may be a comma list.
    pub fn computers(mut self, c: Vec<String>) -> Self {
        self.computers = split_list(c)
            .into_iter()
            .map(|s| s.to_lowercase())
            .collect();
        self
    }

    pub fn time(mut self, since: Option<Ts>, until: Option<Ts>) -> Self {
        self.since = since;
        // Times are shown to the microsecond, events hold a tenth of one:
        // a time copied from an event includes that event.
        self.until = until.map(|u| Ts(u.0.div_euclid(10) * 10 + 9));
        self
    }

    pub fn fields(mut self, f: Vec<FieldCond>) -> Self {
        self.fields = f;
        self
    }

    pub fn regexes(mut self, r: Vec<RegexCond>) -> Self {
        self.regexes = r;
        self
    }

    pub fn is_empty(&self) -> bool {
        self.event_ids.is_none()
            && self.channels.is_empty()
            && self.computers.is_empty()
            && self.since.is_none()
            && self.until.is_none()
            && self.fields.is_empty()
            && self.regexes.is_empty()
    }

    /// Cheap pre-check on the event id, before the record is decoded.
    #[inline]
    pub fn want_event_id(&self, id: u32) -> bool {
        self.event_ids
            .as_ref()
            .is_none_or(|ids| ids.binary_search(&id).is_ok())
    }

    /// Pre-check on the event's own time (see [`crate::artifact::Sink::want_time`]),
    /// before the record is decoded: the same test as [`Filter::matches`].
    #[inline]
    pub fn want_time(&self, t: Ts) -> bool {
        self.since.is_none_or(|s| t >= s) && self.until.is_none_or(|u| t <= u)
    }

    #[inline]
    pub fn matches(&self, ev: &EventView<'_>) -> bool {
        self.matches_source(ev)
            && self.fields.iter().all(|f| f.matches(ev))
            && self.regexes.iter().all(|r| r.matches(ev))
    }

    /// The channels this filter keeps (empty: any).
    pub fn channel_list(&self) -> &[String] {
        &self.channels
    }

    /// The computers this filter keeps, lowercased (empty: any).
    pub fn computer_list(&self) -> &[String] {
        &self.computers
    }

    /// The event ids this filter keeps (`None`: any).
    pub fn event_id_list(&self) -> Option<&[u32]> {
        self.event_ids.as_deref()
    }

    /// True if every field a positive condition reads (`Name=value`,
    /// `Name~text`, `Name=regex`) has a value in `ev`. Otherwise the event
    /// cannot tell a match from a miss: 4688 without command-line auditing
    /// has no `CommandLine`, or an empty one on recent Windows. `-` is what
    /// Windows writes for "none", so it is a value.
    pub fn fields_present(&self, ev: &EventView<'_>) -> bool {
        let filled = |name: &str| ev.values_ci(name).any(|v| !v.trim().is_empty());
        self.fields.iter().all(|f| match &f.op {
            FieldOp::Eq(v) if v.trim().is_empty() => true,
            FieldOp::Eq(_) | FieldOp::Contains(_) | FieldOp::Cmp(..) => filled(&f.name),
            FieldOp::Ne(_) | FieldOp::NotContains(_) => true,
        }) && self.regexes.iter().all(|r| {
            r.field
                .as_ref()
                .is_none_or(|n| r.re.is_match("") || filled(n))
        })
    }

    /// True if `ev` is in this filter's log source: its event ids, channels,
    /// computers and time window; field and regex conditions are ignored.
    pub fn matches_source(&self, ev: &EventView<'_>) -> bool {
        if let Some(ids) = &self.event_ids
            && ids.binary_search(&ev.event_id).is_err()
        {
            return false;
        }
        if let Some(s) = self.since
            && ev.ts < s
        {
            return false;
        }
        if let Some(u) = self.until
            && ev.ts > u
        {
            return false;
        }
        if !self.channels.is_empty()
            && !self
                .channels
                .iter()
                .any(|c| channel_matches(c, &ev.channel))
        {
            return false;
        }
        if !self.computers.is_empty() {
            let host = ev.computer.to_lowercase();
            if !self.computers.iter().any(|c| computer_matches(c, &host)) {
                return false;
            }
        }
        true
    }

    /// Renders the active filter as CLI flags (for summaries and suggestions).
    pub fn describe(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(ids) = &self.event_ids {
            out.push(format!(
                "--event-id {}",
                ids.iter()
                    .map(|i| i.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        for c in &self.channels {
            out.push(format!("--channel {c}"));
        }
        for c in &self.computers {
            out.push(format!("--computer {c}"));
        }
        if let Some(s) = self.since {
            out.push(format!("--since {s}"));
        }
        if let Some(u) = self.until {
            out.push(format!("--until {u}"));
        }
        for f in &self.fields {
            let s = match &f.op {
                FieldOp::Eq(v) => format!("{}={v}", f.name),
                FieldOp::Ne(v) => format!("{}!={v}", f.name),
                FieldOp::Contains(v) => format!("{}~{v}", f.name),
                FieldOp::NotContains(v) => format!("{}!~{v}", f.name),
                FieldOp::Cmp(o, n) => format!("{}{o}{n}", f.name),
            };
            out.push(format!("--field {s}"));
        }
        for r in &self.regexes {
            match &r.field {
                Some(f) => out.push(format!("--regex {f}={}", r.re.as_str())),
                None => out.push(format!("--regex {}", r.re.as_str())),
            }
        }
        out
    }
}

/// `a,b` and `c` -> `[a, b, c]`, trimmed, empty items dropped (channel and
/// host names never hold a comma).
fn split_list(v: Vec<String>) -> Vec<String> {
    v.iter()
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Parses `4624,4625,4600-4700`.
pub fn parse_event_ids(specs: &[String]) -> anyhow::Result<Vec<u32>> {
    let mut out = Vec::new();
    for spec in specs {
        for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            if let Some((a, b)) = part.split_once('-') {
                let (a, b): (u32, u32) = (a.trim().parse()?, b.trim().parse()?);
                if b < a || b - a > 70_000 {
                    anyhow::bail!("bad event id range `{part}`");
                }
                out.extend(a..=b);
            } else {
                out.push(
                    part.parse()
                        .map_err(|_| anyhow::anyhow!("bad event id `{part}`"))?,
                );
            }
        }
    }
    if out.is_empty() && !specs.is_empty() {
        anyhow::bail!("--event-id is empty");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Field, Val};
    use std::borrow::Cow;

    fn ev() -> EventView<'static> {
        EventView {
            event_id: 4624,
            channel: "Security".into(),
            computer: "DC01.corp.local".into(),
            ts: Ts::parse("2024-01-01T10:00:00Z").unwrap(),
            fields: vec![
                Field {
                    name: "TargetUserName".into(),
                    value: Val::Str(Cow::Borrowed("Alice")),
                },
                Field {
                    name: "LogonType".into(),
                    value: Val::Num(Cow::Borrowed("3")),
                },
                Field {
                    name: "CommandLine".into(),
                    value: Val::Str(Cow::Borrowed("powershell -enc SQBFAFgA")),
                },
            ],
            ..Default::default()
        }
    }

    #[test]
    fn basic() {
        let e = ev();
        assert!(Filter::new().matches(&e));
        assert!(Filter::new().event_ids(vec![4625, 4624]).matches(&e));
        assert!(!Filter::new().event_ids(vec![4625]).matches(&e));
        assert!(Filter::new().channels(vec!["security".into()]).matches(&e));
        assert!(Filter::new().computers(vec!["dc01".into()]).matches(&e));
        assert!(!Filter::new().computers(vec!["dc0".into()]).matches(&e));
        let since = Ts::parse("2024-01-01T11:00:00Z");
        assert!(!Filter::new().time(since, None).matches(&e));
    }

    #[test]
    fn fields_and_regex() {
        let e = ev();
        let f = |s: &str| Filter::new().fields(vec![FieldCond::parse(s).unwrap()]);
        assert!(f("TargetUserName=alice").matches(&e));
        assert!(f("logontype=3").matches(&e));
        assert!(!f("LogonType!=3").matches(&e));
        assert!(f("CommandLine~-ENC").matches(&e));
        assert!(!f("CommandLine!~-ENC").matches(&e));
        assert!(f("CommandLine!~mimikatz").matches(&e));
        assert!(f("Missing!~x").matches(&e));
        // Coverage: the source matches, but a tested field may be absent.
        assert!(f("Missing~x").matches_source(&e));
        assert!(!f("Missing~x").fields_present(&e));
        assert!(f("CommandLine~x").fields_present(&e));
        assert!(f("Missing!~x").fields_present(&e));
        assert!(f("Computer~corp").matches(&e));
        assert!(f("LogonType=0x3").matches(&e));
        assert!(!f("LogonType=03").matches(&e));
        assert!(f("LogonType>2").matches(&e) && f("LogonType>=3").matches(&e));
        assert!(!f("LogonType>3").matches(&e) && !f("LogonType<3").matches(&e));
        assert!(f("LogonType<=0x3").matches(&e) && f("LogonType<4").matches(&e));
        assert!(!f("CommandLine>1").matches(&e) && !f("Missing<1").matches(&e));
        assert!(!f("Missing>1").fields_present(&e));
        assert!(FieldCond::parse("LogonType>x").is_err());
        let r = |s: &str| Filter::new().regexes(vec![RegexCond::parse(s).unwrap()]);
        assert!(r("CommandLine=-enc\\s+[A-Za-z0-9+/=]{8}").matches(&e));
        assert!(r("POWERSHELL").matches(&e));
        assert!(!r("TargetUserName=bob").matches(&e));
        assert!(r("a=b|alice").matches(&e) || r("alice").matches(&e));
        // Not a field of this event: the whole argument is the pattern.
        assert!(r("alic=?e$").matches(&e));
        assert!(r("TargetUserName=^alice$").matches(&e));
        assert!(!r("TargetUserName=x=y").matches(&e));
        let mut b = e.clone();
        b.fields.push(Field {
            name: "ScriptBlockText".into(),
            value: Val::Str(Cow::Borrowed("-e JABpAA==")),
        });
        assert!(r("pAA==$").matches(&b));
        assert!(r("ScriptBlockText=pAA==$").matches(&b));
    }

    #[test]
    fn event_record_id_is_the_system_value() {
        // Exported logs renumber record headers: the analyst sees (and
        // Hayabusa reports) System/EventRecordID, not the header id.
        let mut e = ev();
        e.id.record = 1;
        e.event_record_id = 3166;
        let f = |s: &str| Filter::new().fields(vec![FieldCond::parse(s).unwrap()]);
        assert!(f("EventRecordID=3166").matches(&e));
        assert!(!f("EventRecordID=1").matches(&e));
    }

    #[test]
    fn a_payload_field_does_not_hide_the_system_one_or_its_twin() {
        let mut e = ev();
        for (n, v) in [("Channel", "Application"), ("Path", "a"), ("Path", "b")] {
            e.fields.push(Field {
                name: n.into(),
                value: Val::Str(Cow::Borrowed(v)),
            });
        }
        let f = |s: &str| Filter::new().fields(vec![FieldCond::parse(s).unwrap()]);
        assert!(f("Channel=Application").matches(&e) && f("Channel=Security").matches(&e));
        assert!(!f("Channel!=Security").matches(&e));
        assert!(f("Path=a").matches(&e) && f("Path=b").matches(&e));
        assert!(!f("Path!=b").matches(&e));
        let r = |s: &str| Filter::new().regexes(vec![RegexCond::parse(s).unwrap()]);
        assert!(r("Path=^b$").matches(&e));
    }

    #[test]
    fn single_unnamed_data_is_data_1() {
        // One unnamed <Data> decodes as `Data`; several as `Data[1]`...
        // The documented name `Data[1]` must find both.
        let mut e = ev();
        e.fields = vec![Field {
            name: "Data".into(),
            value: Val::Str(Cow::Borrowed("TriggerStarted:6")),
        }];
        let f = |s: &str| Filter::new().fields(vec![FieldCond::parse(s).unwrap()]);
        assert!(f("Data[1]=TriggerStarted:6").matches(&e));
        assert!(f("data[1]~started").matches(&e));
        assert!(!f("Data[1]!=TriggerStarted:6").matches(&e));
        assert!(f("Data=TriggerStarted:6").matches(&e));
        assert!(!f("Data[2]=TriggerStarted:6").matches(&e));
        let r = |s: &str| Filter::new().regexes(vec![RegexCond::parse(s).unwrap()]);
        assert!(r("Data[1]=^Trigger").matches(&e));
    }

    #[test]
    fn guids_match_in_windows_form() {
        // forhunt renders GUIDs as evtx does (`42E0BCD9-...`); Windows,
        // Sysmon XML, EvtxECmd and SIEMs show `{42e0bcd9-...}`.
        let mut e = ev();
        e.fields.push(Field {
            name: "ProcessGuid".into(),
            value: Val::Str(Cow::Borrowed("42E0BCD9-851F-68F7-F800-000000002E00")),
        });
        let f = |s: &str| Filter::new().fields(vec![FieldCond::parse(s).unwrap()]);
        assert!(f("ProcessGuid={42e0bcd9-851f-68f7-f800-000000002e00}").matches(&e));
        assert!(f("ProcessGuid=42e0bcd9-851f-68f7-f800-000000002e00").matches(&e));
        assert!(!f("ProcessGuid!={42e0bcd9-851f-68f7-f800-000000002e00}").matches(&e));
        assert!(f("ProcessGuid~{42e0bcd9-851f").matches(&e));
        assert!(f("ProcessGuid~2e00}").matches(&e));
        assert!(!f("ProcessGuid!~{42e0bcd9").matches(&e));
        assert!(!f("ProcessGuid={42e0bcd9-851f-68f7-f800-000000002e01}").matches(&e));
        let r = |s: &str| Filter::new().regexes(vec![RegexCond::parse(s).unwrap()]);
        assert!(r("ProcessGuid=^\\{42e0bcd9-").matches(&e));
        assert!(r("\\{42e0bcd9-851f").matches(&e));
        assert!(!r("ProcessGuid=^\\{0000").matches(&e));
    }

    #[test]
    fn timestamps_match_in_windows_form() {
        // forhunt renders FILETIME values with microseconds; Windows shows
        // 7 digits (`2025-10-21T14:19:55.9050049Z`).
        let mut e = ev();
        e.fields.push(Field {
            name: "ProcessCreationTime".into(),
            value: Val::Str(Cow::Borrowed("2025-10-21T14:19:55.905004Z")),
        });
        let f = |s: &str| Filter::new().fields(vec![FieldCond::parse(s).unwrap()]);
        assert!(f("ProcessCreationTime=2025-10-21T14:19:55.9050049Z").matches(&e));
        assert!(f("ProcessCreationTime=2025-10-21 14:19:55.905004").matches(&e));
        assert!(!f("ProcessCreationTime!=2025-10-21T14:19:55.9050049Z").matches(&e));
        assert!(!f("ProcessCreationTime=2025-10-21T14:19:55.9050059Z").matches(&e));
        assert!(!f("ProcessCreationTime=2025-10-21").matches(&e));
    }

    #[test]
    fn computer_fqdn_also_matches_its_short_name() {
        // Some events (early boot, some providers) carry the short name;
        // `stats` folds it into the FQDN, so the FQDN filter must keep them.
        let mut e = ev();
        e.computer = "DC01".into();
        let c = |s: &str| Filter::new().computers(vec![s.into()]);
        assert!(c("DC01.corp.local").matches(&e));
        assert!(c("dc01").matches(&e));
        assert!(!c("DC02.corp.local").matches(&e));
        assert!(!c("DC0.corp.local").matches(&e));
        e.computer = "DC01.other.local".into();
        assert!(!c("DC01.corp.local").matches(&e));
    }

    #[test]
    fn multiline_values_match_as_the_llm_format_shows_them() {
        // `llm` shows "a\r\n\tb" as "a b": a snippet copied from it must
        // still find the event.
        let mut e = ev();
        e.fields.push(Field {
            name: "PrivilegeList".into(),
            value: Val::Str(Cow::Borrowed(
                "SeSecurityPrivilege\r\n\t\t\tSeBackupPrivilege\r\n\t\t\tSeDebugPrivilege",
            )),
        });
        let f = |s: &str| Filter::new().fields(vec![FieldCond::parse(s).unwrap()]);
        assert!(f("PrivilegeList~SeBackupPrivilege SeDebugPrivilege").matches(&e));
        assert!(f("PrivilegeList~sebackupprivilege  sedebugprivilege").matches(&e));
        assert!(!f("PrivilegeList!~SeBackupPrivilege SeDebugPrivilege").matches(&e));
        assert!(
            f("PrivilegeList=SeSecurityPrivilege SeBackupPrivilege SeDebugPrivilege").matches(&e)
        );
        assert!(!f("PrivilegeList~SeSecurityPrivilege SeDebugPrivilege").matches(&e));
        // Single-line values keep exact spacing.
        assert!(!f("CommandLine~powershell  -enc").matches(&e));
    }

    #[test]
    fn channel_and_computer_lists() {
        // `-e 4624,4625` takes a list: `-c` and `--computer` do too, and
        // stray spaces are not part of a name.
        let e = ev();
        assert!(
            Filter::new()
                .channels(vec!["Sysmon, Security".into()])
                .matches(&e)
        );
        assert!(Filter::new().channels(vec![" Sec ".into()]).matches(&e));
        assert!(
            Filter::new()
                .computers(vec!["WS01,DC01".into()])
                .matches(&e)
        );
        assert!(Filter::new().computers(vec!["dc01 ".into()]).matches(&e));
        assert!(
            !Filter::new()
                .channels(vec!["Sysmon,System".into()])
                .matches(&e)
        );
    }

    #[test]
    fn ids() {
        assert_eq!(
            parse_event_ids(&["4624, 4625".into(), "1-3".into()]).unwrap(),
            vec![4624, 4625, 1, 2, 3]
        );
        assert!(parse_event_ids(&["x".into()]).is_err());
        // An unset shell variable must not widen the search to everything.
        assert!(parse_event_ids(&["".into()]).is_err());
        assert!(parse_event_ids(&[]).unwrap().is_empty());
    }

    #[test]
    fn until_includes_the_microsecond_shown() {
        let mut e = ev();
        e.ts = Ts(Ts::parse("2024-01-01T10:00:00.123456Z").unwrap().0 + 7);
        let shown = Ts::parse("2024-01-01T10:00:00.123456Z");
        assert!(Filter::new().time(shown, shown).matches(&e));
        assert!(Filter::new().time(None, shown).want_time(e.ts));
        let before = Ts::parse("2024-01-01T10:00:00.123455Z");
        assert!(!Filter::new().time(None, before).matches(&e));
    }

    #[test]
    fn blank_values_are_not_coverage_and_padding_does_not_count() {
        let mut e = ev();
        for (n, v) in [
            ("LogonProcessName", "NtLmSsp "),
            ("ParentCommandLine", ""),
            ("IpAddress", "-"),
        ] {
            e.fields.push(Field {
                name: n.into(),
                value: Val::Str(Cow::Borrowed(v)),
            });
        }
        let f = |s: &str| Filter::new().fields(vec![FieldCond::parse(s).unwrap()]);
        assert!(f("LogonProcessName=NtLmSsp").matches(&e));
        assert!(!f("LogonProcessName!=NtLmSsp").matches(&e));
        assert!(!f("ParentCommandLine~-enc").fields_present(&e));
        assert!(f("ParentCommandLine=").fields_present(&e));
        assert!(f("IpAddress=10.0.0.1").fields_present(&e));
        let r = |s: &str| Filter::new().regexes(vec![RegexCond::parse(s).unwrap()]);
        assert!(!r("ParentCommandLine=.+").fields_present(&e));
        assert!(r("ParentCommandLine=^$").fields_present(&e));
    }
}
