//! `ioc`: the indicators of compromise in the evidence, each with its number
//! of events, first and last time, hosts, fields and earliest event ids.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use forhunt_core::artifact::{Sink, UnitReport};
use forhunt_core::engine::Engine;
use forhunt_core::ioc::{self, Extractor, Kind};
use forhunt_core::{EventRef, EventView, Filter, Ts};
use forhunt_output::{csv, json, llm};

use crate::cli::{IocArgs, IocSort, IocType, OutFormat};
use crate::common::{self, Ctx, Totals};

/// Distinct indicators kept at most (as in forhunt-viewer).
const MAX_ITEMS: usize = 500_000;
/// Event ids kept per indicator: the earliest ones.
const MAX_IDS: usize = 5;
/// Hosts and fields shown per indicator in the `llm` format.
const MAX_NAMES: usize = 5;
/// `llm`: indicators shown per type.
const LLM_LIMIT: usize = 25;

struct Item {
    kind: Kind,
    value: Box<str>,
    events: u64,
    first: Option<Ts>,
    last: Option<Ts>,
    hosts: BTreeSet<Box<str>>,
    fields: BTreeSet<Box<str>>,
    /// Earliest events first; events without a time last.
    ids: Vec<(Option<Ts>, EventRef)>,
    internal: Option<&'static str>,
}

/// Adds a name without allocating when it is there already.
fn add_name(set: &mut BTreeSet<Box<str>>, name: &str) {
    if !name.is_empty() && !set.contains(name) {
        set.insert(name.into());
    }
}

impl Item {
    fn new(kind: Kind, value: &str) -> Item {
        Item {
            kind,
            value: value.into(),
            events: 0,
            first: None,
            last: None,
            hosts: BTreeSet::new(),
            fields: BTreeSet::new(),
            ids: Vec::new(),
            internal: None,
        }
    }

    fn add_id(&mut self, t: Option<Ts>, id: EventRef) {
        let key = |t: Option<Ts>| (t.is_none(), t);
        // After the ids of the same time: they came first.
        let at = self.ids.partition_point(|x| key(x.0) <= key(t));
        if at < MAX_IDS {
            self.ids.insert(at, (t, id));
            self.ids.truncate(MAX_IDS);
        }
    }

    fn seen(&mut self, first: Option<Ts>, last: Option<Ts>) {
        self.first = match (self.first, first) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        self.last = self.last.max(last);
    }

    fn event(&mut self, ev: &EventView<'_>) {
        // Some prefetch files hold no run time.
        let t = (ev.ts != Ts::default()).then_some(ev.ts);
        self.events += 1;
        self.seen(t, t);
        self.add_id(t, ev.id);
        add_name(&mut self.hosts, &ev.computer);
    }

    fn merge(&mut self, o: Item) {
        self.events += o.events;
        self.seen(o.first, o.last);
        for (t, id) in o.ids {
            self.add_id(t, id);
        }
        self.hosts.extend(o.hosts);
        self.fields.extend(o.fields);
    }
}

/// Indicators in the order they were met.
struct Set {
    index: [HashMap<Box<str>, usize>; Kind::ALL.len()],
    items: Vec<Item>,
}

impl Set {
    fn new() -> Set {
        Set {
            index: std::array::from_fn(|_| HashMap::new()),
            items: Vec::new(),
        }
    }

    fn slot(&mut self, kind: Kind, value: &str) -> usize {
        let index = &mut self.index[kind as usize];
        if let Some(&i) = index.get(value) {
            return i;
        }
        let i = self.items.len();
        index.insert(value.into(), i);
        self.items.push(Item::new(kind, value));
        i
    }
}

struct Part {
    set: Set,
    computers: BTreeSet<Box<str>>,
    matched: u64,
}

struct PartSink<'a> {
    filter: &'a Filter,
    kinds: &'a [bool; Kind::ALL.len()],
    x: Extractor,
    part: &'a mut Part,
    /// Indicators of the event at hand.
    hit: Vec<usize>,
}

impl Sink for PartSink<'_> {
    fn want_time(&mut self, t: Ts) -> bool {
        self.filter.want_time(t)
    }
    fn want_event_id(&mut self, id: u32) -> bool {
        self.filter.want_event_id(id)
    }
    fn event(&mut self, ev: &EventView<'_>) {
        if !self.filter.matches(ev) {
            return;
        }
        let Part {
            set,
            computers,
            matched,
        } = &mut *self.part;
        *matched += 1;
        add_name(computers, &ev.computer);
        let (kinds, hit) = (self.kinds, &mut self.hit);
        hit.clear();
        self.x.event(ev, &mut |kind, value, field| {
            if kinds[kind as usize] {
                let i = set.slot(kind, value);
                add_name(&mut set.items[i].fields, field);
                hit.push(i);
            }
        });
        // An event counts once, however often it names the value.
        hit.sort_unstable();
        hit.dedup();
        for &i in hit.iter() {
            set.items[i].event(ev);
        }
    }
}

fn wanted(types: &[IocType]) -> [bool; Kind::ALL.len()] {
    Kind::ALL.map(|k| {
        types.is_empty()
            || types.iter().any(|t| match t {
                IocType::Ip => k.is_ip(),
                IocType::Hash => k.is_hash(),
                IocType::Ipv4 => k == Kind::Ipv4,
                IocType::Ipv6 => k == Kind::Ipv6,
                IocType::Domain => k == Kind::Domain,
                IocType::Url => k == Kind::Url,
                IocType::Md5 => k == Kind::Md5,
                IocType::Sha1 => k == Kind::Sha1,
                IocType::Sha256 => k == Kind::Sha256,
                IocType::Email => k == Kind::Email,
            })
    })
}

pub fn run(a: IocArgs) -> anyhow::Result<()> {
    let ctx = Ctx::new(&a.common)?;
    let filter = ctx.filter(&a.filter)?;
    let kinds = wanted(&a.types);
    let started = Instant::now();
    let inputs = ctx.open(&a.paths)?;
    common::guard_output(
        std::path::Path::new(&a.output),
        &a.paths,
        &inputs.sources.iter().map(|s| s.path()).collect::<Vec<_>>(),
    )?;
    let progress = common::Progress::new(ctx.progress, inputs.bytes);
    let mut totals = Totals::default();
    let mut all = Set::new();
    let mut computers: BTreeSet<Box<str>> = BTreeSet::new();
    let (mut matched, mut unlisted) = (0u64, 0u64);
    let stop = AtomicBool::new(false);
    Engine::new(&ctx.pool).run(
        &inputs.sources,
        &stop,
        |u, src| {
            let mut part = Part {
                set: Set::new(),
                computers: BTreeSet::new(),
                matched: 0,
            };
            let rep: UnitReport = src.parse_unit(
                u.unit,
                &mut PartSink {
                    filter: &filter,
                    kinds: &kinds,
                    x: Extractor::default(),
                    part: &mut part,
                    hit: Vec::new(),
                },
            );
            progress.add(common::unit_bytes(src), rep.records);
            (part, rep)
        },
        |u, (part, rep)| {
            totals.add(inputs.sources[u.source].path(), &rep);
            matched += part.matched;
            computers.extend(part.computers);
            for it in part.set.items {
                if all.items.len() >= MAX_ITEMS
                    && !all.index[it.kind as usize].contains_key(&it.value)
                {
                    unlisted += it.events;
                    continue;
                }
                let i = all.slot(it.kind, &it.value);
                all.items[i].merge(it);
            }
        },
    );
    progress.clear();

    let mut own: Vec<String> = computers
        .iter()
        .filter_map(|c| ioc::own_domain(c))
        .collect();
    own.sort();
    own.dedup();
    let mut items = all.items;
    for it in &mut items {
        it.internal = ioc::internal(it.kind, &it.value).or_else(|| {
            ioc::is_own(&own, it.kind, &it.value).then_some("domain of a computer in the evidence")
        });
    }
    let mut left_out = 0;
    if a.public {
        left_out = items.len();
        items.retain(|i| i.internal.is_none());
        left_out -= items.len();
    }
    items.sort_by(|x, y| {
        (x.kind, x.internal.is_some())
            .cmp(&(y.kind, y.internal.is_some()))
            .then_with(|| match a.sort {
                IocSort::Count => y.events.cmp(&x.events),
                IocSort::Rare => x.events.cmp(&y.events),
                IocSort::First => (x.first.is_none(), x.first).cmp(&(y.first.is_none(), y.first)),
            })
            .then_with(|| x.value.cmp(&y.value))
    });
    totals.matched = items.len() as u64;
    if unlisted > 0 {
        ctx.warn(&format!(
            "more than {MAX_ITEMS} distinct IOCs: further ones are not listed; use --type or a filter"
        ));
    }

    let limit = match a.limit {
        Some(0) => usize::MAX,
        Some(n) => n,
        None if a.format == OutFormat::Llm => LLM_LIMIT,
        None => usize::MAX,
    };
    let mut out = common::output(&a.output)?;
    let mut buf = Vec::new();
    if a.format == OutFormat::Csv {
        buf.extend_from_slice(CSV_HEADER);
    }
    let (mut per_kind, mut shown) = ([0usize; Kind::ALL.len()], 0u64);
    let mut open = true;
    for it in &items {
        let n = &mut per_kind[it.kind as usize];
        if *n >= limit {
            continue;
        }
        *n += 1;
        shown += 1;
        let value = match a.defang {
            true => ioc::defang(it.kind, &it.value),
            false => it.value.to_string(),
        };
        match a.format {
            OutFormat::Llm => write_llm(&ctx, it, &value, &mut buf),
            OutFormat::Jsonl => write_jsonl(&ctx, it, &value, &mut buf),
            OutFormat::Csv => write_csv(&ctx, it, &value, &mut buf),
        }
        if buf.len() > 1 << 20 {
            open = common::write_out(&mut *out, &buf)?;
            buf.clear();
            if !open {
                break;
            }
        }
    }
    if a.format == OutFormat::Llm {
        write_summary(
            &items,
            shown,
            matched,
            unlisted,
            &totals,
            inputs.sources.len(),
            &filter,
            limit,
            left_out,
            &mut buf,
        );
    }
    if open {
        common::write_out(&mut *out, &buf)?;
    }
    common::flush(&mut *out)?;
    totals.finish(&ctx, &inputs, started, "IOCs")
}

fn time(ctx: &Ctx, t: Ts, out: &mut Vec<u8>) {
    match &ctx.tz {
        None => t.write_iso(out),
        Some(tz) => t.write_in_tz(tz, out),
    }
}

fn times(ctx: &Ctx, it: &Item, out: &mut Vec<u8>) {
    for (key, t) in [("first", it.first), ("last", it.last)] {
        if let Some(t) = t {
            out.extend_from_slice(format!(",\"{key}\":\"").as_bytes());
            time(ctx, t, out);
            out.push(b'"');
        }
    }
}

fn list<'a>(out: &mut Vec<u8>, key: &str, items: impl Iterator<Item = &'a str>) {
    out.extend_from_slice(format!(",\"{key}\":[").as_bytes());
    for (i, s) in items.enumerate() {
        if i > 0 {
            out.push(b',');
        }
        json::str(out, s);
    }
    out.push(b']');
}

fn ids(it: &Item) -> Vec<String> {
    it.ids.iter().map(|x| x.1.to_string()).collect()
}

fn write_llm(ctx: &Ctx, it: &Item, value: &str, out: &mut Vec<u8>) {
    out.extend_from_slice(b"{\"ioc\":");
    llm::trunc_str(out, value, 256);
    out.extend_from_slice(b",\"type\":");
    json::str(out, it.kind.label());
    out.extend_from_slice(b",\"n\":");
    json::u64(out, it.events);
    times(ctx, it, out);
    for (key, more, names) in [("h", "h_n", &it.hosts), ("f", "f_n", &it.fields)] {
        if names.is_empty() {
            continue;
        }
        list(out, key, names.iter().take(MAX_NAMES).map(|s| &**s));
        if names.len() > MAX_NAMES {
            out.extend_from_slice(format!(",\"{more}\":{}", names.len()).as_bytes());
        }
    }
    list(out, "ids", ids(it).iter().map(String::as_str));
    if let Some(why) = it.internal {
        out.extend_from_slice(b",\"internal\":");
        json::str(out, why);
    }
    out.extend_from_slice(b"}\n");
}

fn write_jsonl(ctx: &Ctx, it: &Item, value: &str, out: &mut Vec<u8>) {
    out.extend_from_slice(b"{\"type\":");
    json::str(out, it.kind.label());
    out.extend_from_slice(b",\"value\":");
    json::str(out, value);
    out.extend_from_slice(b",\"events\":");
    json::u64(out, it.events);
    times(ctx, it, out);
    list(out, "hosts", it.hosts.iter().map(|s| &**s));
    list(out, "fields", it.fields.iter().map(|s| &**s));
    list(out, "ids", ids(it).iter().map(String::as_str));
    if let Some(why) = it.internal {
        out.extend_from_slice(b",\"internal\":");
        json::str(out, why);
    }
    out.extend_from_slice(b"}\n");
}

const CSV_HEADER: &[u8] =
    b"Type,Value,Events,FirstSeen,LastSeen,Internal,Hosts,Fields,ForhuntIds\n";

fn write_csv(ctx: &Ctx, it: &Item, value: &str, out: &mut Vec<u8>) {
    out.extend_from_slice(it.kind.label().as_bytes());
    out.push(b',');
    csv::cell(out, value);
    out.push(b',');
    json::u64(out, it.events);
    out.push(b',');
    for t in [it.first, it.last] {
        if let Some(t) = t {
            time(ctx, t, out);
        }
        out.push(b',');
    }
    csv::cell(out, it.internal.unwrap_or(""));
    for names in [&it.hosts, &it.fields] {
        out.push(b',');
        let names: Vec<&str> = names.iter().map(|s| &**s).collect();
        csv::cell(out, &names.join("; "));
    }
    out.push(b',');
    csv::cell(out, &ids(it).join("; "));
    out.push(b'\n');
}

#[allow(clippy::too_many_arguments)]
fn write_summary(
    items: &[Item],
    shown: u64,
    matched: u64,
    unlisted: u64,
    totals: &Totals,
    files: usize,
    filter: &Filter,
    limit: usize,
    left_out: usize,
    out: &mut Vec<u8>,
) {
    out.extend_from_slice(b"{\"summary\":{\"cmd\":\"ioc\",\"iocs\":");
    json::u64(out, items.len() as u64);
    out.extend_from_slice(b",\"shown\":");
    json::u64(out, shown);
    let truncated = shown < items.len() as u64;
    out.extend_from_slice(format!(",\"truncated\":{truncated},\"by_type\":{{").as_bytes());
    let mut first = true;
    for k in Kind::ALL {
        let of = || items.iter().filter(|i| i.kind == k);
        let n = of().count();
        if n == 0 {
            continue;
        }
        let internal = of().filter(|i| i.internal.is_some()).count();
        if !std::mem::take(&mut first) {
            out.push(b',');
        }
        json::str(out, k.label());
        out.extend_from_slice(format!(":{{\"n\":{n},\"internal\":{internal}}}").as_bytes());
    }
    out.extend_from_slice(b"},\"events\":");
    json::u64(out, matched);
    out.extend_from_slice(b",\"scanned\":");
    json::u64(out, totals.records);
    out.extend_from_slice(b",\"files\":");
    json::u64(out, files as u64);
    if totals.corrupt() {
        out.extend_from_slice(b",\"bad_chunks\":");
        json::u64(out, totals.bad_units);
        out.extend_from_slice(b",\"bad_records\":");
        json::u64(out, totals.bad_records);
    }
    if unlisted > 0 {
        out.extend_from_slice(b",\"unlisted\":");
        json::u64(out, unlisted);
    }
    if left_out > 0 {
        out.extend_from_slice(b",\"internal_left_out\":");
        json::u64(out, left_out as u64);
    }
    let active = filter.describe();
    if !active.is_empty() {
        out.extend_from_slice(b",\"filter\":");
        json::str(out, &active.join(" "));
    }
    if truncated {
        out.extend_from_slice(b",\"note\":");
        json::str(
            out,
            &format!(
                "output capped at {limit} IOCs per type; use --type, --public, a filter, or raise --limit"
            ),
        );
    }
    out.extend_from_slice(b"}}\n");
}
