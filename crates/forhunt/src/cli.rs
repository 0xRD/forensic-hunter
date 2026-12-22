use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Parser, Debug)]
#[command(
    name = "forhunt",
    version,
    about = "Forensic Hunter: very fast Windows event log (EVTX) parsing, search, stats and timelines for DFIR",
    long_about = None,
    after_help = "Exit codes: 0 ok, 1 error, 2 usage error, 3 no input files, 4 corrupt input with --strict.\n\
                  Docs: https://github.com/0xRD/forensic-hunter"
)]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// Parse every event and write it out (default: full-fidelity JSONL).
    Parse(ParseArgs),
    /// Triage summary: volumes per channel/EventID/day/hour, top accounts and
    /// hosts, time gaps, log clearing, per-file time ranges and coverage.
    Stats(StatsArgs),
    /// Find events matching filters (default: `llm` format, capped).
    Search(SearchArgs),
    /// Merged, time-sorted timeline across files.
    Timeline(TimelineArgs),
    /// Show one event in full by its stable id (`<file key>:<record id>`).
    Show(ShowArgs),
    /// Normalise Hayabusa JSON/JSONL detections into the `llm` format.
    Hayabusa(HayabusaArgs),
    /// Run Sigma / Hayabusa detection rules over the evidence (built in:
    /// no Hayabusa binary needed).
    Sigma(SigmaArgs),
    /// List the indicators of compromise in the evidence: IP addresses,
    /// domains, URLs, file hashes and e-mail addresses, with their events.
    #[command(visible_alias = "iocs")]
    Ioc(IocArgs),
    /// Sweep every detection checklist in one pass: log source coverage,
    /// query hits, and a pre-filled checklist-status file for review.
    Checklist(ChecklistArgs),
}

#[derive(Args, Debug, Clone)]
pub struct Common {
    /// Worker threads (0 = one per physical core; at most 1024).
    #[arg(long, short = 't', default_value_t = 0, global = true,
          value_parser = clap::builder::RangedU64ValueParser::<usize>::new().range(0..=1024))]
    pub threads: usize,
    /// Disable the progress line on stderr.
    #[arg(long, global = true)]
    pub no_progress: bool,
    /// Suppress the run summary on stderr.
    #[arg(long, short = 'q', global = true)]
    pub quiet: bool,
    /// Treat corrupt chunks or records as fatal (exit code 4).
    #[arg(long, global = true)]
    pub strict: bool,
    /// Verify chunk checksums (a mismatch marks the chunk as bad).
    #[arg(long, global = true)]
    pub checksums: bool,
    /// Display timestamps in this IANA time zone (e.g. Europe/Paris) instead of UTC.
    #[arg(long, global = true, value_name = "TZ")]
    pub tz: Option<String>,
    /// Decode every record through the JSON path (testing only).
    #[arg(long, global = true, hide = true)]
    pub slow_decoder: bool,
    /// Registry: also one event per key of each hive (channel Registry, id 1).
    #[arg(long, global = true)]
    pub registry_keys: bool,
    /// Firewall logs: time zone of the lines that name none (IANA name; default UTC).
    #[arg(long, global = true, value_name = "TZ")]
    pub log_tz: Option<String>,
    /// Firewall logs: year of the last line, for lines without a year
    /// (default: guessed from the file's date).
    #[arg(long, global = true, value_name = "YEAR",
          value_parser = clap::value_parser!(i16).range(1990..=2200))]
    pub log_year: Option<i16>,
    /// Extra field map (TOML, same format as the built-in map).
    #[arg(long, global = true, value_name = "FILE")]
    pub map: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum OutFormat {
    Csv,
    Jsonl,
    Llm,
}

impl From<OutFormat> for forhunt_output::Format {
    fn from(f: OutFormat) -> Self {
        match f {
            OutFormat::Csv => forhunt_output::Format::Csv,
            OutFormat::Jsonl => forhunt_output::Format::Jsonl,
            OutFormat::Llm => forhunt_output::Format::Llm,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum Split {
    /// One output file per input EVTX file.
    File,
    /// One output file per computer (endpoint) name.
    Host,
}

#[derive(Args, Debug, Clone)]
pub struct OutputArgs {
    /// Output file (`-` for stdout). All inputs are concatenated into it.
    #[arg(long, short = 'o', default_value = "-")]
    pub output: String,
    /// Write one file per input file or per host into this directory
    /// instead of a single output (see --split).
    #[arg(long, short = 'O', value_name = "DIR")]
    pub output_dir: Option<std::path::PathBuf>,
    /// With --output-dir: split by input file (default) or by computer name.
    #[arg(long, value_enum, default_value_t = Split::File, requires = "output_dir")]
    pub split: Split,
    /// `llm` format: maximum characters per value before truncation (0 = no limit).
    #[arg(long, default_value_t = 256, value_name = "N")]
    pub max_value_len: usize,
    /// `llm` format: keep every field, not only the mapped key fields.
    #[arg(long)]
    pub all_fields: bool,
    /// `llm` format: keep only these fields in `d` (short or full names,
    /// comma-separated), e.g. `--fields user,img,cmd,pimg`.
    #[arg(long, value_delimiter = ',', value_name = "NAMES")]
    pub fields: Vec<String>,
}

#[derive(Args, Debug, Clone, Default)]
pub struct FilterArgs {
    /// Event ids: `4624`, `4624,4625`, `4720-4738`. Repeatable.
    #[arg(long = "event-id", short = 'e', value_name = "IDS")]
    pub event_id: Vec<String>,
    /// Channel name or alias (Security, Sysmon, PS, ...), `*` globs allowed. Repeatable or comma-separated.
    #[arg(long, short = 'c', value_name = "NAME")]
    pub channel: Vec<String>,
    /// Only events at or after this time (ISO 8601; no offset = UTC).
    #[arg(long, value_name = "TIME")]
    pub since: Option<String>,
    /// Only events at or before this time.
    #[arg(long, value_name = "TIME")]
    pub until: Option<String>,
    /// Field condition: `Name=value` (case-insensitive, hex-aware), `Name!=value`,
    /// `Name~substring`, `Name!~substring` (does not contain), `Name>N`, `Name>=N`, `Name<N`, `Name<=N` (decimal or 0x number). System fields (Computer, Channel, Provider) work too. Repeatable, ANDed.
    #[arg(long, short = 'f', value_name = "COND")]
    pub field: Vec<String>,
    /// Case-insensitive regex on any value, or on one field with `Name=REGEX`. Repeatable, ANDed.
    #[arg(long, short = 'r', value_name = "[NAME=]REGEX")]
    pub regex: Vec<String>,
    /// Computer name (exact, or the short name of an FQDN). Repeatable or comma-separated.
    #[arg(long, value_name = "HOST")]
    pub computer: Vec<String>,
}

#[derive(Args, Debug)]
pub struct ParseArgs {
    /// Files, directories (recursive) or globs.
    #[arg(required = true, value_name = "PATHS")]
    pub paths: Vec<String>,
    #[arg(long, short = 'F', value_enum, default_value_t = OutFormat::Jsonl)]
    pub format: OutFormat,
    /// Only events from this computer (exact, or the short name of an FQDN). Repeatable or comma-separated.
    /// Other filters live in `search`.
    #[arg(long, value_name = "HOST")]
    pub computer: Vec<String>,
    #[command(flatten)]
    pub out: OutputArgs,
    #[command(flatten)]
    pub common: Common,
}

#[derive(Args, Debug)]
pub struct SearchArgs {
    #[arg(required = true, value_name = "PATHS")]
    pub paths: Vec<String>,
    #[command(flatten)]
    pub filter: FilterArgs,
    /// Maximum events written (default: 200 for `llm`, unlimited otherwise; 0 = unlimited).
    #[arg(long, short = 'n')]
    pub limit: Option<usize>,
    #[arg(long, short = 'F', value_enum, default_value_t = OutFormat::Llm)]
    pub format: OutFormat,
    #[command(flatten)]
    pub out: OutputArgs,
    #[command(flatten)]
    pub common: Common,
}

#[derive(Args, Debug)]
pub struct TimelineArgs {
    #[arg(required = true, value_name = "PATHS")]
    pub paths: Vec<String>,
    #[command(flatten)]
    pub filter: FilterArgs,
    /// Maximum events written, earliest first (default: 200 for `llm`, unlimited otherwise; 0 = unlimited).
    #[arg(long, short = 'n')]
    pub limit: Option<usize>,
    #[arg(long, short = 'F', value_enum, default_value_t = OutFormat::Llm)]
    pub format: OutFormat,
    /// Memory budget for sorting before spilling to temporary files, in MiB
    /// (smaller sorted runs are also more cache-friendly).
    #[arg(long, default_value_t = 256, value_name = "MIB")]
    pub mem_budget: usize,
    #[command(flatten)]
    pub out: OutputArgs,
    #[command(flatten)]
    pub common: Common,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum StatsFormat {
    Llm,
    Json,
    Csv,
}

#[derive(Args, Debug)]
pub struct StatsArgs {
    #[arg(required = true, value_name = "PATHS")]
    pub paths: Vec<String>,
    #[command(flatten)]
    pub filter: FilterArgs,
    #[arg(long, short = 'F', value_enum, default_value_t = StatsFormat::Llm)]
    pub format: StatsFormat,
    /// Rows per "top" table.
    #[arg(long, default_value_t = 10, value_name = "N")]
    pub top: usize,
    /// Report quiet periods longer than this many minutes.
    #[arg(long, default_value_t = 60, value_name = "MIN")]
    pub gap_minutes: i64,
    #[arg(long, short = 'o', default_value = "-")]
    pub output: String,
    #[command(flatten)]
    pub common: Common,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum ShowFormat {
    Json,
    #[value(alias = "raw")]
    Xml,
    Llm,
}

#[derive(Args, Debug)]
pub struct ShowArgs {
    /// Event id(s) as printed by other commands, e.g. `a1b2c3d4:4821`.
    #[arg(required = true, value_name = "ID")]
    pub ids: Vec<String>,
    /// Where to look for the file (files, directories, globs).
    #[arg(long, short = 'p', value_name = "PATHS", default_value = ".")]
    pub path: Vec<String>,
    /// `xml`: the record in its native form (EVTX XML; hex dump for $MFT, $J and
    /// decompressed prefetch).
    #[arg(long, short = 'F', value_enum, default_value_t = ShowFormat::Json)]
    pub format: ShowFormat,
    #[arg(long, short = 'o', default_value = "-")]
    pub output: String,
    #[command(flatten)]
    pub common: Common,
}

#[derive(Args, Debug)]
pub struct HayabusaArgs {
    /// Hayabusa output: `dfir-timeline -t jsonl` (4.x) or `json-timeline` (2.x), JSONL or a JSON array. `-` for stdin.
    #[arg(value_name = "FILE")]
    pub input: String,
    /// Only keep detections at or above this level (informational, low, medium, high, critical).
    #[arg(long, default_value = "low")]
    pub min_level: String,
    /// Maximum detections written (0 = unlimited).
    #[arg(long, short = 'n', default_value_t = 200)]
    pub limit: usize,
    /// One line per (rule, level, host) with count, first/last time and up to 5
    /// sample event ids, instead of one line per detection.
    #[arg(long, short = 'g')]
    pub group: bool,
    /// Directories or files holding the scanned EVTX, to attach forhunt ids to detections.
    #[arg(long, short = 'p', value_name = "PATHS")]
    pub evtx: Vec<String>,
    #[arg(long, default_value_t = 256, value_name = "N")]
    pub max_value_len: usize,
    #[arg(long, short = 'o', default_value = "-")]
    pub output: String,
    #[command(flatten)]
    pub common: Common,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum SigmaFormat {
    /// Compact detections (like `forhunt hayabusa`), capped, with a summary line.
    Llm,
    /// One line per detection: rule, level, author, MITRE tags and the full event.
    Jsonl,
}

#[derive(Args, Debug)]
pub struct SigmaArgs {
    /// Evidence: files, directories (recursive) or globs.
    #[arg(required = true, value_name = "PATHS")]
    pub paths: Vec<String>,
    /// Rule folders or files: a hayabusa-rules checkout (its config/ is used)
    /// or your own Sigma rules. Repeatable. Default: $FORHUNT_RULES, else
    /// the rules/ folder of the install prefix.
    #[arg(long, short = 'R', value_name = "DIR")]
    pub rules: Vec<PathBuf>,
    /// Only run rules at or above this level (informational, low, medium, high, critical).
    #[arg(long, default_value = "low")]
    pub min_level: String,
    /// Also run the rules of noisy_rules.txt (skipped by default, like Hayabusa).
    #[arg(long)]
    pub noisy: bool,
    /// Also run deprecated and unsupported rules.
    #[arg(long)]
    pub deprecated: bool,
    /// Only these rule ids. Repeatable.
    #[arg(long = "rule-id", value_name = "ID")]
    pub rule_id: Vec<String>,
    /// How rules use their `logsource`: `auto` (rules naming a Channel run
    /// as written, others are mapped to the Windows logs holding such
    /// events: SigmaHQ rules), `sigma` (always mapped), `as-written`.
    #[arg(long, default_value = "auto", value_name = "PROFILE")]
    pub profile: String,
    /// Profile of one rule folder: `DIR=PROFILE`. Repeatable.
    #[arg(long = "profile-for", value_name = "DIR=PROFILE")]
    pub profile_for: Vec<String>,
    /// List the loaded rules (JSONL) instead of scanning.
    #[arg(long)]
    pub list_rules: bool,
    /// Only events at or after this time (ISO 8601; no offset = UTC).
    #[arg(long, value_name = "TIME")]
    pub since: Option<String>,
    /// Only events at or before this time.
    #[arg(long, value_name = "TIME")]
    pub until: Option<String>,
    /// Only events from this computer. Repeatable or comma-separated.
    #[arg(long, value_name = "HOST")]
    pub computer: Vec<String>,
    #[arg(long, short = 'F', value_enum, default_value_t = SigmaFormat::Llm)]
    pub format: SigmaFormat,
    /// Maximum detections written, the most severe kept (default: 200 for
    /// `llm`, unlimited for `jsonl`; 0 = unlimited).
    #[arg(long, short = 'n')]
    pub limit: Option<usize>,
    /// One line per (rule, host) with count, first/last time and up to 5
    /// sample event ids, instead of one line per detection.
    #[arg(long, short = 'g')]
    pub group: bool,
    #[arg(long, default_value_t = 256, value_name = "N")]
    pub max_value_len: usize,
    #[arg(long, short = 'o', default_value = "-")]
    pub output: String,
    #[command(flatten)]
    pub common: Common,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum IocType {
    /// IPv4 and IPv6.
    Ip,
    Ipv4,
    Ipv6,
    Domain,
    Url,
    /// MD5, SHA-1 and SHA-256.
    Hash,
    Md5,
    Sha1,
    Sha256,
    Email,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum IocSort {
    /// Most events first.
    Count,
    /// Fewest events first.
    Rare,
    /// First seen first.
    First,
}

#[derive(Args, Debug)]
pub struct IocArgs {
    /// Evidence: files, directories (recursive) or globs.
    #[arg(required = true, value_name = "PATHS")]
    pub paths: Vec<String>,
    #[command(flatten)]
    pub filter: FilterArgs,
    /// Only these types. Repeatable or comma-separated.
    #[arg(
        long = "type",
        short = 'T',
        value_enum,
        value_delimiter = ',',
        value_name = "TYPES"
    )]
    pub types: Vec<IocType>,
    /// Leave out internal ones: private and reserved addresses, internal
    /// names, and the domains of the computers in the evidence.
    #[arg(long)]
    pub public: bool,
    /// Write values defanged (`1[.]1[.]1[.]1`, `hxxps://evil[.]com/a`).
    #[arg(long)]
    pub defang: bool,
    /// Order within a type; public ones always come before internal ones.
    #[arg(long, value_enum, default_value_t = IocSort::Count)]
    pub sort: IocSort,
    /// Maximum written per type (default: 25 for `llm`, unlimited otherwise; 0 = unlimited).
    #[arg(long, short = 'n')]
    pub limit: Option<usize>,
    #[arg(long, short = 'F', value_enum, default_value_t = OutFormat::Llm)]
    pub format: OutFormat,
    #[arg(long, short = 'o', default_value = "-")]
    pub output: String,
    #[command(flatten)]
    pub common: Common,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum ChecklistFormat {
    Md,
    Json,
}

#[derive(Args, Debug)]
pub struct ChecklistArgs {
    /// Evidence: files, directories or globs.
    #[arg(required = true, value_name = "PATHS")]
    pub paths: Vec<String>,
    /// Machine-readable checklists (skill/references/checklists/checklists.json).
    #[arg(long, short = 'k', value_name = "FILE")]
    pub checks: std::path::PathBuf,
    /// Only checks of these tactics (e.g. credential-access). Repeatable.
    #[arg(long)]
    pub tactic: Vec<String>,
    #[arg(long, short = 'F', value_enum, default_value_t = ChecklistFormat::Md)]
    pub format: ChecklistFormat,
    /// Markdown: list only the rows to work on (HIT?, REVIEW) and the
    /// summary; the full table is still in the JSON format.
    #[arg(long)]
    pub actionable: bool,
    /// Count only matches at or after this time, e.g. to leave out the
    /// build of the image. Coverage still looks at the whole evidence.
    #[arg(long, value_name = "TIME")]
    pub since: Option<String>,
    /// Count only matches at or before this time.
    #[arg(long, value_name = "TIME")]
    pub until: Option<String>,
    #[arg(long, short = 'o', default_value = "-")]
    pub output: String,
    #[command(flatten)]
    pub common: Common,
}
