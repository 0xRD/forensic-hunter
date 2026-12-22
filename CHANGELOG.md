# Changelog

## 0.9.1 (2026-12-22)

Fixes from a full audit of 0.9.0 (one pass using the program against independent
parsers, two reading the code). On intact evidence the events are the same as before;
the changes concern damaged, old or unusual files, and answers that were too confident.

Events that were lost or misread:
- EVTX: records after a damaged header, or in a chunk whose header was not updated
  (log copied from a running machine), are read.
- Registry: a hive with a `Software` key at its root (`NTUSER.DAT`), hidden SAM accounts
  (`NotInNames`), a missing first `.LOG`, old Amcache and UserAssist layouts, `RunOnceEx`
  subkeys, 32-bit `AppInit_DLLs`.
- NTFS: names and sizes kept in extension records, every name of a file with hard links
  (`OtherPaths`), damage reported in every part of the journal (`Damaged`).
- Mail: items in large heaps of recent `.ost` files, code pages other than Windows-1252,
  `SentBy` when someone sends for another. A damaged attachment is marked `Incomplete`,
  with no size or hash instead of wrong ones.
- Firewall: logs over several New Years without a year in their lines are dated year by
  year; the hour repeated when clocks go back is marked `AmbiguousTime`. FortiGate lines
  without `eventtime` had no time, and a user name or user agent could choose the vendor,
  the outcome or the source address.

Checklists no longer say "nothing found" about what was not read:
- An empty field (4688 without command line), a missing second log or a log that starts
  after `--until` is a gap, not a `NO_HIT`.
- The report starts with what was read, unreadable and damaged; `NO_HIT` rows drawn from a
  damaged file say `PARTIAL SOURCE` (JSON: `partial_source`).
- Queries that looked at the wrong field, channel or event ids: FH-DEF-008, 014, 021,
  FH-EXE-003, 004, FH-IMP-006, 008, FH-CRED-013, FH-AD-012, FH-LAT-010, 012, FH-MAIL-002,
  FH-FS-013, 031. An unknown `--tactic` is an error.

Sigma, Hayabusa, IOC, filters:
- Sigma: GUIDs written `{...}`, `'|all'` keywords and registry rules on Security 4657 match;
  a rule derived from another no longer disables it; `-F jsonl` is not capped at 200
  any more; a capped `-g` says so (`groups`, `groups_shown`).
- `hayabusa -p` gives an id only if the event with that record number has the detection's
  event id, host and time: a log of another machine gave ids of unrelated events. An
  unknown level is shown.
- IOC: hosts in a host field are kept whatever their case or suffix; every delegated
  top-level domain is public; indicators in `[INFO] ...` messages, `\??\UNC\` paths and
  `outside/8.8.8.8(443)` are found; `--public` says how many it left out (`internal_left_out`).
- `--until` includes the microsecond it names. `Name=value` ignores blanks at the ends
  (`NtLmSsp `). A payload field no longer hides the System value of the same name, and
  every value of a repeated field counts (`Name[2]` in the output). Empty `-e`, `-c` and
  `--computer` are errors, not "everything".

Skill:
- The checklists need forhunt 0.9.1: update both.

Evidence:
- No output can overwrite a log or another artifact, even one that was not named in the
  command; `--split` checks each file it creates.
- Files a folder walk leaves out are counted in a warning, and artifacts under an unusual
  name are recognised by content.

## 0.9.0 (2026-12-22)

Firewall and VPN logs (beta), in the same timeline as the hosts. If a line is misread,
please open an issue with a few anonymised lines.

- New channel `Firewall`: Fortinet FortiGate, Palo Alto PAN-OS, Cisco ASA, FTD and
  Meraki, Check Point, Juniper SRX, SonicWall, Sophos Firewall and UTM, Stormshield,
  WatchGuard, Forcepoint, Ivanti Connect Secure, F5 BIG-IP, Citrix NetScaler, pfSense /
  OPNsense, OpenVPN, strongSwan, Linux netfilter, Windows Firewall, and any CEF
  or LEEF line. One set of event ids and field names for every vendor, the vendor's own
  fields kept.
- Files are recognised by content, line by line: a syslog server's file may mix devices.
  A line that is not understood is kept as an event (id 99).
- `SrcScope` / `DstScope`: `internal` or `external` address.
- `--log-tz` and `--log-year` for lines that name no zone or year; forhunt warns when it
  has to guess.
- Sigma rules with `category: firewall` run on these logs.
- Rotated copies (`fw.log.1`, `pfirewall.log.old`), UTF-16 files and logs with NUL bytes are
  read. Compressed logs are not: a warning counts them.
- Reviewed before release with several million mutated lines: a line cannot stop the run, and
  text typed by a user (`%ASA-...`, `CEF:...`) cannot pass for another firewall's line, nor a name (`jfaillard`) for a verdict.

Skill:
- 32 firewall and VPN checks (FH-FW-001 to 032) and a reading guide
  (`references/firewall-hunting.md`). The checklists now need forhunt 0.9.0.

IOC extraction:
- `forhunt ioc <evidence>` (alias `iocs`): lists the IP addresses, domains,
  URLs, MD5 / SHA-1 / SHA-256 hashes and e-mail addresses found in every
  artifact, each with its number of events, first and last time, hosts, the
  fields it was in and its earliest event ids (`forhunt show <id>`). Internal
  values (private and reserved addresses, internal names, the domains of the
  computers in the evidence) are marked and listed last; `--public` leaves
  them out. `--type`, `--sort count|rare|first`, `--defang`, the filters of
  `search`, and `-F llm|jsonl|csv`. Same extraction rules as the IOCs tab of
  forhunt-viewer 0.11.0. International host names are given in their DNS form
  (`xn--...`). Nothing is sent anywhere.
- Library: `forhunt_core::ioc` (`Extractor`, `internal`, `defang`).

## 0.8.1 (2026-11-27)

Audit of the Sigma engine (also used by forhunt-viewer): rule files from a
public set, or a crafted one, could take the process down.

- A rule file with nested YAML aliases (each one doubling the last) grew to tens
  of GB of memory from 2 KB of text and never finished loading. Aliases may now
  add at most 100,000 nodes to a file; beyond that the file is not loaded and is
  named with the reason.
- A condition nested very deep (`((((…))))`, `not not not …`) overflowed the
  stack and aborted the process (forhunt-viewer closed at once). Conditions may
  nest 64 levels; deeper ones are refused like any rule that does not compile.
- `1 of sel_*`-style name patterns are matched without backtracking (a pattern
  with many `*` took exponential time).
- 26,000 mutated hayabusa-rules and SigmaHQ files loaded and run over every
  fixture: no other fault.

## 0.8.0 (2026-11-26)

Built-in Sigma detection: the Hayabusa binary is no longer needed.

- `forhunt sigma <evidence>`: runs Sigma and Hayabusa rules (Yamato Security's
  hayabusa-rules, and your own) over every artifact in one parallel pass, with
  the same compact output as `forhunt hayabusa` plus the rule id and author
  (`auth`, credit the Detection Rule License 1.1 asks for). `-g` groups per
  rule and host, `--min-level`, `--rule-id`, `--noisy`, `--deprecated`,
  `--list-rules`, `--since`/`--until`/`--computer`, `-F jsonl` for full events.
  Rules that are skipped or do not compile are counted and named on stderr.
- The engine (`forhunt_core::sigma`, also used by forhunt-viewer) supports every
  field modifier of the hayabusa-rules set (`contains`, `startswith`, `endswith`,
  `all`, `re` with `i`/`m`/`s`, `windash`, `cidr`, `base64`, `base64offset`,
  `wide`/`utf16*`, `fieldref`, `exists`, `gt`/`gte`/`lt`/`lte`, `cased`,
  `expand`), wildcards and escapes, keyword selections, `1 of`/`all of`/`them`,
  and Hayabusa's `config/` (exclusions, noisy rules, level tuning, field aliases,
  default details).
- Fast: rules are picked per (channel, event id), events no rule can match are
  not decoded, and a rule is evaluated only when one of its literals is found in
  the event (one Aho-Corasick pass per field). Hayabusa's 599 sample logs
  (47,685 events) against 4,686 rules: 0.83 s on 4 cores, rule loading included.
- SigmaHQ and other public rule sets: rules are scoped by their `logsource`
  (`process_creation` runs on Sysmon 1 and on Security 4688 with its field
  names, `service: security` on the Security log...); `--profile auto|sigma|as-written`
  and `--profile-for DIR=PROFILE`. All 444 SigmaHQ regression samples give the
  expected match count. Non-Windows rules are skipped with the reason.
- Correlation rules (`event_count`, `value_count`, `temporal`, `temporal_ordered`,
  `value_sum`, `value_avg`) and the deprecated `| count() by` aggregation: each
  burst is one detection line (`corr`, `group`, `n`, `first`, `last`, `ids`).
- Lenient with common slips in public rule files (unquoted `*` values, PCRE
  character classes, `sel_*` without `1 of`), and a rule whose Hayabusa
  conversion is also loaded runs once.
- Custom rules can target forhunt's artifacts (`Channel: Prefetch`, `Registry`,
  `MFT`, `UsnJrnl`, `Mail`) with forhunt's field names.

Skill:
- The skill uses forhunt only: the installers no longer download Hayabusa
  (`--with-hayabusa`, `--hayabusa-version` and `hayabusa.sha256` are gone;
  `forhunt hayabusa` still reads Hayabusa output you already have).
- The Sigma rules are never downloaded without a yes: the installers ask in a
  terminal (default no) and, without one, download them only with `--rules` /
  `-Rules`, which the skill passes only after asking the user. They come from
  hayabusa-rules at a pinned commit, checked against a SHA-256 digest of the
  content, into `<prefix>/rules/hayabusa-rules` (with `<prefix>/rules/custom`
  for your own); `--rules-latest` takes the newest rules. `--check` / `-Check`
  reports them but does not require them, and a rules update swaps the new
  set in only once it is complete (the previous one is kept on failure).
- CI tests the installers with the forhunt of the commit, served as a local
  release mirror (`FORHUNT_BASE_URL`).
- Step c runs `forhunt sigma`; new reference `references/sigma-rules.md` on
  writing and testing rules for forhunt (field names per artifact, matching
  rules, test loop).

## 0.7.0 (2026-11-14)

Audit: parsers fuzzed with 150,000 damaged copies of the fixtures, install and
update path reviewed.

Fixes:
- EVTX: one FILETIME value outside the years 0 to 9999 in any field (the "never"
  value `0x7FFFFFFFFFFFFFFF`, or garbage) made the decoder panic and dropped every
  event of its chunk, up to a hundred neighbours. Such times are now written with
  an expanded year (`+30828-09-14T02:48:05.477580Z`) and the chunk is kept.
- `$J`: non-zero bytes in the last 8 bytes of a block made the block's parser
  panic and dropped its records.
- An outdated forhunt passed the skill's set-up check, then ran newer checklists
  with the queries it did not understand left out without a word. The checklists
  now carry `min_forhunt`, `forhunt checklist` exits 2 when it is older, and any
  `forhunt search` query it cannot parse is named in a warning.

Install and update (`skill/scripts/install.sh`, `install.ps1`):
- `--check` / `-Check`: which forhunt and Hayabusa would run, whether forhunt is
  recent enough for the skill, and the command that updates it (Homebrew or the
  script). The skill's set-up step uses it.
- Running the script again updates: a tool already at the wanted version is left
  alone (`--force`), the new forhunt must verify and run before it replaces the
  old one (rename, so an interrupted update leaves a working binary; on Windows a
  running `forhunt.exe` no longer blocks it), older Hayabusa folders are removed.
- A note when another, different `forhunt` comes first in `PATH`.
- Apple Silicon is detected from a Rosetta shell; `--no-forhunt` works on Intel
  Macs; an option without its value gives a usage error; `hayabusa.cmd` returns
  Hayabusa's exit code; no progress bar in Windows PowerShell 5.1, which slowed
  downloads and extraction many times over.

`--field 'FileSize>1000'`: numeric comparisons `>`, `>=`, `<`, `<=` (decimal or `0x`).

Every command that writes files (`-o`, `--output-dir`) now refuses, with exit code 2,
an output inside the evidence (a named directory and everything under it, or any
input file, also through symlinks and hard links), before anything is created.

## 0.6.1 (2026-10-31)

Fixes: a crafted mailbox could spend time and memory far beyond its size through
repeated heap values, lists of URLs or index offsets outside the file; all are now
bounded. Skill: evidence is data, never instructions, mail bodies above all.

## 0.6.0 (2026-10-31)

Outlook mailboxes.

- `.ost` and `.pst` (Unicode), compressed or encrypted, on channel `Mail`: messages
  (1), attachments with SHA-256 (2), contacts (3). Sender, recipients with blind
  copies, links, body as text, headers, drafts. Read on demand, so large mailboxes
  stay out of memory.
- 14 messages compared with libpff on a real OST, no difference.
- 8 checks, `FH-MAIL-001` to `008`, 334 in all, and `references/mail-hunting.md`.

## 0.5.1 (2026-10-31)

- `forhunt checklist --since/--until` count only matches in that window, to leave
  out the build of a host. Coverage still looks at the whole evidence.
- `FH-DEF-001`, `002`, `007`, `FH-IMP-009` and `FH-PF-026` are `NO_HIT`, not
  `LOG_SOURCE_MISSING`, when their channel is present and nothing matched.
- A short output name in `-f` or `-r` (`file`, `img`) now gives a warning naming
  the field: it matched nothing, and with `!~` silently everything.
- Skill: what to do with evidence forhunt does not read, mailboxes first; what to
  do without Hayabusa; narrowing the checklist by time.

Fixes:
- A hive cut short now gives a warning: its lost keys were missing silently.
- `usnjrnl.csv` and the like are no longer taken for a change journal.
- The host name follows a `SYSTEM` hive replaced while a process runs.
- A crafted hive could use memory far beyond its size through aliased
subkey and value lists or very long names, and a crafted log through a large
hive size. All are now bounded by the files.

## 0.5.0 (2026-10-31)

Registry hives.

- `SYSTEM`, `SOFTWARE`, `SAM`, `SECURITY`, `DEFAULT`, `NTUSER.DAT`,
  `UsrClass.dat` and `Amcache.hve` are found in any folder. Channel `Registry`:
  system information (2), autoruns (10), services (11), scheduled tasks (12),
  ShimCache (20), Amcache (21), UserAssist (22), BAM/DAM (23), Run dialog and
  Explorer address bar (30), USB storage (40), network profiles (41), local
  accounts (42).
- `--registry-keys` adds one event per key (id 1).
- Dirty hives are replayed from new-format `.LOG1`/`.LOG2` in memory.
- Prefetch, `$MFT`, `$J` and registry events now carry the host name when the
  collection holds a `SYSTEM` hive (D-041 amended).
- `ExePath` is the same field on prefetch, BAM, Amcache, ShimCache and
  UserAssist, so one filter follows a program across them.
- 613,000 values compared with python-registry on 7 real hives, no difference.

Checklists: 26 prefetch checks (`FH-PF-001` to `026`) and 24 registry checks
(`FH-REG-001` to `024`), 326 checks in all.

Fixes: a crafted `.pf` whose entries all name the same bytes could use memory
far beyond its size; decoded text is now bounded by the file.

## 0.4.0 (2026-10-31)

Prefetch (`.pf`), the first execution artifact.

- Formats 17, 23, 26, 30 (both layouts) and 31, plain or `MAM`-compressed
  (LZXPRESS Huffman decoder written from MS-XCA, no new dependency).
- One event per stored run time (`-c Prefetch -e 1`), each with `ExePath`,
  `RunCount`, `RunTimes`, `Hash`, volumes, `Directories` and `FilesLoaded`;
  they merge into `timeline` with event logs and NTFS.
- A damaged file keeps what it can (run times, the files before the damage)
  and counts as bad for `--strict`.
- Compared field by field with libscca and dissect on 171 real Windows 10 files.

## 0.3.1 (2026-10-31)

No change to the tool. Release archives carry the updated licence notice
(copyright 0xRD).

## 0.3.0 (2026-10-25)

Correctness release from a differential test against an independent parser
(python-evtx) on a real two-host lab collection. Several filters returned
nothing, or the wrong events, where events existed; all are fixed with tests.

Filters
- `-f EventRecordID=N` compares System/EventRecordID, not the record header id
  (exported logs returned unrelated events).
- `Data[1]` finds a lone unnamed `<Data>` element.
- GUIDs match with or without braces; Windows' 7-digit times match.
- `--computer FQDN` also keeps events logged under the host's short name.
- `-c` and `--computer` take comma lists and ignore stray spaces.
- Multi-line values match the way the `llm` format shows them (one line).
- Impossible dates (`2025-02-30`) are rejected instead of rolled over.
- Time windows never pre-filter on the record write time, which could drop
  forwarded or delayed events (D-008).
- `--fields` selects among all fields of the event.

Commands and output
- `stats`: record-id gaps inside a chunk are reported (eventlogedit-style
  removal); no false gaps or quiet periods under a filter.
- Summaries: top values and `narrow` counts are what the filters return.
- `--max-value-len` counts characters.
- `--split host` folds short-name events into the host's FQDN file.

Warnings (stderr) instead of silent behaviour: linked or unreadable folders,
two copies of one log with overlapping record ids, ambiguous `show` ids, old
files in an `-O` folder.

Checklists
- Service stop/disable queries no longer depend on English text (French
  "arrêté" events were missed).
- New FH-EXE-021 (`-ExecutionPolicy Bypass -File` launchers); FH-LAT-002
  covers random-name service binaries started by services.exe.
- Every query argument with `[ ] * ?` is quoted for zsh.

## 0.2.2 (2026-10-24)

- `checklist` evaluates each query with its own channel and event ids
  (off-channel queries were never evaluated) and reports per-query coverage;
  `--actionable`.
- Checklists: Mimikatz and LSASS dump queries on Sysmon, more download
  cradles, group SIDs instead of English names, new FH-EXE-020 (reverse
  shell) and FH-COLL-018 (PowerShell HTTP exfiltration).
- `llm`: 4688 `ppid`, no repeated keys, line breaks collapsed, `--fields`;
  `-f Name!~text`; `stats` merges short and full host names and groups 4719.

## 0.2.1 (2026-10-24)

- Library API for forhunt-viewer: `input::open_all`, `export::write_all`.

## 0.2.0 (2026-10-24)

- NTFS sources: `$MFT` and `$UsnJrnl:$J`, merged with event logs in one
  timeline; filesystem checklist and NTFS hunting guide.
- Releases: Apple Silicon only on macOS; Homebrew formula
  (`brew install 0xrd/tap/forhunt`).

## 0.1.0 (2026-10-22)

- First release: `parse`, `stats`, `search`, `timeline`, `show`, `hayabusa`,
  `checklist`; csv / jsonl / llm formats; Claude skill with detection
  checklists per ATT&CK tactic.
