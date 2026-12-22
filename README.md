# Forensic Hunter

**`forhunt`**: a very fast, single-binary Windows forensic toolkit for event
logs (EVTX), NTFS metadata (`$MFT`, `$UsnJrnl:$J`), prefetch, registry hives, Outlook mailboxes
and the firewall / VPN logs of the main vendors,
built to be driven by
an LLM with a limited context window, plus a
**Claude skill** that turns Claude into a systematic, checklist-driven Windows
forensic analyst.

![forhunt search on synthetic event logs: failed logons, an encoded PowerShell command and a cleared audit log](docs/demo.svg)

Real output, on the synthetic logs in `fixtures/synthetic/`; long lines cut
for the picture.

- **Fast**: 64 KiB chunks read with positional I/O and processed in parallel across
  files and directories, purpose-built decoder, streaming output.
  See [benchmarks](#benchmarks).
- **One static binary** for Linux (musl), macOS and Windows. No runtime.
- **LLM-friendly output**: compact `llm` JSONL with short stable keys, value
  truncation markers, stable event ids, deterministic order, a default cap of
  200 events and a final summary line with suggested filters to narrow.
- **Robust**: corrupt or truncated logs never crash it; bad chunks and records
  are counted and reported (`--strict` makes them fatal).
- **Forensically sound**: inputs are only opened read-only, never modified.
- **NTFS timeline**: `$MFT` records become timestamp events with full paths,
  MACB flags, timestomp indicators, deleted records and download origin
  (Zone.Identifier); `$J` change-journal entries become create / rename /
  delete events. Both merge with event logs in one timeline.
- **Prefetch**: `.pf` files of every format from XP to Windows 11, compressed
  or not, become one "Program executed" event per stored run time, with run
  count, program path, volumes, directories and loaded files.
- **Registry**: `SYSTEM`, `SOFTWARE`, `SAM`, `NTUSER.DAT`, `Amcache.hve` and
  friends become events for what answers questions: services, autoruns,
  scheduled tasks, ShimCache, Amcache, BAM, UserAssist, Run dialog history, USB
  devices, networks and local accounts. Dirty hives are brought up to date from
  their `.LOG1`/`.LOG2`, in memory. The `SYSTEM` hive also names the host on
  prefetch and NTFS events of the same collection.
- **Mail**: `.ost` and `.pst` (Unicode) become events for every message,
  attachment (with SHA-256) and contact: sender, recipients with blind copies,
  links, body as text, headers, and drafts. Compressed and encrypted stores are
  read, and a mailbox of any size stays out of memory.
- **Firewall and VPN logs (beta)**: Fortinet, Palo Alto, Cisco, Check Point, Sophos,
  Stormshield and [more](#supported-firewalls-and-vpns), with one set of event
  ids and field names for all, in the same timeline as the hosts.
- **Sigma detection built in**: `forhunt sigma` runs Yamato Security's
  hayabusa-rules (4,600+ Sigma and Hayabusa rules) and your own over every
  artifact, in one pass: no Hayabusa binary. Rules are picked per channel
  and event id and gated by their literals: 599 sample logs against 4,686
  rules in 0.8 s.
- **IOC extraction**: `forhunt ioc` lists the addresses, domains, URLs, hashes
  and e-mail addresses of every artifact, with their events, and tells public
  ones from internal ones. Version numbers, file names and other look-alikes
  are left out.
- **Extensible**: an `Artifact`/`Source` abstraction ready for LNK, jump lists
  and shellbags.

## Install

```bash
# Homebrew (macOS Apple Silicon, Linux)
brew install 0xRD/tap/forhunt

# skill installer (forhunt; the Sigma rules only if you say yes; SHA-256 verified)
bash skill/scripts/install.sh            # Windows: skill/scripts/install.ps1

# or from source
cargo install --git https://github.com/0xRD/forensic-hunter forhunt
```

Update with the same tool that installed it:

```bash
brew update && brew upgrade 0xrd/tap/forhunt   # Homebrew
bash skill/scripts/install.sh                  # skill installer: run it again
bash skill/scripts/install.sh --check          # which forhunt runs, and is it recent enough?
```

The skill installer leaves what is already current alone, replaces files only
after the download is verified and runs, and says when another `forhunt` earlier
in `PATH` would still be used. The checklists name the oldest forhunt they work
with: `forhunt checklist` refuses to run checklists newer than itself rather than
skip their queries.

Release archives with SHA-256 checksums: [Releases](https://github.com/0xRD/forensic-hunter/releases)
(x86_64/aarch64 Linux musl, Apple Silicon macOS, x86_64 Windows). Intel Macs:
build from source with `cargo install`.

**macOS: archive downloaded with a browser.** The binary is not notarized, so
Gatekeeper blocks the first run ("cannot be opened because Apple cannot check it
for malicious software"). Homebrew and the installer script are not affected.
Either remove the quarantine flag after checking the SHA-256:

```bash
shasum -a 256 -c forhunt-*-aarch64-apple-darwin.tar.gz.sha256
tar xzf forhunt-*-aarch64-apple-darwin.tar.gz
xattr -d com.apple.quarantine forhunt-*/forhunt
```

or run it once, then open **System Settings > Privacy & Security**, click
**Open Anyway** next to the forhunt message and confirm.

## Usage

```bash
forhunt stats   ./evidence                           # triage summary (start here)
forhunt search  ./evidence -e 4625 -f IpAddress=203.0.113.50
forhunt search  ./evidence -c sysmon -e 1 -r 'CommandLine=-enc\s'
forhunt timeline ./evidence --since 2024-03-11T10:00:00Z --until 2024-03-11T10:30:00Z
forhunt show 4a2aa2ed:53413 -p ./evidence -F xml     # one event in full
forhunt parse   ./evidence -F csv -o all.csv         # full export, all hosts in one file
forhunt parse   ./evidence -F csv --computer WS-07 -o ws07.csv   # one host only
forhunt parse   ./evidence -F csv -O out/ --split host   # one file per host (or --split file)
forhunt sigma   ./evidence --min-level medium -g     # Sigma detections (built in)
forhunt sigma   ./evidence -R my-rules/              # your own rules
forhunt ioc     ./evidence --public                  # IOCs: IPs, domains, URLs, hashes, e-mails
forhunt ioc     ./evidence -T ip,domain --defang -F csv -o iocs.csv   # to share
forhunt hayabusa hayabusa.jsonl -p ./evidence        # normalise Hayabusa output
forhunt search  ./evidence -c MFT -e 16 -f SiLtFn=true   # timestomped files ($MFT)
forhunt search  ./evidence -c Prefetch -f 'ExePath~\USERS\'   # programs run from a profile
forhunt search  ./evidence -f ExePath~winscp             # one program across prefetch, BAM, Amcache, ShimCache
forhunt search  ./evidence -c Registry -e 11             # services
forhunt search  ./evidence -c Mail -e 1 -r 'Urls=.'      # mail with links
forhunt search  ./evidence -c UsnJrnl -e 2               # file deletions ($J)
forhunt search  ./evidence -c Firewall -e 40-43          # what was done on the firewall
```

Filters:
- `-e/--event-id 4624,4720-4738`, `-c/--channel Security,Sysmon` (names,
  aliases such as `Sec`/`PS`, `*` globs) and `--computer WS-07` (short name or
  FQDN, which also matches events logged under the short name) take comma
  lists; repeating them ORs the values.
- `--since/--until`: ISO 8601 (any offset; UTC without one), inclusive, on
  the event's `TimeCreated`.
- `-f Name=value` (case-insensitive; `0x3e7` equals `999`; GUIDs with or
  without braces; Windows' 7-digit times), `Name!=value`, `Name~substring`,
  `Name!~substring`, `Name>N`/`>=`/`<`/`<=` (numbers, decimal or `0x`), and `-r [Name=]REGEX`. Different `-f`/`-r` conditions
  are ANDed. Values match the way they are displayed: multi-line text as
  one line.
- `--limit N` (the `llm` format stops at 200 by default; `0` = all).

Common options: `--fields a,b` (`llm`: keep only these fields), `--threads`,
`--no-progress`, `--tz Europe/Paris` (display only), `--log-tz` / `--log-year`
(firewall lines without a zone or a year), `--strict`,
`--checksums`, `-q`.
Paths may be files, directories (recursive) or globs; any number of them, from
any number of endpoints. Results are concatenated into one output by default
(each row/line carries its source file and computer); `-O DIR --split file|host`
writes one output file per input file or per computer instead.

CSV output (`-F csv`) uses EvtxECmd's column layout (`TimeCreated`, `EventId`,
`MapDescription`, `PayloadData1..6`, `ExecutableInfo`, `Payload`...) plus a
`ForhuntId` column, so it opens directly in Timeline Explorer and similar tools.

Example `llm` output:

```json
{"id":"4a2aa2ed:53413","t":"2024-03-11T10:10:02.000000Z","h":"WS-07.contoso.local","ch":"Sec","eid":4624,"ti":"Logon success","d":{"user":"administrator","dom":"CONTOSO","lt":10,"ip":"203.0.113.50","port":"49732","auth":"NTLM","lproc":"NtLmSsp ","lid":"0x8a3f21","elev":"%%1842","lm":"NTLM V2","keylen":128}}
{"summary":{"cmd":"search","matches":1,"shown":1,"truncated":false,"scanned":2548,"files":1,...}}
```

Anything forhunt cannot handle cleanly is reported on stderr, never skipped
in silence: unreadable files or folders, damaged chunks and records, two
copies of one log with overlapping record ids, ambiguous `show` ids, short and
fully qualified names of one host, leftover files in an `-O` folder.

Exit codes: 0 ok, 1 error, 2 usage, 3 no readable input, 4 corrupt input with `--strict`.
Full reference: [skill/references/forhunt.md](skill/references/forhunt.md).

## Supported firewalls and VPNs

> **Beta.** The parsers were written from vendor formats and public sample logs, not
> yet from many production ones. If a line is missing, misread or left as event 99,
> please [open an issue](https://github.com/0xRD/forensic-hunter/issues/new?title=Firewall%20log%3A%20)
> with the vendor, the product and its version, and a few lines. Issues are public:
> replace real addresses, names and serial numbers first.

| Vendor | Products | Log formats | VPN |
|---|---|---|---|
| Fortinet | FortiGate | key=value, CSV, CEF | IPsec, SSL VPN |
| Palo Alto Networks | PAN-OS firewalls, Panorama | syslog CSV, CEF, LEEF | GlobalProtect |
| Cisco | ASA, Firepower / FTD, Meraki MX | syslog | AnyConnect / Secure Client, IPsec |
| Check Point | Quantum gateways | Log Exporter syslog, CEF, LEEF | Mobile Access, IPsec |
| Juniper | SRX | structured and plain syslog | IPsec |
| Sophos | Firewall (XG / XGS), UTM | key=value | SSL VPN, IPsec |
| SonicWall | SonicOS firewalls, SMA 100 | key=value, CEF | SSL VPN, IPsec |
| Stormshield | SNS | key=value (syslog or the appliance's own files) | SSL VPN, IPsec |
| WatchGuard | Firebox | syslog, LEEF | SSL VPN, IPsec |
| Forcepoint | NGFW | CEF, LEEF | |
| Ivanti / Pulse Secure | Connect Secure | standard, WELF | SSL VPN |
| F5 | BIG-IP (APM, AFM, ASM) | syslog, key=value, CEF | APM |
| Citrix | NetScaler ADC / Gateway | syslog, CEF | Gateway SSL VPN |
| Netgate / OPNsense | pfSense, OPNsense | filterlog | OpenVPN, IPsec (strongSwan) |
| Linux | netfilter (iptables, nftables, UFW, UniFi) | kernel log | OpenVPN, strongSwan |
| Microsoft | Windows Defender Firewall | `pfirewall.log` | |
| Any other | | CEF, LEEF | |

Give forhunt a file or the whole evidence folder: text logs are recognised by
their content, line by line, so a syslog server's file may mix devices. Every
line gives an event; one that no parser knows keeps its text (event id 99).

```bash
forhunt search ./evidence -c Firewall -e 20 -f SrcScope=external      # VPN sessions from outside
forhunt search ./evidence -c Firewall -e 22,31                        # failed VPN and user logins
forhunt search ./evidence -c Firewall -e 1 -f DstScope=external -f 'BytesSent>=104857600'
forhunt parse ./evidence --log-tz Europe/Paris -F csv -o all.csv      # device clock not in UTC
```

Event ids, fields and time handling:
[skill/references/forhunt.md](skill/references/forhunt.md). Investigation method:
[firewall-hunting.md](skill/references/firewall-hunting.md) and 32 checks
([firewall.yaml](skill/references/checklists/firewall.yaml)).

## Sigma detection

`forhunt sigma` runs Sigma rules over the same evidence as the other commands,
with its own engine: no Hayabusa, no Python, nothing else to install.

```bash
bash skill/scripts/install.sh --rules        # download hayabusa-rules (asks first without --rules)
forhunt sigma ./evidence -g                  # one line per (rule, host), most severe first
forhunt sigma ./evidence --min-level high    # only high and critical rules
forhunt sigma ./evidence -R ~/sigma/rules -R my-rules/   # other rule sets, your own
forhunt sigma ./evidence -F jsonl -n 0 -o detections.jsonl   # every detection with its full event
forhunt sigma --list-rules -R my-rules/      # what loads, what is skipped and why
```

**Rules.** No rule is shipped with forhunt. The skill installer downloads
[hayabusa-rules](https://github.com/Yamato-Security/hayabusa-rules) only when
you say yes (a prompt that defaults to no, or `--rules`). It pins them to a
commit, checks them against a SHA-256 content digest and puts them in
`<prefix>/rules/hayabusa-rules`, next to an empty `<prefix>/rules/custom` for
your own rules. Without `-R`, forhunt reads `$FORHUNT_RULES`, else that
`rules/` folder. You can also point `-R` at any other folder of Sigma rules:
- a [SigmaHQ](https://github.com/SigmaHQ/sigma) checkout,
- [mdecrevoisier](https://github.com/mdecrevoisier/SIGMA-detection-rules) or
  [mbabinski](https://github.com/mbabinski/Sigma-Rules),
- your own rules.

[sigma-rules.md](skill/references/sigma-rules.md) covers writing rules for
forhunt's artifacts (Prefetch, Registry, MFT, UsnJrnl, Mail) and testing them.

**How it works.**
1. *Loading.* Rules are compiled once. Hayabusa's `config/` is applied:
   exclusions, noisy rules, level tuning, field aliases and details. A rule
   whose Hayabusa conversion is also loaded runs only once.
2. *Logsource mapping.* Each rule runs only on the (channel, event id) pairs
   it can match. Generic rules (SigmaHQ style) are mapped from their
   `logsource` to the Windows logs that hold such events. For example,
   `process_creation` runs on Sysmon 1 and on Security 4688, with 4688's
   field names. `--profile` and `--profile-for DIR=PROFILE` choose how
   `logsource` is used (`auto`, `sigma` or `as-written`).
3. *Matching.* Events that no rule can match are not decoded. A rule is
   evaluated only when one of its literal strings occurs in the event (one
   Aho-Corasick pass per field), and every artifact is scanned in parallel.
4. *Correlations.* `event_count`, `value_count`, `temporal`,
   `temporal_ordered`, `value_sum`, `value_avg` and the older `| count() by`
   are run on the event times. Each burst is reported as one detection.

Every field modifier used by the public rule sets is supported. All 444
SigmaHQ regression samples give the expected match count. Hayabusa's 599 sample
logs against 4,686 rules take 0.8 s on 4 cores. Each detection carries the
rule's id, level, title and author, and the matched event's forhunt id
(`forhunt show <id>`).

> [!WARNING]
> **Some Sigma rules can trigger antivirus / EDR detections.** Rule files
> contain the strings they look for: malware names, attack tool command
> lines, encoded PowerShell, mimikatz keywords. Some security products flag
> these files when they are downloaded, unpacked or read. They may quarantine
> part of the rule set or raise an alert on the analysis machine. Download the
> rules on a machine where that is expected, or add an exclusion for the
> rules folder (`<prefix>/rules`) with your security team's approval. forhunt
> itself only reads the rules: it never runs anything they contain.

## Claude skill

[`skill/`](skill/) packages the analysis method:
[SKILL.md](skill/SKILL.md) (workflow and rules),
install scripts for forhunt and the
[hayabusa-rules](https://github.com/Yamato-Security/hayabusa-rules) Sigma rules
(checksum-verified downloads; rules under DRL 1.1, never bundled), a guide to
writing and testing your own rules for forhunt
([sigma-rules.md](skill/references/sigma-rules.md)),
detection checklists per ATT&CK tactic written like Sigma rules
([index, coverage matrix and blind spots](skill/references/checklists/INDEX.md)),
event id and logon type references, a report template, attack path
visualisation, and [worked examples](skill/examples/).

Workflow: hash and protect the evidence, `stats` first, Sigma detections,
walk every checklist with targeted `search` and pivots (each check ends as
HIT, NO_HIT, NOT_APPLICABLE or LOG_SOURCE_MISSING), `timeline` on suspicious
windows, then a report with a full chronological timeline, ATT&CK mapping,
IOCs, coverage and gaps.

## Testing

Results are checked against an independent parser, not against forhunt
itself: on a real two-host lab collection (56,930 events, French-locale
Windows), every event was decoded and compared field by field with
python-evtx, and about 6,800 random filter queries plus all 513 checklist
queries returned exactly the same events. The test suite covers each filter,
format and command end to end on synthetic, corrupt and truncated fixtures,
fast and slow decoders are byte-identical, and CI runs on Linux, macOS and
Windows.

## Benchmarks

Corpus: synthetic `evtx-gen corpus --size 2G` = 2,048 MiB, 3,016,365 events. Machine: x86_64, 4 cores, Linux (cloud VM); 3 runs each with [hyperfine](https://github.com/sharkdp/hyperfine), 2026-10-22, forhunt 0.1.0. Since 0.3.0 time windows read every record's `TimeCreated` (no pre-check on the record write time, D-008): up to about +12 % on time-filtered searches of real logs.

| Task | Wall time (mean ± σ) | MiB/s | Events/s | Peak RSS |
|---|---|---|---|---|
| forhunt parse jsonl (all cores) | 1.84 s ± 0.05 | 1,111 | 1,636,110 | 89 MiB |
| forhunt parse jsonl (1 thread) | 5.87 s ± 0.25 | 349 | 513,832 | 21 MiB |
| forhunt parse csv (all cores) | 2.86 s ± 0.10 | 716 | 1,054,841 | 78 MiB |
| forhunt search filtered (all cores) | 0.70 s ± 0.06 | 2,945 | 4,337,778 | 105 MiB |
| forhunt stats (all cores) | 1.47 s ± 0.07 | 1,393 | 2,051,722 | 36 MiB |
| forhunt timeline jsonl, full sort (all cores) | 5.92 s ± 0.68 | 346 | 509,267 | 381 MiB |
| evtx_dump jsonl (all cores) | 1.72 s ± 0.03 | 1,189 | 1,750,414 | 7 MiB |
| evtx_dump jsonl (1 thread) | 3.80 s ± 0.06 | 540 | 794,789 | 4 MiB |

- `search filtered` is `-e 4624 -f LogonType=3`: records whose event id does
  not match are skipped before their values are decoded.
- `evtx_dump` (evtx 0.12.3, the parser forhunt builds on) is faster at a plain
  dump, especially single-threaded (~1.5x): it only renders JSON, while
  forhunt also normalises each event (field map, stable id, source path) for
  filtering and output. Closing that gap is the next optimisation
  ([docs/PERF.md](docs/PERF.md), P-010).
- Timeline sorts everything in memory up to `--mem-budget` (default 256 MiB),
  then spills sorted runs to temporary files; peak RSS includes buffers on top
  of the budget.
- EvtxECmd (needs .NET) and Hayabusa (rule evaluation, a different workload:
  12+ minutes on this corpus, D-024) are not in the table.

Reproduce: `scripts/bench.sh --size 2G` (generates the synthetic corpus with
`tools/evtx-gen`; set `EVTX_DUMP`, `HAYABUSA`, `EVTXECMD` to include other
tools). Micro-benchmarks: `cargo bench -p forhunt-core`. CI runs an
instruction-count regression gate on every push and pull request
([scripts/bench-gate.sh](scripts/bench-gate.sh)). Optimisation log:
[docs/PERF.md](docs/PERF.md).

## Development

```bash
cargo test --workspace                     # unit + end-to-end tests
cargo run -p evtx-gen -- fixtures          # regenerate fixtures/synthetic
cargo run -p evtx-gen -- prefetch          # regenerate fixtures/prefetch
cargo run -p evtx-gen -- registry          # regenerate fixtures/registry
cargo run -p evtx-gen -- mail              # regenerate fixtures/mail
cargo run -p evtx-gen -- firewall          # regenerate fixtures/firewall
cargo deny check                           # licences and advisories
python3 scripts/gen-checklist-index.py     # regenerate checklist index
```

Layout: `crates/forhunt-core` (event model, EVTX and NTFS sources, decoder,
filters, field maps, engine; also used as a library by
[forhunt-viewer](https://github.com/0xRD/forhunt-viewer)),
`crates/forhunt-netlog` (firewall and VPN line parsers), `crates/forhunt-output` (writers), `crates/forhunt` (CLI), `tools/evtx-gen`
(synthetic EVTX), `skill/` (Claude skill). More in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
[docs/DECISIONS.md](docs/DECISIONS.md) (every design decision and why),
[docs/ROADMAP.md](docs/ROADMAP.md) and [CHANGELOG.md](CHANGELOG.md). Test
data is synthetic or downloaded by script; no real logs are committed.

**Graphical viewer**: [forhunt-viewer](https://github.com/0xRD/forhunt-viewer)
opens `.evtx` files, `$MFT`/`$J` or whole evidence folders directly (using
these crates) and browses multi-GB timelines with Excel-style filters
(`brew install --cask 0xrd/tap/forhunt-viewer`).

## Licence

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at
your option. The Sigma engine is forhunt's own (no code from Hayabusa or other
engines). The rules it runs by default, Yamato Security's hayabusa-rules
(including SigmaHQ rules), are under the
[Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License):
they are downloaded by the installer, not part of this project, and every
detection names the rule's author as that licence asks. EVTX parsing builds on the
[`evtx`](https://github.com/omerbenamram/evtx) crate (MIT/Apache-2.0).
