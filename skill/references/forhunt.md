# forhunt reference

`forhunt <command> <paths...> [options]`. Paths are files, directories
(recursive) or globs, from any number of hosts. Directories are searched for
`*.evtx`, `$MFT` and `$J` / `*UsnJrnl*` files. Inputs are only read (opened
read-only, positional reads).

| Command | Purpose | Default format |
|---|---|---|
| `stats` | triage summary: volumes, coverage, accounts, hosts, IPs, logon types, log tampering, record-id gaps, quiet periods | `llm` |
| `search` | events matching filters, in file/record order | `llm`, cap 200 |
| `timeline` | events from all inputs merged by time | `llm`, cap 200 (earliest first) |
| `show <id>... -p <paths>` | one event in full (`-F json|xml|llm`; `xml`/`raw` is the native record: EVTX XML, hex dump for NTFS) | `json` |
| `parse` | every event (machine use only) | `jsonl` |
| `hayabusa <file>` | normalise Hayabusa JSON/JSONL output, attach forhunt ids (`-p <evtx dir>`; `null` when the event with that record number is not the detection's); `-g` groups per rule and host | `llm`, cap 200 |
| `sigma <paths>` | run Sigma / Hayabusa rules (installed hayabusa-rules and your own, `-R DIR`), built in; `-g` groups per rule and host, `--min-level`, `--rule-id`, `--list-rules`, `-F jsonl` for full events. See `sigma-rules.md` | `llm`, cap 200 (most severe kept) |
| `ioc <paths>` | IP addresses, domains, URLs, file hashes and e-mail addresses of every artifact, with their events (section IOCs below) | `llm`, 25 per type |
| `checklist <paths> -k checklists.json` | one-pass sweep of every detection check: log source coverage, query hits, pre-filled status file (`-F md|json`, `--tactic`, `--actionable` for HIT?/REVIEW rows only); per query: source events, covered events (tested fields present), matches | markdown |

## Filters (search, timeline, stats, ioc)

| Option | Meaning |
|---|---|
| `-e, --event-id 4624,4625,4720-4738` | event ids (comma list, ranges; repeatable) |
| `-c, --channel Security` | channel name (comma list; repeatable), alias (`Sec`, `Sys`, `Sysmon`, `PS`, `PSClassic`, `WMI`, `Task`, `TS-LSM`, `TS-RCM`, `RdpCoreTS`, `WinRM`, `Defender`, `BITS`, `Firewall`, `NTLM`, `DS`) or `*` glob |
| `--since T`, `--until T` | ISO 8601, both inclusive, on the event's `TimeCreated` (never the record write time); no offset means UTC; `2024-03-11` means midnight UTC; impossible dates are rejected |
| `-f, --field Name=value` | case-insensitive equality; numeric when hex (`0x17` = `0x00000017` = `23`); GUIDs with or without braces (`{42e0bcd9-...}` = `42E0BCD9-...`); timestamps at microsecond precision (Windows' 7 digits match) |
| `-f Name!=value` | not equal (also true when the field is absent) |
| `-f Name~text` | case-insensitive substring (a GUID value also contains its braces) |
| `-f Name!~text` | does not contain (also true when the field is absent); repeat to drop noise, e.g. `-f Image!~\\MsMpEng.exe` |
| `-f 'Name>N'` | numeric, also `>=`, `<`, `<=` (decimal or `0x`); false when the field is absent or not a number. Quote it: the shell reads `>` as a redirect |
| Field names | always the full name (`TargetFilename`, `Image`); the short names of `llm` output (`file`, `img`) only work in `--fields`. A short name in a filter gives a warning, and `!=` or `!~` on it matches everything |
| `-r, --regex [Name=]REGEX` | case-insensitive regex on one field, or on every value |
| `--computer HOST` | exact host, or short name of an FQDN; an FQDN also keeps events logged under its short name; comma list, repeatable |

`-e`, `-c` and `--computer` values are ORed, whether given as a comma list or
by repeating the option (`-c Sec -c Sysmon` = either channel); different
options, and repeated `-f` / `-r`, are ANDed. Field names are those Windows
writes in EventData/UserData (`TargetUserName`, `LogonType`, `IpAddress`,
`CommandLine`, `ServiceName`...); `Computer`, `Channel`, `Provider`,
`EventID`, `EventRecordID` (the System value, not the record header id) work
too. Several unnamed `<Data>` elements are `Data[1]`, `Data[2]`...; a lone one
is printed as `Data`, and `Data[1]` finds it too. Quote arguments holding
`[ ] * ?` (`-f 'Data[3]~x'`): zsh stops on an unmatched glob.

Multi-line values (script blocks, privilege lists) are printed by `llm` with
line breaks and tabs collapsed to one space; `=`, `~`, `!=` and `!~` also
match them that way, so a snippet copied from `llm` output finds its event.
`-r` stays literal (use `\s+`).

Other options: `-n, --limit N` (0 = no cap), `-F, --format llm|jsonl|csv`,
`--max-value-len N` (characters, default 256), `--all-fields`, `--fields a,b,c`
(`llm`: show only these fields in `d`, short or full names, chosen among all
the event's fields, not only the mapped ones), `--tz Europe/Paris`
(display only), `-t, --threads N`, `--strict`, `--checksums`, `-q`.
`parse` takes `--computer HOST` too (no other filters).

## Multiple inputs and output files

All inputs are concatenated into one output (stdout or `-o FILE`); JSONL lines
carry `source_file`, CSV rows `SourceFile` and `Computer`. To get one file per
input or per host instead (`parse` and `search`, not `timeline`):

```bash
forhunt parse ./collection -F csv -O out/ --split file   # out/HOST1__Security.csv ...
forhunt parse ./collection -F csv -O out/ --split host   # out/ws-07.contoso.local.csv ...
```

Per-file names are the input path relative to the common input directory,
with separators replaced by `__`. With `--split host`, events logged under a
short host name go into the file of the single FQDN extending it (appended at
its end, with a warning). Files already in the directory that the run did not
write are listed in a warning. The summary line still goes to stdout.

## CSV (Timeline Explorer)

`-F csv` writes RFC 4180 UTF-8 with EvtxECmd's column names and order:
`RecordNumber, EventRecordId, TimeCreated, EventId, Level, Provider, Channel,
ProcessId, ThreadId, Computer, UserId, MapDescription, UserName, RemoteHost,
PayloadData1..6, ExecutableInfo, HiddenRecord, SourceFile, Keywords, Payload`,
then `ForhuntId`. `TimeCreated` is `yyyy-MM-dd HH:mm:ss.fffffff` (UTC unless
`--tz`; microsecond precision, the 7th digit is always 0); `PayloadData*` hold the event's key fields as `Name: value`;
`Payload` holds every field as JSON. CSV values are never truncated (`--max-value-len` applies to `llm` only).

## NTFS: `$MFT` and `$UsnJrnl:$J`

Same commands, filters and output formats as event logs; merge them with
EVTX in `timeline` to see what happened on disk around each event.

| Channel | Event id | Event |
|---|---|---|
| `MFT` | 16 | timestamps of `$STANDARD_INFORMATION` (what Explorer shows; can be faked) |
| `MFT` | 48 | timestamps of `$FILE_NAME` (set by the kernel; hard to fake) |
| `UsnJrnl` | 1 / 2 / 3 | file created / deleted / renamed |
| `UsnJrnl` | 4 / 5 / 6 | data changed / metadata changed (attributes, security, streams) / closed |

- **One `MFT` event per distinct timestamp** of a record: `MACB` says which of
  Modified, Accessed, record Changed, Born (created) share the event time
  (`M..B`, `.AC.`, ...). Fields: `Path` (`.\` = volume root; no drive letter),
  `FileName`, `FileSize`, `EntryNumber`, `SequenceNumber`, parent numbers,
  `Deleted` (record not in use: deleted file still described), `IsDirectory`,
  `SiFlags`, `AdsNames`, `ZoneIdContents` (download origin: `HostUrl=`), all
  eight timestamps (`Created0x10` ... `LastAccess0x30`), `Usn`.
- **Timestomp indicators** (present only when true): `SiLtFn` ($SI created
  earlier than $FN created), `uSecZeros` ($SI created has no sub-second part),
  `Copied` ($SI created after $SI modified: copied file).
- **Journal events**: `Reason` (`FileCreate|DataExtend|Close`), `FileName`,
  `Path` (resolved when an `$MFT` sits in the journal's folder or its parent,
  as in KAPE / Velociraptor collections), entry and parent numbers, `Usn`,
  `FileAttributes`. The journal only covers its retention window (often days).
- **No host name** is stored in NTFS metadata: `--computer` drops these
  events. Scope by the host's evidence folder instead
  (`forhunt timeline evidence/WS-07 ...`).
- Orphans (parent directory reused or missing) show as `.\[orphan 0x<entry>-<seq>]\name`.
- Ids are `<file key>:<entry*8+n>` for `$MFT` and `<file key>:<byte offset>`
  for `$J`; `show` accepts them like EVTX ids.

```bash
forhunt search E -c MFT -e 16 -f SiLtFn=true -r 'Path=\.(exe|dll|ps1)$'     # timestomped binaries
forhunt search E -c UsnJrnl -e 2 -r 'FileName=\.(exe|ps1|zip|dmp)$'          # deleted tools
forhunt search E -c MFT -e 48 -f ZoneIdContents~HostUrl                      # downloaded files
forhunt timeline evidence/WS-07 --since 2024-03-11T10:10:00Z --until 2024-03-11T10:35:00Z
```

## Prefetch

`.pf` files (formats 17 to 31, compressed or not) are found in any folder.
How to read them: `prefetch-hunting.md`; checks: `forhunt checklist E -k
checklists.json --tactic prefetch` (FH-PF-001..026).

| Channel | Event id | Meaning |
|---|---|---|
| `Prefetch` | 1 | One stored run time of a program (up to 8 per file on Windows 8+) |

Fields: `ExecutableName` (29 characters at most), `ExePath`, `Hash`, `RunCount`,
`RunIndex` (1 = latest), `RunTimes`, `PrefetchVersion`, `VolumeNames`,
`VolumeSerials`, `VolumeCreated`, `DirectoryCount`, `FileCount`, `Directories`,
`FilesLoaded`, and `NoRunTime=true` on a file without any run time (timestamped
1970). `llm` shows the short selection; `-f FilesLoaded~name` still searches the
full lists, and `--all-fields` or `--fields` shows them. Paths look like
`\VOLUME{...}\WINDOWS\SYSTEM32\CMD.EXE`. No host name, as for NTFS: scope by
folder, never with `--computer`.

```bash
forhunt search E -c Prefetch -f RunIndex=1            # one row per .pf, not one per run
forhunt search E -c Prefetch -f 'ExePath~\USERS\'     # run from a profile
forhunt search E -c Prefetch -f FilesLoaded~VAULTCLI  # what loaded this DLL
forhunt timeline E -c Prefetch --since 2024-03-13T10:00:00Z
```

## Registry

Hives are found by name in any folder and by content when named directly; their
`.LOG1`/`.LOG2` must stay beside them. Reading guide: `registry-hunting.md`.

| `-c Registry -e` | Meaning | Date of the event |
|---|---|---|
| 2 | System information: `ComputerName`, `TimeZone`, `LastShutdown`, `ProductName`, `CurrentBuild`, `InstallDate` | Key, install date |
| 10 | Autorun: `KeyPath`, `Name`, `Command` (Run keys, Winlogon, AppInit, IFEO Debugger, BootExecute) | Key |
| 11 | Service: `ServiceName`, `ImagePath`, `ServiceDll`, `ServiceAccount`, `StartType`, `ServiceType` | Key |
| 12 | Scheduled task: `TaskPath`, `Author`, `Date` | Key |
| 20 | ShimCache: `ExePath` or `Package`, `Position`, `FileModified`, `NoFileTime` | File's modification time |
| 21 | Amcache: `ExePath`, `Sha1`, `FileName`, `Publisher`, `Version`, `LinkDate`, `Size` | Key |
| 22 | UserAssist: `ExePath`, `RunCount`, `FocusCount`, `FocusMs`, `User` | Last run |
| 23 | BAM/DAM: `ExePath`, `UserSid`, `Source` | Last run |
| 30 | Typed by the user: `Source`, `Command`, `User` | Key (latest entry only) |
| 40 | USB storage: `Device`, `Serial`, `FriendlyName` | Key |
| 41 | Network profile: `ProfileName`, `CreatedLocal`, `LastConnectedLocal` | Key |
| 42 | Local account: `User`, `Rid`, `LastLogon`, `PasswordSet`, `LogonCount`, `FailedCount`, `Disabled` | Last logon, else key |

`--registry-keys` adds id 1, one event per key (`KeyPath`, `ValueCount`, `Values`):
hundreds of thousands of events, use it on one hive. `ExePath` is the same field on
prefetch and on ids 20 to 23: `forhunt search E -f ExePath~name`.

## Mail

`.ost` and `.pst` (Unicode, Outlook 2003 onward) are found by extension and by content.
Every message in the file is an event. Reading guide: `mail-hunting.md`.

| `-c Mail -e` | Meaning | Date of the event |
|---|---|---|
| 1 | Message: `Folder`, `Subject`, `From`, `To`, `Cc`, `Bcc`, `RecipientCount`, `Sent`, `Received`, `Created`, `Modified`, `Unsent`, `MessageClass`, `AttachmentCount`, `Attachments`, `Urls`, `Body`, `RtfOnly`, `MessageId`, `InReplyTo`, `Headers`, `Nid` | Sent, else received, modified, created |
| 2 | Attachment: `Folder`, `Subject`, `From`, `FileName`, `Size`, `MimeType`, `Sha256`, `EmbeddedMessage`, `Nid` | Its message's |
| 3 | Contact: `Folder`, `Name`, `Email` | Modified |

`User` is the profile holding the file, `Mailbox` the store's name when it has one, and
`Nid` links an attachment to its message.

## Firewall and VPN (beta)

Beta: written from vendor formats and public samples. Check a finding that matters against its
line (`show <id> -F raw`). Report a line that is misread or left as event 99 at
<https://github.com/0xRD/forensic-hunter/issues>, with addresses and names replaced.

Text logs are found by extension (`.log`, `.txt`, `.csv`, `.syslog`..., rotated names
included), then taken only if one of their first 40 lines is recognised. Name a file directly
when its extension is unusual. Compressed logs must be unpacked first. Reading guide:
`firewall-hunting.md`; checks: `--tactic firewall` (FH-FW-001..032).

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

The provider is the product and `Computer` the device. Same ids and names for every vendor:

| `-c Firewall -e` | Meaning |
|---|---|
| 1 / 2 / 3 | Traffic allowed / denied / outcome not given |
| 10 | Threat: IPS, antivirus, anti-bot, sandbox |
| 11 | Web, DNS and application control |
| 20 / 21 / 22 / 23 | VPN session opened / closed / failed / other |
| 30 / 31 / 32 | User authentication accepted / refused / other |
| 40 / 41 | Administrator login / failed login |
| 42 / 43 | Configuration changed / other administrator activity |
| 50 | System event |
| 99 | Line not understood: its text in `Message` |

Fields, when the line holds them: `SrcIp`, `SrcPort`, `DstIp`, `DstPort`, `NatSrcIp`,
`NatSrcPort`, `NatDstIp`, `NatDstPort`, `Protocol`, `Application`, `Action` (the vendor's word),
`Outcome` (`allowed`, `blocked`, `success`, `failure`), `User`, `Rule`, `SrcZone`, `DstZone`,
`BytesSent`, `BytesReceived`, `Bytes` (when only the total is given), `Duration`, `Url`, `Threat`, `Severity`, `Message`,
`Category`, `LogType`, `MsgId`; then the vendor's other fields under their own names (`Protocol_2`
when the name is already taken).
`SrcScope` and `DstScope` are added by forhunt: `internal` for private, loopback, link-local
and shared (100.64.0.0/10) addresses, else `external`.
`DirectionUnknown=true` (Cisco ASA, TCP / UDP / ICMP): the line closes a connection whose opening is not in the
file, so `SrcIp` and `DstIp` may be swapped.

Times: a line's own offset is used when it has one. Otherwise it is read as UTC, or in the zone
given with `--log-tz`. A line without a year gets it from the file's modification date, or
`--log-year` (the year of the last line, in the device's zone). Both guesses are announced on stderr.
`NoTime=true` marks a line without any time (dated 1970). `show <id> -F raw` prints the line.

In a folder, rotated copies are read too (`fw.log.1`, `pfirewall.log.old`); compressed ones
(`.gz`...) are not: a warning says how many there are, decompress them first. UTF-16 files are
read whole into memory.

## IOCs

`forhunt ioc <paths>` takes the filters above, and:

| Option | Meaning |
|---|---|
| `-T, --type ip,domain,url,hash,email` | only these types (also `ipv4`, `ipv6`, `md5`, `sha1`, `sha256`) |
| `--public` | leave out internal ones: private and reserved addresses, internal names, domains of the computers in the evidence (how many: `internal_left_out`) |
| `--sort count\|rare\|first` | most events first (default), fewest first, first seen first |
| `--defang` | `1[.]1[.]1[.]1`, `hxxps://evil[.]com/a`: for a report or a mail |
| `-n N` | per type (default 25 in `llm`, no cap in `jsonl` and `csv`; 0 = no cap) |

```json
{"ioc":"203.0.113.50","type":"IPv4","n":38,"first":"2024-03-11T10:00:00.000000Z","last":"2024-03-11T10:10:02.000000Z","h":["WS-07.contoso.local"],"f":["IpAddress"],"ids":["4a2aa2ed:53276"],"internal":"documentation address"}
```
`n` counts events (one event counts once), `h` hosts, `f` the fields it was
found in, `ids` the 5 earliest events, `internal` why it is not a public one
(absent: public, or a hash or e-mail address). `h` and `f` stop at 5 names;
`h_n` / `f_n` then give the total. The summary counts IOCs per type.

An extracted value is something the logs mention, not something malicious.
Left out on purpose: version numbers, file names, namespaces, GUIDs, import
hashes, account names. A bare domain under a rare or file-like ending
(`evil.zip`) is only listed when its field or a URL says that it is a host,
and values inside encoded commands (`-enc ...`) are not decoded: a missing IOC
is not proof of absence.

## Order and counts

`search` prints events in file and record order, and a log can hold records out of
time order. Use `timeline` for a time-ordered window. `scanned` counts records:
one `$MFT` record gives several events, so it is lower than the `events` of `stats`.

## `llm` format

One JSON object per line:

```json
{"id":"4a2aa2ed:53413","t":"2024-03-11T10:10:02.000000Z","h":"WS-07.contoso.local","ch":"Sec","eid":4624,"ti":"Logon success","d":{"user":"administrator","dom":"CONTOSO","lt":10,"ip":"203.0.113.50","auth":"NTLM"}}
```

| Key | Meaning |
|---|---|
| `id` | stable event id `<file key>:<record id>`; use with `show` |
| `t` | event time (`TimeCreated`), UTC |
| `h` | computer |
| `ch` | channel (alias) |
| `eid` | event id |
| `ti` | title, for known events |
| `d` | key fields with short names (known events) or all non-blank fields |

Common short names: `user`/`dom`/`sid` (target), `s_user`/`s_dom`/`s_lid`
(subject), `lt` logon type, `ip`, `port`, `wks`, `auth`, `lid` logon id,
`img`/`pimg` process/parent image, `cmd`/`pcmd` command lines, `svc`,
`svc_path`, `task`, `share`, `target`, `enc` ticket encryption, `status`,
`substatus`, `script`, `key`/`value` (registry), `dst`/`dport`, `query`.
Values longer than the limit end with `…[+N chars]`: use `show` for the full value.

The last line is the summary:

```json
{"summary":{"cmd":"search","matches":37,"shown":37,"truncated":false,"scanned":16145,"files":7,
 "first":"...","last":"...","filter":"--event-id 4625","top_eid":[["Sec:4625",37]],
 "top_host":[["WS-07.contoso.local",37]],"top_values":[["IpAddress","203.0.113.50",37]],
 "narrow":[{"add":"--field TargetUserName=administrator","matches":25}]}}
```
`narrow` lists filters to add when the output was capped, with how many
matches each would keep.

## Warnings (stderr)

forhunt never drops input silently; it warns (unless `-q`) about: unreadable
or non-artifact files, folders it cannot search (permissions, link loops),
byte-identical duplicates (opened once), two different files holding the same
log with overlapping EventRecordIDs (likely two collections: shared events
counted twice), truncated or corrupt chunks, and `show` ids whose record
header id and System/EventRecordID differ (exported logs; the warning gives
the forhunt id of the other reading).

## Exit codes

0 ok (including zero matches), 1 error, 2 usage, 3 no readable input,
4 corrupt input with `--strict`. Corrupt chunks and records are otherwise
counted (`bad_chunks`, `bad_records`) and parsing continues.

PowerShell 4104: long scripts are split into numbered blocks
(`MessageNumber` of `MessageTotal`); `-f MessageNumber=1` keeps the first
block of each, which is enough to see what ran and keeps module code out.
