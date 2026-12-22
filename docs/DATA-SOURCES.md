# Data sources and licences

Nothing below is committed to this repository unless marked *committed*.

| Data | Licence | Use | How it is obtained |
|---|---|---|---|
| `fixtures/synthetic/*.evtx` (*committed*) | MIT OR Apache-2.0 (generated) | tests, examples in docs | `cargo run -p evtx-gen -- fixtures`; synthetic hosts (`contoso.local`), documentation IP ranges (RFC 5737); CI checks they are reproducible byte for byte |
| Benchmark corpus | MIT OR Apache-2.0 (generated) | benchmarks, CI perf gate | `evtx-gen corpus --size 2G` (`scripts/bench.sh`, `scripts/bench-gate.sh`) |
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | GPL-3.0 | worked examples, checklist verification against real field names | `skill/scripts/fetch-samples.sh` (git clone, pinned commit); outputs quoted in examples are short excerpts |
| [evtx crate samples](https://github.com/omerbenamram/evtx/tree/master/samples) | repository MIT/Apache-2.0 | manual robustness testing (dirty, corrupt files) | git clone; not used by CI |
| (removed in 0.8.0) Hayabusa binary | GPL-3.0 | no longer used: `forhunt sigma` runs the rules | n/a |
| Hayabusa / Sigma rules | DRL 1.1 | run by `forhunt sigma`; cited (never copied) by the checklists | `skill/scripts/install.sh`/`install.ps1` after the user's yes (pinned commit, SHA-256 of the content) |
| `fixtures/ntfs/**` (*committed*) | MIT OR Apache-2.0 (generated) | NTFS tests | `cargo run -p evtx-gen -- ntfs`; WS-07's C: `$MFT` and `$Extend/$J` for the same scenario, corrupt/truncated variants; reproducible byte for byte (CI) |
| `fixtures/firewall/**` (*committed*) | MIT OR Apache-2.0 (generated) | firewall / VPN tests | `cargo run -p evtx-gen -- firewall`; lines written for this project in the vendors' formats, documentation IP ranges; reproducible byte for byte (CI) |
| [SEKOIA-IO/intake-formats](https://github.com/SEKOIA-IO/intake-formats) test messages | no licence file | local check of the firewall parsers, never copied | git clone; not used by CI |
| [elastic/integrations](https://github.com/elastic/integrations) sample logs | Elastic License 2.0 | local check of the firewall parsers, never copied | git clone; not used by CI |
| NTFS benchmark corpus | MIT OR Apache-2.0 (generated) | NTFS benchmarks | `evtx-gen ntfs-corpus --records 1000000` (1 GiB `$MFT`, 170 MiB `$J`) |
| [mft crate](https://github.com/omerbenamram/mft) `samples/MFT` (13 MB real `$MFT`) and `mft_dump` | MIT/Apache-2.0 | differential check of the `$MFT` parser: paths, six timestamps, deleted flag and sizes of all 13,064 base records match (only metafiles without an unnamed `$DATA` differ: forhunt leaves their size out) | git clone; not used by CI |
| [USN-Journal-Parser](https://github.com/PoorBillionaire/USN-Journal-Parser) `tests/usnjrnl.zip` (1000-byte real `$J`) | Apache-2.0 | differential check of the `$J` parser (records, names, times identical) | git clone; not used by CI |
| Checklist content (`skill/references/`) | MIT OR Apache-2.0 | skill | written for this project; sources cited by URL |

Rust dependencies are checked by `cargo deny` (`deny.toml`): permissive
licences only, no copyleft in the binary.
