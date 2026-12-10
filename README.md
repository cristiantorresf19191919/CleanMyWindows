# CleanMyWindows 0.5 preview

A native Rust maintenance app for Windows 10/11 x64. The dark glass design uses
smoky layered panels, fine borders and champagne gold accents. It is independent
of CleanMyMac and MacPaw; no web runtime is required.

## Available now

- Resource/mining investigation observes 30–300 seconds of per-process CPU/GPU
  activity, correlates process creation identities, groups distributed workers,
  and compares a second native Windows process enumeration. Repeated list
  discrepancies are review findings, not proof of a hidden virus.
- Process launch cues, Run registrations, services, scheduled tasks and two TCP
  endpoint snapshots provide context. A bounded set of files receives local
  signature and SHA-256 inspection. Signatures are provenance, not a safe list.
- Optional targeted Defender custom scans check up to two flagged files, with
  remediation disabled, existing CPU-throttling policy, and a 60-second timeout
  per file. A failed, timed-out or cancelled check is shown as incomplete.
- Smart Scan includes the 60-second investigation by default. The Investigate
  page supports longer observations, English/Spanish explanations, local reports,
  clear coverage gaps, and a handoff to the existing detection-only file review.

See [investigation behavior and limits](docs/INVESTIGATION.md). A lack of indicators
is not proof that malware is absent. This is local, rule-based evidence correlation
with the installed Defender engine, not a new AI model or a rootkit detector.

- Performance Lab keeps up to 180 CPU/RAM samples (about six minutes). Its chart
  uses real observation times, leaves gaps for missing samples, and reports peak
  usage and observed high-CPU intervals without treating sleep as continuous load.
- Capture a persistent local baseline, compare CPU averages, physical memory use
  and process counts, and save a JSON comparison report. Reports contain aggregate
  measurements, not process names or file paths. Compare similar workloads; these
  observations do not establish a causal speed improvement.
- A redesigned dashboard pairs a scan orbit with live app spotlights, vector
  navigation icons, two-column review cards, and finite page/hover transitions.
  A saved interface-motion toggle and Windows reduced-motion preference limit
  animation; idle pages do not run a continuous animation loop. Gold rim sweeps,
  press feedback, growing navigation markers and a brief report-chart reveal
  settle after interaction. Decorative motion pauses during investigation and
  Smart Scans that include resource observation; displayed diagnostic values
  remain the measured values.

- Smart Scan coordinates startup/application inventory, Windows security status,
  cleanup preview and a selected-folder storage analysis. Full file/folder threat
  scans require a chosen target; investigation can check up to two flagged files.
- Live CPU, RAM, process I/O, network rates, busiest physical GPU engine and any
  temperatures exposed by the hardware/driver. App groups show rolling CPU and
  observed memory growth. A memory-growth signal is not proof of a leak.
- Cleanup previews old user Temp, crash dumps and archived error reports, plus
  optional old Edge/Chrome caches. No cookies, browsing history or sessions.
- Storage breakdown by folder and extension, largest files, empty-folder counts
  and BLAKE3 content duplicate comparison. Comparison does not remove copies.
- Your own Run startup entries can be backed up and paused, then restored.
  Other startup entries, services and scheduled tasks are inventoried for review.
- Installed desktop-app inventory and links to Windows' authoritative uninstaller,
  update, reliability, drive optimization and system cleanup tools.
- Recovery holds selected files, supports restore without overwrite, and offers
  separately confirmed permanent removal. Holding does not free space.
- Local activity history, bounded scans, background jobs and cancellation.

## Threat checks: you decide

Uses the installed Microsoft Defender engine for a custom file/folder scan with
`-DisableRemediation` and existing CPU throttling policy. CleanMyWindows does not
request automatic threat removal or change security settings. Windows real-time
protection and configured cloud protection remain independent and may take their
own action. A report applies only to the chosen target. A failed, cancelled or
ambiguous scan is never displayed as clean.

Choose an exact file from a report for manual review and holding, if desired.
The local recovery store is not a hardened antivirus sandbox or encrypted
quarantine. Do not open suspected files. System/protected files should be handled
through Windows Security. This app is not a replacement antivirus engine.

## File changes and limits

File cleanup, recovery and startup changes require review and confirmation. Saving
app preferences, baselines and comparison reports is an explicit local action. Cleanup checks
creation and modification age (7 days; dumps/reports 30 days), then revalidates
opened files before moving them. Links/reparse points, hardlinks, locked or changed
files are skipped. Recovery never overwrites an existing original file. Moves
need the same volume. Permanent removal cannot be undone by this app.

Storage analysis is limited to 100,000 entries, 50,000 files and depth 32.
Duplicate comparison caps each file at 2 GiB and the budget at 8 GiB. Partial
results and inaccessible entries are identified. Sizes are logical bytes;
compression, hardlinks and allocation may make actual disk usage differ.
CPU/RAM monitoring runs about every 2 seconds; drive/sensor refresh about 30 seconds.
GPU/sensors may be unavailable. App sizes are publisher estimates. Missing data
is not a healthy result. Registry startup state is best-effort Windows data.

## Run and build

Open `CleanMyWindows.exe`. No elevation or automatic startup is requested.
Closing the app stops monitoring and requests cancellation of its worker. Defender
may finish work already underway. This preview is unsigned.

```powershell
cargo fmt --all -- --check
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
cargo build --release --locked
```

Requires Rust stable, MSVC C++ build tools, Windows SDK and an OpenGL-capable driver.
Local data is under `%LOCALAPPDATA%\CleanMyWindows` (activity, startup backups,
Recovery/files and its journal). Keep that folder for restore. Local records can
contain file paths and command lines. There is no app telemetry. Defender may
use its own configured network services.

## Preview scope

System repair, residual-file attribution, cookie/history cleaning, developer
artifact cleanup, gaming profiles, SSD SMART, boot-time measurement, automatic
maintenance and software updates are future work. Windows tools cover relevant
system actions today. No registry cleaner, RAM flushing, synthetic health score,
automatic service disabling or promised FPS/speed boost is included.

## English / Español

Use the language picker at the top right. English and Spanish are available throughout navigation, feature descriptions, progress, diagnostics and confirmations. The initial language follows Windows’ UI language and your choice is saved in preferences.json. Native tool reports and technical error details retain their original language; older activity entries also retain the language used when recorded. Language switching is disabled during a job or an action review.

The feature copy adds light humor while security results and irreversible-action confirmations remain literal. Original app icons are embedded in the executable and window.


## Source sync

Source of truth: https://github.com/cristiantorresf19191919/CleanMyWindows

Use git pull --ff-only before making changes on another PC. GitHub tracks source and assets; user settings, activity logs, held files and startup backups stay local.

