# Resource and mining investigation

Open **Investigate**, choose 30–300 seconds and the activity you intend to
reproduce, then start. Repeat while the slowdown happens and while you expect the
PC to be idle. Activity context is your label, not an assertion that Windows was
idle. Smart Scan includes a 60-second observation by default.

The observer measures approximately every two seconds. CPU percentages represent
the whole machine's capacity. GPU percentages describe the busiest physical
engine exposed by Windows performance counters; compute-tagged engines are
reported separately when available. Hardware/driver gaps remain unknown.

Each process is keyed by PID and creation time. Worker groups use a full executable
path where readable and a name fallback otherwise. Group averages are weighted
over the full observation window, avoiding inflated averages from process churn.
Sustained per-process CPU/GPU use is a workload finding. It does not identify a
miner. Mining-related launch arguments and exact known-miner names are separate
review indicators; names alone are weak, and mining can be authorized.

## Visibility cross-check

A second Windows Toolhelp enumeration is compared with the resource telemetry
list roughly every ten seconds. Only live identities at least five seconds old
are eligible. A discrepancy must persist across three consecutive snapshots
spanning at least 15 seconds; native creation ticks protect against PID reuse.
Unavailable handles and transient processes are not labelled hidden malware.

Both interfaces depend on Windows. A rootkit or privileged attacker may hide from
both. Provider behavior and permissions can also cause differences. These checks
are useful for exposing an inconsistency, not certifying that no hidden process
exists. The feature never installs a kernel driver, elevates itself or changes
process/security protections.

## Provenance, persistence and Defender

The beginning/end snapshots read process metadata, Run keys, automatic services,
enabled task registrations, established TCP endpoints, Defender status and threat
history. A shared executable path does not prove that a particular task launched
a running instance, especially for shared interpreters. Run-key enabled state is
not verified in this view. Two endpoint snapshots do not inspect packets, DNS,
TLS, browser tabs or encrypted mining traffic. Network ports alone never label
a process malicious.

At most twelve distinct executable paths receive file provenance checks, with a
128 MiB per-file and 512 MiB aggregate file-size budget. Signatures and SHA-256
describe the current file on disk, not injected code or the image in process
memory. A valid signature does not exempt a flagged workload from review or
eligible Defender file checks. File changes during inspection invalidate the
reported identity. File/counter/permission failures are coverage gaps.

When enabled, at most two flagged files are passed to the installed Defender
engine as custom scans with `-DisableRemediation` and `-CpuThrottling`. Each has a
60-second client timeout. Exit code 2 requires review; it is not automatically
labelled confirmed malware. Cancellation/timeout/error is incomplete, never a
clean result. Cancelling terminates only this investigation's helper/client
processes. Defender may finish work already underway.

CleanMyWindows never requests automatic threat removal, kills an inspected
process, disables startup entries or changes exclusions, firewall rules or
Defender policy as part of investigation. Windows real-time protection and its
configured cloud protection/sample-submission policies remain independent.
Removal decisions remain in the existing reviewed workflows or Windows Security.

## Limits and private reports

The observer tracks at most 2,048 process identities. Metadata/TCP enumerations
are capped at 4,096 entries, services at 512 and tasks at 1,024. The report retains
128 ranked process rows, 32 worker groups and at most 64 persistent visibility
findings. Omitted rows and sampling gaps are shown. It cannot measure frame times,
prove thermal throttling, attribute a browser tab, inspect protected memory or
guarantee detection of dormant, injected, fileless or evasive threats.

`last-investigation.json` is stored beside local preferences. Exported reports
contain paths, process identities, registration names and network endpoints; review
them before sharing. Raw command lines, arguments, wallet values and credentials
from those arguments are not persisted. No reports, file hashes or files are
uploaded by CleanMyWindows. Windows signature validation and Defender can use
their independently configured online services.

The correlation rules are deterministic and explainable. This build does not use
a separate trained AI model or send private telemetry to an AI provider.

For a local CLI observation without opening a second GUI:

```powershell
CleanMyWindows.exe --investigate --seconds 60 --context gaming --output report.json
# Add --no-defender to omit targeted file checks.
```

Primary references:

- [Microsoft cryptojacking analysis](https://www.microsoft.com/en-us/security/blog/2026/05/26/poisoned-search-results-gpu-mining-cryptojacking-campaign-abusing-screenconnect-microsoft-net-utilities/)
- [Microsoft Defender command-line behavior](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus)
