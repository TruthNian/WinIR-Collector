# WinIR Collector

> A Windows live-response and forensic-triage collector for authorized incident response, evidence preservation, and offline analysis.

**Language:** **English** | [简体中文](README.zh-CN.md)

Main entry point: `Invoke-WinIRCollector.ps1`
Current version: `0.1.4`

v0.1.4 is a focused operator-flow and reliability release. A single `-OutputDirectory` now requests the broadest built-in non-sensitive collection, `-IncludeSensitiveArtifacts` enables every built-in sensitive scope with one explicit opt-in, and granular controls remain available. It also fixes Windows Server capability handling, persistence parsing, checkpoint size, and E2E cleanup. See the [v0.1.4 release notes](docs/V0.1.4_RELEASE_NOTES.md), [v0.1.4 validation record](docs/V0.1.4_VALIDATION.md), [v0.1.3 architecture baseline](docs/V0.1.3_ARCHITECTURE.md), and [release verification guide](docs/RELEASE_VERIFICATION.md).

## Download and install

For a fixed, reviewed version, open [Releases](../../releases) and download the versioned asset named `WinIR-Collector-vX.Y.Z.zip`. It contains the collector script and the documentation needed for an offline collection. The automatically generated **Source code** archives are repository snapshots for developers; the versioned ZIP is the recommended package for operators.

After extracting the package, run `Invoke-WinIRCollector.ps1` from PowerShell. Before transferring it to an investigation host, run `tools\Verify-WinIRRelease.ps1` against the ZIP and `SHA256SUMS`; when online, also verify a GitHub Actions artifact attestation if that Release explicitly provides one. GitHub does not offer attestations for user-owned private repositories, so private v0.1.4 has none. The default hosted release does not require a private SSH release key. Optional SSH signatures can be verified with an independently trusted allowed-signers file when a maintainer chooses to provide one. A checksum obtained from the same untrusted download location detects corruption but does not independently authenticate the publisher.

## Project status and open-source readiness

WinIR Collector is currently a private versioned release, licensed under the [Apache License 2.0](LICENSE). The repository remains private while the maintainer completes the preparation needed for a future public release.

- License: [Apache License 2.0](LICENSE)
- Contribution guidance: [CONTRIBUTING.md](CONTRIBUTING.md)
- Security reporting policy: [SECURITY.md](SECURITY.md)
- Code of conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- Version history: [CHANGELOG.md](CHANGELOG.md)
- v0.1.4 release notes: [docs/V0.1.4_RELEASE_NOTES.md](docs/V0.1.4_RELEASE_NOTES.md)
- v0.1.4 validation record: [docs/V0.1.4_VALIDATION.md](docs/V0.1.4_VALIDATION.md)
- Public-release checklist: [docs/OPEN_SOURCE_RELEASE_CHECKLIST.md](docs/OPEN_SOURCE_RELEASE_CHECKLIST.md)
- Publication audit: [docs/V0.1.3_PUBLICATION_AUDIT.md](docs/V0.1.3_PUBLICATION_AUDIT.md)
- Chinese documentation: [README.zh-CN.md](README.zh-CN.md)

Never commit real incident evidence, registry hives, event logs, memory dumps, credentials, personal data, customer data, or unredacted host identifiers.

## Purpose

WinIR Collector packages high-value Windows evidence for later analysis on another host. It is designed for a live incident-response situation where volatile state, time, disk capacity, and forensic impact all matter.

The collector is deliberately acquisition-only:

- It does not resolve indicators, contact remote hosts, scan networks, or make Internet requests.
- It does not remove malware, quarantine files, delete persistence, terminate processes, install EDR, or execute samples.
- It records copied, skipped, oversized, inaccessible, duplicate, and failed artifacts so that an analyst can distinguish a collection boundary from an absence of evidence.

This is a live-triage collector, not a replacement for a full forensic image. It intentionally excludes physical memory, hibernation and page files, full disk images, full $MFT/USN acquisition, and complete mailboxes.

## What is collected by default

- Initial and final process state, TCP/UDP connections, DNS cache, sessions, and module inventories.
- System, network, account, installed-software, and device information.
- Services, drivers, scheduled tasks, startup entries, WMI permanent events, and Group Policy evidence.
- High-value event logs, with explicit records for unavailable time ranges.
- SYSTEM, SOFTWARE, default-user, and per-user registry hives plus key persistence locations.
- Prefetch, Amcache, PCA, SRUM, BITS, Jump Lists, and PowerShell history.
- Chrome, Edge, and Firefox download/navigation evidence.
- Microsoft Defender status, exclusions, detections, and support logs.
- Login, RDP, SMB, firewall, and lateral-movement-related evidence.
- Recent candidate files from Downloads, Desktop, Documents, temporary directories, and public locations.

The following are disabled by default because they increase scope, privacy impact, or collection cost:

- SAM and SECURITY registry hives.
- Messaging-client delivery artifacts and sensitive messaging databases.
- Full memory, disk, $MFT, USN, page-file, or hibernation acquisition.
- Defender quarantine sample contents.
- Any fixed threat-actor IOC, fixed drop path, external lookup, or network probe.

## Collection model and auditability

WinIR Collector uses a general baseline plus optional case indicators. Candidate files are evaluated using multiple signals rather than a single path or signature rule. A signed Microsoft file is not treated as automatically benign; it is only given lower priority.

Important review files inside the evidence package include:

- `00_Metadata\file_candidate_decisions.csv`
- `00_Metadata\selection_coverage.csv`
- `00_Metadata\stage_results.csv`
- `00_Metadata\operation_results.csv`
- `00_Metadata\collection_objectives.csv`
- `99_Logs\file_leads.tsv`
- `99_Logs\skipped_artifacts.tsv`
- `99_Logs\collection_errors.tsv`
- `99_Logs\indicator_matches.tsv`
- `99_Logs\evidence_manifest.tsv`

The collector reserves independent capacity for critical finalization, communication metadata, authorized communication content, and uncertain but useful candidates. Candidate policy produces exact, non-overlapping byte budgets without exceeding the total hard ceiling, so a flood of obvious executables cannot silently crowd out every document, archive, or other delivery artifact.

## Requirements and evidence-handling guidance

- Run from a **64-bit Administrator PowerShell** session on Windows PowerShell 5.1 or later.
- The compatibility target is 64-bit Windows 10 version 1809/build 17763 or later, Windows 11, and Windows Server 2019, 2022, or 2025. Each capability is probed and recorded independently; an OS label never implies that every optional source is available.
- v0.1.3 real Administrator E2E validation passed on Windows 10 Pro build 19045. v0.1.4 received real Administrator Deep E2E on Windows Server 2022 Standard build 20348 and Windows 11 Home build 26200. The Server 2022 harness passed; Windows 11 completed all 14 requested stages plus package verification, offline analysis, and cleanup, while correctly retaining `PARTIAL` because one internal collection error remained. Server 2019/2025 remain compatibility targets without a planned real E2E campaign.
- Prefer a local NTFS or exFAT external evidence drive.
- Collect before cleanup, rebooting, AV scans, or sample execution whenever the incident procedure permits.
- Treat the result as sensitive evidence. Restrict access, encrypt it for transport, and preserve its chain of custody.
- The default output policy rejects UNC paths, mapped network drives, reparse points, and output on the examined system volume.

If a system-volume output is unavoidable, the explicit emergency mode is documented under `-AllowSystemVolumeOutput`. It adds unavoidable forensic pollution and should not be the normal path.

## Quick start

Most comprehensive built-in non-sensitive collection; only the evidence destination is required:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File ".\Invoke-WinIRCollector.ps1" `
  -OutputDirectory "E:\ForensicEvidence"
```

Indicators from a local file:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File ".\Invoke-WinIRCollector.ps1" `
  -OutputDirectory "E:\ForensicEvidence" `
  -IndicatorFile ".\case-indicators.txt"
```

All built-in sensitive evidence scopes, when explicitly authorized:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File ".\Invoke-WinIRCollector.ps1" `
  -OutputDirectory "E:\ForensicEvidence" `
  -IncludeSensitiveArtifacts
```

The default `Deep` profile does not enable the explicitly gated sensitive registry or messaging-content scopes. `-IncludeSensitiveArtifacts` requests those existing scopes through the built-in least-privilege policy. System-volume output still requires its separate safety switches.

## Complete command reference

### PowerShell launcher parameters

Use this form. Quote any path or value that contains spaces.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File ".\Invoke-WinIRCollector.ps1" `
  <collector parameters>
```

| Launcher item | Meaning and use |
| --- | --- |
| `powershell.exe` | Starts Windows PowerShell. Use the 64-bit executable and an elevated Administrator session. |
| `-NoProfile` | Does not load the operator's PowerShell profile, reducing the effect of aliases, custom functions, automatic module imports, and personal startup code. |
| `-ExecutionPolicy Bypass` | Temporarily bypasses the execution policy for this new PowerShell process only. It does not permanently change the computer's policy and does not bypass administrator privileges, application control, or endpoint-security policy. |
| `-File ".\Invoke-WinIRCollector.ps1"` | Selects the collector entry script. Everything after this option is passed to the collector, such as `-OutputDirectory` and `-CaseId`. |

### Output, identity, and resource limits

| Parameter | Type, default, and validation | Meaning and use |
| --- | --- | --- |
| `-OutputDirectory <path>` | `string`; **required** | Destination for the staging directory, final ZIP, and SHA-256 sidecar. Only local fixed or removable drives are accepted; UNC paths, mapped drives, optical media, and reparse-point paths are rejected. Prefer an external NTFS/exFAT drive such as `"E:\ForensicEvidence"`. Free space must be at least `MaxTotalMB × 2 + 256 MiB` to hold staging and the ZIP. If this location is on the examined Windows system volume, you must also supply `-AllowSystemVolumeOutput`. Keep the path short; the code limits the resolved output path to 120 characters. |
| `-CaseId <id>` | `string`; default `WinIR`; non-empty | Short incident, host, or batch identifier written to package names, metadata, and the summary. Use a short traceable value such as `IR-YYYYMMDD-HOST`. Package-name components retain only letters, numbers, dots, underscores, and hyphens; other characters become underscores, and the file-name portion is limited to 40 characters. Example: `-CaseId "IR-20260803-WEB01"`. |
| `-LookbackDays <days>` | `int`; default `90`; `1–3650` | Lookback window for event-log exports, recent delivery files, and optional messaging directories. Lower values reduce time and volume; higher values expand coverage. Example: `-LookbackDays 30`. |
| `-MaxFileMB <MiB>` | `int`; default `512`; `64–512` | Maximum size of an individual copied evidence file. A larger file is not copied; its path, size, and reason are recorded for targeted follow-up acquisition. Example: `-MaxFileMB 256`. |
| `-MaxTotalMB <MiB>` | `int`; default `6144`; `2048–8192` | Total **uncompressed staging** budget, not a promised final ZIP size. The collector reserves space for packaging and records budget-based omissions. FAT/FAT32 output supports only `2048–3072` MiB. In low-impact system-volume mode the effective budget is capped at 2048 MiB. Example: `-MaxTotalMB 4096`. |
| `-MaxRuntimeMinutes <minutes>` | `int`; default `120`; `15–480` | Best-effort runtime limit. Bounded enumerators and native child processes stop at the deadline, but a blocked Windows provider, file read, hashing operation, ZIP creation, or ZIP verification can make wall-clock time longer. Low-impact system-volume mode caps the effective limit at 60 minutes. Example: `-MaxRuntimeMinutes 90`. |

### Profiles, checkpoint/resume, policy trust, and receipt signing

| Parameter | Type and default | Meaning and use |
| --- | --- | --- |
| `-CollectionProfile <Quick|Standard|Deep>` | `string`; default `Deep` | Selects the versioned event, candidate-enumeration, and optional-collector plan. Deep is the default so that `-OutputDirectory` alone requests the most comprehensive built-in non-sensitive collection. Quick minimizes impact; Standard adds expanded volatile execution context; Deep also requests extended platform evidence and larger bounded discovery. Exact policy documents and hashes are included in the package. |
| `-ResumeFrom <staging-path>` | `string`; empty by default | Resumes an explicitly selected interrupted WinIR staging root. The configuration-bound checkpoint is verified; uncommitted files are removed, writer tails are truncated, committed evidence hashes are rechecked, and the interrupted stage reruns. Never point this at an arbitrary directory. |
| `-ReceiptSigningCertificateThumbprint <thumbprint>` | `string`; empty by default | Signs the authoritative external `.receipt.json` with detached CMS after ZIP verification. The certificate must have a private key in the selected store. An unsigned receipt is integrity-bound but not authenticated. |
| `-ReceiptSigningCertificateStoreLocation <CurrentUser|LocalMachine>` | `string`; default `CurrentUser` | Selects the certificate store used by `-ReceiptSigningCertificateThumbprint`. Independent verification should pin the expected signer. |
| `-CandidatePolicyPath <path>` | `string`; built-in policy by default | Uses a local version-1 candidate-ranking policy. A custom policy requires a detached signature and explicit signer pin unless the recorded unsigned emergency exception is used. |
| `-CandidatePolicySignaturePath <path>` | `string`; empty by default | Detached CMS signature for `-CandidatePolicyPath`. |
| `-TrustedPolicySignerThumbprint <thumbprint[]>` | `string[]`; empty by default | Explicit certificate-thumbprint pins accepted for custom candidate, sensitive-data, and event policies. A valid CMS signature alone is not trusted. |
| `-TrustedPolicySignerCertificatePath <path[]>` | `string[]`; empty by default | Local signer-certificate pins accepted for custom policy validation. |
| `-AllowUnsignedCustomPolicy` | `switch`; off by default | Recorded emergency exception for an unsigned custom candidate policy. Do not use it for routine collection. |
| `-SensitiveDataPolicyPath <path>` | `string`; built-in policy by default | Uses a local version-1 policy that fails closed by requested layer, user SID, application, data class, and maximum lookback. |
| `-SensitiveDataPolicySignaturePath <path>` | `string`; empty by default | Detached CMS signature for `-SensitiveDataPolicyPath`. |
| `-AllowUnsignedSensitiveDataPolicy` | `switch`; off by default | Recorded emergency exception for an unsigned sensitive-data policy. It does not bypass policy deny decisions. |
| `-EventProfilePath <path>` | `string`; built-in profile by default | Uses a local version-1 event-query profile. Query identity, channel, output name, required flag, window, attempts, and terminal coverage remain machine-readable. |
| `-EventProfileSignaturePath <path>` | `string`; empty by default | Detached CMS signature for `-EventProfilePath`. |
| `-AllowUnsignedEventProfile` | `switch`; off by default | Recorded emergency exception for an unsigned custom event profile. |

### Investigation indicators

| Parameter | Type and default | Meaning and use |
| --- | --- | --- |
| `-Indicator <value[]>` | `string[]`; empty by default | Supplies one or more case indicators directly on the command line. Supported values include IP addresses, IP:port endpoints, domains, URLs, SHA-256 hashes, exact file names, and general text. Matching happens only against locally available evidence; the collector does not resolve domains, contact IP addresses, or make network requests. Pass multiple values as an array: `-Indicator "203.0.113.10","host.example.invalid","payload.exe"`. |
| `-IndicatorFile <path>` | `string`; empty by default; alias `-IocFile` | Local TXT or CSV indicator file. TXT accepts one value per line, ignores blank lines, and treats `#` as a comment prefix; its values use the `watch` role. CSV may use the columns `Type,Value,Role,Confidence,Context`. See [Indicator files](#indicator-files) for supported values. Example: `-IndicatorFile ".\case-indicators.csv"` or `-IocFile ".\case-indicators.txt"`. |

### Optional sensitive-evidence layers

| Parameter | Type and default | Meaning and use |
| --- | --- | --- |
| `-IncludeSensitiveArtifacts` | `switch`; off by default | One-step opt-in for all built-in sensitive scopes: SAM/SECURITY registry hives, messaging metadata, selected messaging databases, and sensitive notification data. The built-in sensitive-data policy still restricts users, applications, classes, and lookback. This switch does not bypass FAT32 or system-volume safety rules. |
| `-IncludeSensitiveRegistryHives` | `switch`; off by default | Also exports the `HKLM\SAM` and `HKLM\SECURITY` hives. They can contain local-account, LSA, and other credential-related material. Use only where incident authorization, access controls, and evidence handling explicitly permit it. |
| `-IncludeMessagingArtifacts` | `switch`; off by default | Enables a bounded collection layer for supported messaging-client roots: recent delivery candidates, logs, configuration/metadata, and directory inventories. It observes `LookbackDays` and does not collect complete message databases by default, reducing unnecessary privacy impact. |
| `-IncludeSensitiveMessagingData` | `switch`; off by default | Collects selected supported messaging databases, LevelDB state, and sensitive notification databases. These may contain private message content, tokens, or session data. This switch automatically enables `-IncludeMessagingArtifacts`; it requires `-MaxTotalMB 5120` or higher, cannot be used with FAT/FAT32 output, and requires `-AllowHighImpactSystemVolumeCollection` when output is on the system volume. Use only with explicit authorization and appropriate custody controls. |

### Collection behavior and emergency overrides

| Parameter | Type and default | Meaning and use |
| --- | --- | --- |
| `-DisableVssFallback` | `switch`; off by default (VSS is enabled) | Logical multi-file database sets are normally anchored to one temporary VSS snapshot when supported; locked individual files may also use VSS after shared-read and ESE-copy attempts fail. Snapshot ID and consistency mode are recorded, and every collector-created snapshot is removed before packaging. This switch prohibits those VSS paths. |
| `-KeepStaging` | `switch`; off by default | After a ZIP is successfully created and verified, staging is normally removed. This option retains the uncompressed working directory at `<OutputDirectory>\.WinIRCollector_Staging\...` for troubleshooting or file-by-file review. Staging is also normally retained automatically after collection or packaging failure. |
| `-AllowSystemVolumeOutput` | `switch`; off by default | Explicitly permits staging and output on the examined Windows system volume, usually C:. This is an emergency option. Without the high-impact override, it activates low-impact mode: effective total budget is capped at 2048 MiB, effective runtime is capped at 60 minutes, and messaging collection is refused. Example: `-OutputDirectory "$env:USERPROFILE\Desktop\ForensicEvidence" -AllowSystemVolumeOutput`. |
| `-AllowHighImpactSystemVolumeCollection` | `switch`; off by default | Meaningful only with system-volume output. It removes low-impact reductions and restores the configured `MaxTotalMB` and `MaxRuntimeMinutes`, allowing requested messaging collection. It also increases writes to the examined volume, timeline noise, Defender activity, and impact to the live host. Use it only when no external drive is available and explicit authorization exists; pair it with `-AllowSystemVolumeOutput`. |

### Important combinations and limits

- `-IncludeSensitiveArtifacts` enables all three existing sensitive/communication switches. With the default 6144 MiB budget on NTFS/exFAT evidence media, no additional capacity parameter is required.
- `-IncludeSensitiveMessagingData` automatically enables `-IncludeMessagingArtifacts` and requires `-MaxTotalMB 5120` or greater.
- FAT/FAT32 output permits only `-MaxTotalMB 2048` through `3072`; therefore sensitive messaging-database collection cannot run on FAT/FAT32 media. Prefer NTFS or exFAT.
- `-AllowSystemVolumeOutput` alone invokes reduced-impact collection. Add `-AllowHighImpactSystemVolumeCollection` only when the increased impact and scope are explicitly authorized.
- `-KeepStaging` materially increases required disk capacity. For transfer and long-term storage, retain the ZIP, its SHA-256 sidecar, and required logs.
- If the output path is very long, the collector may compact its internal staging-name component to `WF_<timestamp>_<nonce>` to preserve the Windows PowerShell 5.1 path budget. The case ID and host name remain in package names and metadata.

### Authorized sensitive-evidence example

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File ".\Invoke-WinIRCollector.ps1" `
  -OutputDirectory "E:\ForensicEvidence" `
  -IndicatorFile ".\case-indicators.csv" `
  -IncludeSensitiveArtifacts
```

## Indicator files

### TXT

Use one value per line. Blank lines are ignored and lines starting with `#` are comments.

```text
# Case-provided indicators
203.0.113.10
[2001:db8::1]:443
host.example.invalid
payload.exe
```

### CSV

```csv
Type,Value,Role,Confidence,Context
ip,203.0.113.10,watch,medium,Firewall lead
ip,192.0.2.20,honeypot,high,Defensive sensor address
domain,host.example.invalid,malicious,high,Proxy-confirmed malicious domain
sha256,0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef,malicious,high,EDR-confirmed hash
file_name,payload.exe,watch,low,Analyst hypothesis
```

Supported `Type` values are `ip`, `ip_port`, `domain`, `url`, `sha256`, `file_name`, and `text`. The file is limited to 5 MiB, 10,000 indicators, and 2,048 characters per value.

Supported `Role` values:

- `malicious`: confirmed malicious.
- `honeypot`: defensive infrastructure such as a honeypot, sinkhole, or decoy.
- `watch`: an investigative lead; the default for TXT and command-line indicators.
- `allowlist` and `benign`: matches are still recorded but do not force copying of associated candidates.

`Confidence` accepts `high`, `medium`, `low`, or `unknown`. A honeypot hit raises the priority of associated local processes without mislabeling the remote address as attacker infrastructure.

Automatic typing interprets a bare `example.com` as a domain. To match a traditional `.com` executable, provide a full path or set `Type=file_name` explicitly in CSV.

## Status interpretation

- `Completed within configured live-triage limits`: the critical stages completed within configured bounds.
- `COMPLETED_WITH_BOUNDS`: all general core objectives completed, while an explicitly requested optional sensitive layer reached a file-count or capacity boundary. The final ZIP succeeded and the process exit code is 0.
- `PARTIAL`: a critical stage failed, a critical file was unavailable, a required candidate was not collected, a precise log interval was missing, or final consistency validation failed. A verified partial package exits with code 2.
- Exit code 3 means final packaging, package verification, or receipt publication failed; earlier collection success cannot override this result.
- `skipped_artifacts.tsv` includes both expected limits and items that may need analyst follow-up. Read `MarksPartial`, category, and reason together.
- `collection_objectives.csv` states each analytical objective as successful, partial, missing, or outside scope, together with the questions that cannot reliably be answered when evidence is absent.
- `stage_results.csv` and `operation_results.csv` distinguish a whole-stage failure from one user or directory failure. A failed directory does not stop later collection objectives.

No indicator hit does **not** prove that compromise did not occur. Memory-only, kernel-level, overwritten, or non-indicated activity may require trusted memory acquisition and offline disk imaging.

## Output and validation

The collector creates:

- `CASE_HOST_TIME_NONCE.zip`
- `CASE_HOST_TIME_NONCE.zip.sha256.txt`
- `CASE_HOST_TIME_NONCE.zip.receipt.json`
- `CASE_HOST_TIME_NONCE.zip.receipt.json.sha256.txt`
- Optional detached `.receipt.json.p7s` when receipt signing is configured
- Optionally retained `.WinIRCollector_Staging`

Verify the completed package:

```powershell
Get-FileHash -Algorithm SHA256 "E:\ForensicEvidence\IR-....zip"
Get-Content "E:\ForensicEvidence\IR-....zip.sha256.txt"
```

Run the independent protocol verifier. Add signer pins and `-RequireSignedReceipt -RequirePinnedSigner` when the acquisition procedure requires authenticated receipts:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File ".\tools\Verify-WinIRPackage.ps1" `
  -ZipPath "E:\ForensicEvidence\IR-....zip"
```

Generate derived timeline, relationship, gap, STIX, and safe-preview outputs without modifying or extracting the raw package:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File ".\tools\Analyze-WinIRPackage.ps1" `
  -ZipPath "E:\ForensicEvidence\IR-....zip" `
  -OutputDirectory "E:\Analysis\IR-host"
```

`00_Metadata\package_file_hashes.tsv` covers ordinary files inside the ZIP except the catalog file itself; the collector verifies that catalog separately as a ZIP entry. The external `.zip.sha256.txt` sidecar covers the whole ZIP, including the catalog.
