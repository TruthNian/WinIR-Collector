# Changelog

All notable changes to WinIR Collector are documented in this file.

The project follows semantic versioning while it is pre-1.0: breaking changes increment the minor version, and backward-compatible fixes increment the patch version.

## [Unreleased]

## [0.1.4] - 2026-08-12

### Changed

- The default collection profile is now `Deep`, so `-OutputDirectory` alone requests the most comprehensive built-in non-sensitive collection.
- Added `-IncludeSensitiveArtifacts` as a single opt-in for the existing sensitive registry, messaging metadata, and sensitive messaging scopes while preserving the granular switches and system-volume safeguards.
- Limited the active real Administrator E2E matrix to Windows 11 and Windows Server 2022, using temporary direct remoting without installing GitHub software on either lab host.
- Added bounded, sanitized collection-error diagnostics to the E2E harness without exposing evidence paths, messages, or contents.

### Fixed

- Skip the optional `root\SecurityCenter2` antivirus-product query when `cim.securitycenter` is unavailable, and record the source as `NotApplicable` instead of making expected Windows Server provider absence a partial collection.
- Accept explicit empty persistence command-line arguments instead of failing the persistence stage.
- Keep checkpoints compact and below the resume reader boundary by using compact JSON and flattening DNS cache records.
- Ensure E2E watchdog cleanup removes marker-bound run roots, registrations, collector child processes, and collector-created VSS snapshots after interruption.

### Verification

- Real Administrator Deep E2E completed on Windows Server 2022 Standard build 20348 with package verification, offline analysis, stage, error, child-process, VSS, and cleanup gates satisfied.
- Real Administrator Deep E2E completed on Windows 11 Home build 26200: all 14 requested stages, package verification, offline analysis, and cleanup succeeded; one internal collection error remained visible, so the collector correctly retained `PARTIAL` status instead of overstating completeness.
- Windows Server 2019/2025 remain compatibility targets without a planned real E2E campaign.

## [0.1.3] - 2026-08-09

### Added

- Source-level coverage protocol with stable source identities, conservative terminal states, truthful objective aggregation, and explicit `NotRequested` and `NotApplicable` outcomes.
- One final status model binding acquisition, ZIP verification, external receipt, console output, and process exit code.
- Correct Windows native argument encoding with randomized round-trip coverage, plus Job Object process-tree containment and forced timeout cleanup.
- Stable IOC identities, Unicode IDN normalization, IPv4/IPv6 endpoint handling, derivation provenance, and fail-safe role/confidence conflict reporting.
- Snapshot-coherent multi-file artifact sets with `ArtifactSetId`, `SnapshotId`, consistency mode, and live-source divergence evidence.
- NTFS provenance including volume/file identity, four timestamps, owner/SDDL, hard-link count, sparse/compressed/encrypted/reparse flags, reparse tag, and alternate data stream preservation.
- Order-resistant, seeded stratified discovery and an explainable versioned candidate policy with protected uncertainty budgets.
- Atomic, configuration-bound checkpoints with exact writer rollback, committed file re-hashing, resume, and an early volatile evidence capsule.
- Versioned event-query, sensitive-data, capability, collector-contract, package, coverage, receipt, artifact-set, checkpoint, and release-provenance schemas.
- Structured service, task, startup, driver, WMI, shell-wrapper, LOLBin, encoded PowerShell, fileless, and unquoted-service-path reference parsing.
- Optional expanded process-token, named-pipe, mitigation, WSL/container, browser-extension, remote-management, and developer/cloud evidence contracts.
- Independent read-only package verifier and bounded offline analyzer producing facts, inferences, unknowns, timeline, relationships, gaps, safe previews, and STIX 2.1 exports without extracting raw evidence.
- Trusted-local JSON-schema enforcement with exact embedded-schema binding, strict JSON types/fields, portable archive paths, and typed hash catalogs.
- Deterministic release builder, exact `SHA256SUMS`, optional SSH allowed-signers trust, offline release verifier, annotated-tag release workflow, and GitHub OIDC provenance attestation for public-repository releases.
- Windows 10/11 and Server 2019/2022/2025 authorized-lab workflow that runs the single-file collector, independent verifier, offline analyzer, child/VSS leak checks, and default sensitive-evidence cleanup.
- Immutable full-commit pins for every GitHub Action dependency, including the current artifact-attestation permission model.
- A nonce-bound interrupted-lab recovery tool and `always()` matrix step that reconciles collector VSS ledgers before exact marker-checked evidence cleanup.

### Changed

- Candidate, communication metadata, authorized communication content, and finalization capacity now use separate protected reserves under one hard total ceiling.
- Database-family reads use one selected snapshot view for bytes, magic checks, provenance, and ADS instead of mixing live and snapshot paths.
- Custom candidate, sensitive-data, and event policies fail closed unless their detached CMS signer is explicitly pinned or a recorded emergency exception is supplied.
- The final external receipt may be CMS-signed and can be independently verified with both certificate and thumbprint pins.
- The collector is distributed from modular source while release builds remain a self-contained single PowerShell file with byte-equivalent embedded functions, policies, schemas, and source identity.

### Fixed

- Windows PowerShell 5.1 generic-list array binding failure during the initial checkpoint (`Argument types do not match`).
- Legitimately empty stratified discovery sets no longer cause parameter-binding failures across persistence, execution-history, Defender, and recent-file collection.
- Empty Windows persistence commands now produce zero references instead of a stage failure.
- Single-file builds now create the embedded-schema destination before writing package protocol documents.
- The test entry point now loads the exact Pester 3.4.0 contract even when a newer, syntax-incompatible Pester version is preinstalled on a CI runner.
- SSH release verification now streams the exact signed bytes to `ssh-keygen` instead of round-tripping them through platform-dependent text encoding.
- Platform results intended for workflow artifacts now use an explicit sharing mode that omits the computer name, manufacturer, and model.
- Hosted publishing now targets a separate `winir-release` Environment and uses a keyless default path with no `WINIR_RELEASE_SSH_KEY`; SSH artifact and tag signing remain optional local maintainer capabilities.

### Verification

- The complete local suite passed 123/123 with no skip; PSScriptAnalyzer reported no issue, all 42 PowerShell files parsed, all protocol JSON and workflow YAML parsed, and every public parameter was covered by help and both README files.
- 64-bit elevated Windows 10 Pro build 19045 platform probe: 31 capabilities and 17 collector plans produced valid machine-readable results.
- GitHub-hosted Windows Server 2022/2025 passed the full test/static gate and a sanitized read-only platform probe. Real Windows 11 and Server 2022 E2E are planned after release; no real Server 2019/2025 E2E result is claimed.
- Real single-file Quick acquisition: 12/12 executed stages succeeded, four optional stages were explicitly `NotRequested`, no isolated operation failed, no collection error remained, all collector-created VSS snapshots were removed, and the independent verifier accepted all 2,121 ZIP entries.
- The offline analyzer independently verified a real package and generated 87 derived files including 8,043 normalized timeline records.
- After trusted-schema binding and interrupted-run registration were enabled, the reusable E2E harness passed another real Quick run: 12/12 executed stages succeeded; operation, collection, parameter-contract, child-process, and residual-VSS failure counts were all zero; 2,120 entries and 647,738,794 uncompressed bytes were verified; 90 derived analysis files were generated; the registration was removed; and sensitive evidence was deleted.

## [0.1.2] - 2026-08-03

### Added

- Apache License 2.0 and source-file SPDX identification.
- English documentation as the default README.
- Simplified Chinese documentation in README.zh-CN.md.
- Contribution, security, issue, pull-request, ownership, and validation guidance for the planned open-source release.

### Changed

- Updated collector version metadata to 0.1.2.
- Standardized repository text and evidence-output ignore rules.
