# Contributing to WinIR Collector

Thank you for helping improve WinIR Collector. This project is intended for authorized Windows incident response and forensic triage. Contributions should improve evidence quality, operator safety, reviewability, or maintainability without expanding into remediation or uncontrolled collection.

## Before opening an issue or pull request

- Do not upload real evidence packages, registry hives, event logs, memory dumps, malware samples, credentials, personal data, customer data, or unredacted production host information.
- Use sanitized, synthetic, or test-network examples such as RFC 5737 IP addresses and .invalid domains.
- Read SECURITY.md before reporting a possible vulnerability. Security issues must not be disclosed in a public issue.
- Keep changes scoped. Explain any collection-scope, privacy, performance, or forensic-impact trade-off.

## Development expectations

1. Start from a focused branch and use a concise, descriptive commit message.
2. Preserve the collector's acquisition-only design:
   - no remote lookups, scanning, or outbound network requests;
   - no malware execution, removal, quarantine, process termination, or persistence cleanup;
   - no silent expansion to full memory, disk, mailbox, or credential acquisition.
3. Update the PowerShell comment-based help and both README files whenever a user-facing parameter, default, output, or safety boundary changes.
4. Record user-visible changes in CHANGELOG.md.
5. Keep each Markdown prose paragraph and list item on one source line; do not hard-wrap ordinary text at a fixed column. Use source line breaks only where Markdown structure requires them, such as headings, blank-line boundaries, tables, and fenced code blocks.
6. Do not commit generated evidence, staged archives, or live-case artifacts.

## Contributor licensing

Unless a separate written agreement says otherwise, a contribution intentionally submitted for inclusion in this repository is provided under the [Apache License 2.0](LICENSE). Do not submit material that you do not have the right to license under those terms.

## Validation

Use 64-bit Windows PowerShell 5.1. Pester 3.4.0 and PSScriptAnalyzer 1.24.0 are the pinned repository gate versions. Before requesting review, run:

```powershell
& .\tests\Run-Tests.ps1

Import-Module PSScriptAnalyzer -RequiredVersion 1.24.0 -Force
$findings = @(
  Invoke-ScriptAnalyzer -Path . -Recurse -Settings .\.psscriptanalyzer.psd1
)
if ($findings.Count -gt 0) { $findings | Format-Table -Wrap; exit 1 }

git diff --check
git status --short
```

The suite covers fixed and randomized Windows argv vectors, status monotonicity, indicator provenance, protected budgets, checkpoint interruption boundaries, NTFS fixtures, parser corpora, package/release tampering, source/bundle function equivalence, schemas, analyzer safety, and platform planning. The CI workflow also parses every `.ps1`, `.psm1`, and `.psd1` and requires both README files to name all top-level collector parameters.

Full collection testing is restricted to an authorized lab or a host covered by incident-response authority. The manual lab workflow uses `tools\Invoke-WinIREndToEndSmoke.ps1`; it builds the single-file collector, runs collection, verifies and analyzes the package, checks child/VSS cleanup, emits only a sanitized result, and deletes sensitive evidence by default. Never enable `-KeepSensitiveEvidence` on a shared CI runner.

Authorized self-hosted lab runners must be dedicated to this repository, kept current enough to run the pinned Node.js 24 Actions, and protected by the `winir-authorized-lab` GitHub Environment with required reviewers. Do not expose an elevated lab runner to pull-request workflows or untrusted refs. The matrix uses an `always()` recovery step and `tools\Complete-WinIREndToEndCleanup.ps1` to consume a nonce-bound cleanup registration after cancellation; a marker mismatch deliberately preserves the directory for manual review instead of broadening deletion.

Any platform result uploaded outside the dedicated lab must be generated with `Test-WinIRPlatform.ps1 -SanitizeForSharing`. That mode deliberately omits the computer name, manufacturer, and model while retaining the operating-system, PowerShell, capability, and collector-planning evidence required for review.

Hosted publishing uses the separate `winir-release` GitHub Environment and a keyless default workflow: deterministic artifacts, `SHA256SUMS`, source provenance, and conditional GitHub OIDC attestation do not require a shared private key. Attestation runs only for public-repository releases; user-owned private repositories are published without one. Maintainers may optionally create SSH-signed manifests or annotated tags from a controlled local environment. An optional private signing key must never be placed in a pull-request workflow or exposed to an untrusted ref.

Protocol or schema changes must update `schemas/COMPATIBILITY.md`, fixtures, verifier behavior, both README files, the changelog, and the release requirements matrix. A generated artifact or parser-only check is not behavioral evidence.

## Pull-request expectations

Describe:

- the problem and the operational or forensic rationale;
- the evidence categories or output files affected;
- validation performed and its result;
- documentation and changelog updates;
- compatibility, privacy, performance, and collection-impact considerations.
