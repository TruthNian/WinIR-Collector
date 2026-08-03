# Contributing to WinIR Collector

Thank you for helping improve WinIR Collector. This project is intended for
authorized Windows incident response and forensic triage. Contributions should
improve evidence quality, operator safety, reviewability, or maintainability
without expanding into remediation or uncontrolled collection.

## Before opening an issue or pull request

- Do not upload real evidence packages, registry hives, event logs, memory
  dumps, malware samples, credentials, personal data, customer data, or
  unredacted production host information.
- Use sanitized, synthetic, or test-network examples such as RFC 5737 IP
  addresses and .invalid domains.
- Read SECURITY.md before reporting a possible vulnerability. Security issues
  must not be disclosed in a public issue.
- Keep changes scoped. Explain any collection-scope, privacy, performance, or
  forensic-impact trade-off.

## Development expectations

1. Start from a focused branch and use a concise, descriptive commit message.
2. Preserve the collector's acquisition-only design:
   - no remote lookups, scanning, or outbound network requests;
   - no malware execution, removal, quarantine, process termination, or
     persistence cleanup;
   - no silent expansion to full memory, disk, mailbox, or credential
     acquisition.
3. Update the PowerShell comment-based help and both README files whenever a
   user-facing parameter, default, output, or safety boundary changes.
4. Record user-visible changes in CHANGELOG.md.
5. Do not commit generated evidence, staged archives, or live-case artifacts.

## Contributor licensing

Unless a separate written agreement says otherwise, a contribution intentionally
submitted for inclusion in this repository is provided under the
[Apache License 2.0](LICENSE). Do not submit material that you do not have the
right to license under those terms.

## Validation

The repository workflow parses the PowerShell script and verifies that both
README files mention every top-level collector parameter. Before submitting a
change, run the same checks or allow the pull-request workflow to report the
result.

At minimum, review the staged diff:

    git diff --check
    git status --short

For PowerShell changes, verify that Invoke-WinIRCollector.ps1 parses without
errors in a 64-bit Windows PowerShell environment. Test collection only in an
authorized lab or against a host covered by your incident-response authority.

## Pull-request expectations

Describe:

- the problem and the operational or forensic rationale;
- the evidence categories or output files affected;
- validation performed and its result;
- documentation and changelog updates;
- compatibility, privacy, performance, and collection-impact considerations.
