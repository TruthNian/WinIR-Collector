# Security Policy

## Supported versions

| Version line | Supported |
| --- | --- |
| 0.1.x | Yes |
| Earlier pre-release versions | No |

## Reporting a vulnerability

Do not disclose a vulnerability in a public issue, discussion, pull request, or
commit. Do not attach real evidence packages, credentials, registry hives,
event logs, memory dumps, or production host data.

Before the public release, the maintainer will enable GitHub private
vulnerability reporting. Once that channel is available, use the repository's
Security tab and select Report a vulnerability. Until then, contact the
repository owner privately through an agreed maintenance channel and provide only
the minimum sanitized information needed to begin triage.

Include, where possible:

- affected version or commit;
- Windows and PowerShell version;
- a minimal sanitized reproduction;
- impact and attack preconditions;
- suggested mitigation, if known.

## Scope

Examples of in-scope reports include unintended collection of sensitive data,
unsafe output-path handling, command-injection opportunities, insecure temporary
file handling, privilege-boundary problems, and integrity or evidence-manifest
failures.

Operational questions, feature ideas, and behavior that is explicitly documented
as out of scope for a live-triage collector should use the normal contribution
process after the repository is public.
