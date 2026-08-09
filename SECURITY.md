# Security Policy

## Supported versions

| Version line | Supported |
| --- | --- |
| 0.1.3 | Yes |
| 0.1.2 and earlier | Security fixes only at maintainer discretion; upgrade required |
| Unversioned development snapshots | No |

## Security and evidence trust model

WinIR Collector runs with Administrator privileges on a potentially compromised
host. Host output, Windows providers, filenames, registry values, event text,
archive entries, custom policies, and evidence packages are therefore untrusted
inputs. v0.1.3 enforces these boundaries:

- collection is local and acquisition-only; it does not resolve indicators,
  contact remote infrastructure, execute evidence, remediate, or persist;
- native child processes are created suspended inside a kill-on-close Job Object,
  with bounded capture, timeout, descendant enumeration, and residual checks;
- output, resume, archive, release, and cleanup paths are canonicalized and
  confined before writes or recursive deletion;
- copied bytes, source-read bytes, catalog rows, ZIP entries, sidecars, receipts,
  and release payloads have separate hash bindings and bounded parsers;
- package JSON is checked against the verifier's authenticated local schemas,
  and embedded schema substitution, type coercion, non-portable archive names,
  diagnostic controls, and malformed catalog numbers are rejected;
- custom candidate, sensitive-data, event, and analysis policies require a valid
  detached CMS signature and an explicit certificate/thumbprint pin unless the
  operator records an emergency unsigned exception;
- raw evidence is immutable. The analyzer opens the verified ZIP read-only and
  writes neutralized previews and derived data to a separate directory;
- source absence and collection failure are not interchangeable. Coverage and
  final status fail conservatively instead of claiming success from sentinel
  files or directory existence.
- interrupted lab runs leave a nonce-bound cleanup registration outside the
  evidence root; recovery removes only an exact marker-matched direct child and
  first reconciles collector-created VSS IDs from bounded ledgers.

The default hosted release is keyless. Verify `SHA256SUMS`, the embedded and
external source provenance, and—when a Release explicitly provides it—the
GitHub Actions OIDC artifact attestation. GitHub does not provide attestations
for user-owned private repositories, so private v0.1.3 has none. A checksum
obtained from the same location detects corruption but does not independently
authenticate the publisher. Optional SSH release
signatures remain supported; when present, verify them against an allowed-signers
file obtained through an independent trust channel. See
[docs/RELEASE_VERIFICATION.md](docs/RELEASE_VERIFICATION.md).

## Sensitive evidence

Evidence packages can contain usernames, host identifiers, browsing history,
network endpoints, registry data, security-product records, and—only when
explicitly requested and policy-allowed—communication content or credential-
related registry hives. Use case-specific authorization, minimum scope, encrypted
transport/storage, access logging, retention limits, and secure destruction.
Never attach a real package or final receipt to a public vulnerability report.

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
failures. Also in scope are archive/parser denial of service, policy-signature
bypass, receipt/release trust confusion, status inflation, checkpoint rollback
escape, residual child processes or VSS snapshots, and analyst-preview injection.

Operational questions, feature ideas, and behavior that is explicitly documented
as out of scope for a live-triage collector should use the normal contribution
process after the repository is public.
