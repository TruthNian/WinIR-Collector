# Open-Source Release Checklist

Use this checklist before changing WinIR Collector from private to public.

## Legal and project identity

- [x] Add the Apache License 2.0 in LICENSE.
- [ ] Confirm the copyright holder and contributor licensing expectations. The
  current source-file copyright notice uses the public maintainer name
  `TruthNian`; replace it before publication if a different legal owner should
  be identified.
- [ ] Review the repository name, description, topics, documentation language,
  and maintainer contact details.
- [ ] Add a release tag and release notes for the intended public version.

## Security and privacy

- [ ] Review the complete Git history, branches, tags, issues, pull requests,
  Actions logs, and releases for secrets, real case data, credentials, internal
  paths, host identifiers, customer information, or evidence artifacts.
- [ ] Rotate any credential that might have been exposed; deleting a file alone
  does not remove it from Git history.
- [ ] Enable GitHub private vulnerability reporting before inviting external
  security reports.
- [ ] Enable repository security features appropriate to the chosen GitHub plan,
  including secret scanning and push protection where available.
- [ ] Verify that .gitignore still blocks generated evidence and temporary
  collection output.

## Technical quality

- [ ] Confirm the validation workflow is green on the intended release commit.
- [ ] Test the collector in an authorized Windows lab using supported PowerShell
  versions and both external-drive and emergency system-volume modes.
- [ ] Review all user-facing defaults, capacity limits, privacy-sensitive
  switches, output paths, and documentation examples.
- [ ] Confirm both README files, comment-based help, CHANGELOG.md, and
  SECURITY.md match the release behavior.

## Community readiness

- [ ] Confirm CODEOWNERS, CONTRIBUTING.md, CODE_OF_CONDUCT.md, SECURITY.md, and
  issue templates point to monitored, appropriate reporting paths.
- [ ] Decide whether to enable GitHub Discussions and configure moderation
  ownership before doing so.
- [ ] Verify issue labels and pull-request review settings.

## Publish

- [ ] Make the repository public only after all prior items are complete.
- [ ] Verify the public repository view, default README language, About section,
  links, topics, and Actions status from a logged-out browser session.
- [ ] Publish the reviewed release notes and tag.
