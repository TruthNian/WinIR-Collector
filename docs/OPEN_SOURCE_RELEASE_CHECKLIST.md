# Open-Source Release Checklist

Use this checklist before changing WinIR Collector from private to public.
Evidence and unresolved owner decisions are recorded in
[`V0.1.3_PUBLICATION_AUDIT.md`](V0.1.3_PUBLICATION_AUDIT.md).
A private versioned GitHub Release may be created without asserting that this
public-visibility checklist is complete.

## Legal and project identity

- [x] Add the Apache License 2.0 in LICENSE.
- [ ] Confirm the copyright holder and contributor licensing expectations. The
  current source-file copyright notice uses the public maintainer name
  `TruthNian`; replace it before publication if a different legal owner should
  be identified.
- [x] Review the repository name, description, topics, license, and bilingual
  documentation language.
- [ ] Publish monitored maintainer and confidential conduct-reporting contact
  details without exposing an unapproved personal address.
- [ ] Add a release tag and release notes for the intended public version.

## Security and privacy

- [x] Review the complete Git history, branches, tags, issues, pull requests,
  Actions logs, and releases for secrets, real case data, credentials, internal
  paths, host identifiers, customer information, or evidence artifacts.
- [x] Run a full-history and hosted-metadata secret scan. No credential candidate
  requiring rotation was found; deleting a file alone would not remove it from
  Git history if a future audit finds one.
- [ ] Enable GitHub private vulnerability reporting before inviting external
  security reports.
- [x] Enable Dependabot vulnerability alerts, confirm zero open alerts, keep the
  default Actions token read-only, and restrict Actions to GitHub-owned actions.
- [ ] Enable secret scanning and push protection when repository visibility or
  the chosen GitHub plan makes them available.
- [x] Verify that .gitignore still blocks generated evidence and temporary
  collection output.

## Technical quality

- [ ] Confirm the validation workflow is green on the intended release commit.
- [ ] Test the collector in an authorized Windows lab using supported PowerShell
  versions and both external-drive and emergency system-volume modes.
- [x] Review all user-facing defaults, capacity limits, privacy-sensitive
  switches, output paths, and documentation examples.
- [x] Confirm both README files, comment-based help, CHANGELOG.md, and
  SECURITY.md match the release behavior.

## Community readiness

- [ ] Confirm CODEOWNERS, CONTRIBUTING.md, CODE_OF_CONDUCT.md, SECURITY.md, and
  issue templates point to monitored, appropriate reporting paths.
- [ ] Decide whether to enable GitHub Discussions and configure moderation
  ownership before doing so.
- [x] Verify issue labels and issue-template label references.
- [ ] Enable protected-branch/ruleset review requirements when repository
  visibility or the chosen GitHub plan makes them available.

## Publish

- [ ] Make the repository public only after all prior items are complete.
- [ ] Verify the public repository view, default README language, About section,
  links, topics, and Actions status from a logged-out browser session.
- [ ] Publish the reviewed release notes and tag.
