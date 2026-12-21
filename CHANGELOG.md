# Changelog

All notable changes for users of authz-snapshot. The format follows [Keep a Changelog](https://keepachangelog.com/),
and versions follow [Semantic Versioning](https://semver.org/). Changes to the file formats are described in
[docs/](docs/); a change that turns into a difference on upgrade is always listed here.

## [Unreleased]

### Changed

- **Breaking for RC users:** `@AuthzSnapshotTest` moved from `es.gubia.authzsnapshot.junit.slice` to
  `es.gubia.authzsnapshot.junit`. Change one import.
- Snapshot format 1, the baseline file and `authz-report.json` (formatVersion 1) are documented and frozen from 0.1.0.

### Added

- `AuthzReport.assertNoWarnings()` and `assertNoErrors()`, the same as `assertNoFindings(Severity.WARNING)` and
  `assertNoFindings(Severity.ERROR)`.

### Fixed

- The parser rejects a `- Custom subjects:` line that does not list the custom columns in column order. The
  tool always wrote them in that order, so no snapshot it wrote is affected.
- Format 1 documents: report fields may not be added inside `rows[].verdicts`; when an AZ005 key changes; endpoint
  keys carry no snapshot cell escapes; the baseline is read as UTF-8 without a byte order mark.

## [0.1.0-RC2] - 2026-12-19

### Changed

- The Why column names HTTP rules by matcher, not position: `http c3#5 authenticated` is now
  `http c3 GET /api/items/** authenticated`. **Upgrading from RC1:** the first comparison reports an explanation-only
  change on every row decided by an HTTP rule, with no access changes. Check that, then regenerate the snapshot once
  with `-Dauthz.update=true`. Baseline keys do not change.
- AZ005 reports a dead `permitAll` rule as INFO; a dead rule that restricts access is still a warning.

### Added

- `authz-report.json` has a `warnings` array with the problems that explain `!` cells.

### Fixed

- Security expressions that read roles from beans or static fields (`hasRole(@roles.ADMIN)`) are decided by Spring
  instead of shown as `?` or `!`.
- `@AuthzSnapshotTest` keeps the components that method security expressions read.
- Analysis warnings are printed to the console once per analysis.
- Applications whose packages are under `org.springframework` get their custom filters listed and their security
  expressions read.
- `tool.version` in the reports is the library version (it was missing from the jar manifests).

## [0.1.0-RC1] - 2026-12-13

First release candidate, on Maven Central as `es.gubia:authz-snapshot-*`.

### Added

- `@AuthzSnapshot` JUnit extension and `@AuthzSnapshotTest` slice for Spring Security Servlet/MVC applications.
- Access matrix per endpoint (anonymous, authenticated, each role) decided by Spring's own authorization managers and
  method interceptors, with three-valued SpEL evaluation (`?` when access depends on arguments or identity).
- Markdown snapshot (format 1) compared as a model, not text, and updated with `-Dauthz.update=true`; in CI a missing
  or different snapshot fails.
- Findings AZ001 to AZ007, accepted with a justification in `authz-baseline.json`.
- `authz-report.json` and `authz.sarif` (for GitHub code scanning).

[Unreleased]: https://github.com/Eduu115/authz-snapshot/compare/v0.1.0-RC2...HEAD
[0.1.0-RC2]: https://github.com/Eduu115/authz-snapshot/compare/v0.1.0-RC1...v0.1.0-RC2
[0.1.0-RC1]: https://github.com/Eduu115/authz-snapshot/releases/tag/v0.1.0-RC1
