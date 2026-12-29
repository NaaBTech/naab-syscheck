# Changelog

All notable changes to NaaB SysCheck are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Brand-kit logo header in the README (`assets/brand/` light/dark SVG).
- Consistency checks in `tools/check.php` for the README brand header,
  license footer, changelog, repository hygiene files, pinned workflow
  actions, and README/dist release size and SHA-256 accuracy.

### Fixed

- cgroup v2: a missing `cpu.max`/`memory.max` at the hierarchy root, or in a
  child whose parent `cgroup.subtree_control` does not delegate that
  controller, no longer makes a finite leaf limit look like an upper bound
  or an unlimited limit look unknown.
- Duplicate response headers joined with ` | ` are evaluated independently
  for HSTS, CSP, and Permissions-Policy status.
- Origin check rejects non-HTTP(S) schemes and `http://` origins on HTTPS
  requests.
- `dist/` release artifacts rebuilt to match the current single-file build.
