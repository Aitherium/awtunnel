# Changelog

All notable changes to `awtunnel` are documented in this file.

## [1.0.0] - 2026-12-08

### Added
- `--version` / `-V` top-level CLI flag reporting `awtunnel <version>`.
- `--self-test` top-level CLI flag and `awtunnel._selftest` module verifying YAML loading, cloudflared normalisation, shadowing detection, scheme-conflict detection, first-match-wins route matching, and fail-closed seal checks offline.
- Unit tests covering `--version`, `-V`, `--self-test`, `_doctor --self-test`, and module subprocess invocation.

### Fixed
- Skip the monorepo-only sibling `awseal` isolation test (`test_sealed_rules_repo_awseal_012_isolated`) cleanly when `awseal` is not checked out alongside `awtunnel`, restoring green CI across Linux and Windows.

## [0.2.1] - 2026-11-28

### Added
- Fail-closed Ed25519 `awseal` verification (`--expect-key` and adjacent `awseal.json`) in `awtunnel validate` and `awtunnel check`.
- `awtunnel rc` bridge and `status` integration for remote-control session discovery.
- Wildcard and alternation shadowing improvements and cloudflared route validation tests.

## [0.2.0] - 2026-10-01

### Added
- Zero-dependency ingress rule validation (`validate`, `check`), built-in route YAML reader, and `up`/`expose`/`status`/`down` tunnel connector lifecycle commands.
