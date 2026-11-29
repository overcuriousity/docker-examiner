# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions are CalVer `YYYY.M.N`.

## [Unreleased]

## [2026.11.0] - 2026-11-29

### Added
- Releases ship `docker-examiner.pyz`, one runnable file (`python3 docker-examiner.pyz`), with `SHA256SUMS` and build-provenance attestation.
- The `docker-examiner` command; `docker-forensics` stays as an alias.
- CI, `AGENTS.md`, `SECURITY.md`, `AIRGAP.md`, `THIRD-PARTY-LICENSES`.

### Fixed
- `pip install .` now installs the TUI module, so `--tui` works from an installed package.

### Changed
- The package is named `docker-examiner`, like the repository.
