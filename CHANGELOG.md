# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.1] - 2026-12-22

### Changed

- The main README is now in Russian; the English version moved to `README.en.md`.

### Fixed

- Copyright holder name in `LICENSE`.

## [0.1.0] - 2026-12-22

### Added

- Project scan with nine file categories and support for `.gitignore`, `.claudeignore` and `.cursorignore`.
- Offline token estimate, with optional exact counting through a locally cached `tiktoken` dictionary.
- Web panel with a treemap, context budget, presets, search and a file inspector.
- Generator for `.claudeignore` and `.cursorignore` with a diff preview and append-only writes.
- Code skeletons for Python (`ast`) and JavaScript/TypeScript (heuristic), per file and per project.
- Command line entry point with `--port`, `--tab`, `--no-open` and `--version`.

[Unreleased]: https://github.com/SnrTease/token-diet/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/SnrTease/token-diet/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/SnrTease/token-diet/releases/tag/v0.1.0
