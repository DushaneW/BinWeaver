# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Diagnostic codes are additive and
versioned by when they were retired, not listed per-release here -- see `docs/DIAGNOSTICS.md`.

## [Unreleased]

### Fixed
- `binweaver-cli match` now returns a non-zero exit code when any file matches a rule, so it actually
  works as a CI gate instead of always exiting 0.
- `docs/DIAGNOSTICS.md`, `docs/LIMITATIONS.md`, `docs/RULES.md`, `docs/BENCHMARKS.md` added -- all four
  were referenced from code comments and `tests/test_robustness.cpp` but had never been committed, which
  left the `robust.diagnostic_catalog` test case failing from the first commit.
- README's rule-engine example used YARA-style syntax (`properties:`, `strings:`, `condition: all of ...`)
  that `src/rules.cpp` has never implemented. Replaced with a working example.

### Added
- `CONTRIBUTING.md`, `SECURITY.md`, issue/PR templates, `.clang-format`, `.clang-tidy`, `.editorconfig`.
- `tools/gen_diagnostics_doc.py` to keep `docs/DIAGNOSTICS.md` generated rather than hand-maintained.

## [0.7.0] - 2026-10-29

Initial public structure: PE/COFF and ELF32/64 parsers, Authenticode and .NET metadata decoding, the
diagnostic/heuristic system, structural+byte diff, the rule engine, CLI, and the Qt 6 desktop workbench.
