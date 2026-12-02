# Changelog

## Unreleased

### Added

- `inspect --sarif` (SARIF 2.1.0) and `inspect --markdown` reports.
- `list <file> <table> [--csv]` for sections, segments, imports, exports,
  symbols, relocations, resources, dynamic entries and notes.
- `compare --exit-code`, `hash --all`, `strings --section`,
  `scan --jsonl`, `--help` and `--version`.
- Rule atoms `section` and `diagnostic`, and `property ... equals`.
- Heuristics `heur.overlay.embedded_executable`,
  `heur.resource.embedded_executable` and `heur.elf.relative_search_path`.
- ELF relocation names for ARM, RISC-V, PowerPC, PowerPC64, s390 and
  LoongArch, and the TLS and static relocations of x86, x86-64 and AArch64.
- More ELF machine, section, segment and dynamic tag names, including
  processor-specific section and segment types and every `DT_FLAGS_1` bit.
- More PE machine types (ARM64X, LoongArch, RISC-V 128) and the Xbox code
  catalog subsystem.
- `format.unknown` names Mach-O, Java class, WebAssembly, ZIP, PDF, gzip and
  script files.
- `cmake --install` with a `BinWeaverConfig.cmake` package
  (`find_package(BinWeaver)`, target `BinWeaver::core`) and a generated
  `binweaver/version.hpp`.
- `binweaver-hardening-check` reports the /GS cookie, SafeSEH, stack
  protector and FORTIFY_SOURCE.
- A libFuzzer harness for the rule parser; the analysis harness also renders
  the HTML, SARIF and Markdown reports.
- `bw::json_quote()`.
- Documentation: CLI reference, library guide, JSON format, rule language,
  limitations, benchmarks and the diagnostic catalog.

### Changed

- Unknown command-line options are an error (exit status 2) instead of being
  ignored.
- `match` reports files it cannot open and exits with status 1.
- A rule scoped to a section uses the first section with that name, like
  `extract section:<name>`.
- `elf.dynamic.textrel` is also reported for `DF_TEXTREL` in `DT_FLAGS`.
- JSON reports are generated about five times faster.

### Fixed

- JSON and SARIF output is always valid UTF-8.
- Entropy values in heuristic messages are rounded, not truncated.
- The build with `BINWEAVER_WERROR=ON` on MSVC.
- `robust.diagnostic_catalog` failed on a fresh checkout because
  `docs/DIAGNOSTICS.md` was missing.
- `binweaver-bench` validates its arguments.

## 0.7.0

First public release.
