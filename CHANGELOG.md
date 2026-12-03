# Changelog

## Unreleased

### Added

- `inspect --sarif` (SARIF 2.1.0) and `inspect --markdown` reports.
- `list <file> <table> [--csv]` for sections, segments, imports, exports,
  symbols, relocations, resources, dynamic entries and notes.
- `compare --exit-code`, `compare --brief`, `hash --all`,
  `strings --section`, `scan --jsonl`, `fields --csv`,
  `diagnostics --json`, `--help` and `--version`.
- `info <file>...` prints one summary line per file.
- `list` also shows data directories, debug entries and diagnostics.
- `map` accepts a PE virtual address as well as an RVA.
- `--max 0` means no limit in `find` and `strings`.
- `scan --csv` has a `detected_format` column, and the summary breaks
  unknown files down by detected format.
- `Overlay format` property for ZIP, 7-Zip, RAR, cabinet, gzip and
  executables appended to a PE file.
- Rule atoms `section` and `diagnostic`, and `property ... equals`.
- Heuristics `heur.overlay.embedded_executable`,
  `heur.resource.embedded_executable`, `heur.section.unusual_name`,
  `heur.elf.relative_search_path` and `heur.elf.audit_library`.
- ELF notes from Android, FreeBSD, NetBSD, OpenBSD and SystemTap, and
  `NT_GNU_HWCAP`. GNU property notes report the stack size property and
  expose the x86 (IBT, SHSTK) and AArch64 (BTI, PAC) feature masks.
- `DT_AUDIT`, `DT_DEPAUDIT`, `DT_FILTER` and `DT_AUXILIARY` strings are
  resolved.
- PE debug entry names for OMAP and PerfMap.
- JSON, text and HTML reports record the BinWeaver version
  (`binweaver_version` in JSON).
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
  protector, FORTIFY_SOURCE, and CET or BTI/PAC from GNU properties.
  `binweaver-deps` also prints `DT_RPATH`.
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
- `match` prints each rule's tags.
- `tools/gen_diagnostics_doc.py` runs the CLI itself.

### Fixed

- JSON and SARIF output is always valid UTF-8.
- GNU property notes are decoded according to `e_machine`; x86 and AArch64
  feature masks were read on every architecture.
- `extract` and `icon` refuse to overwrite the input file.
- File open errors are reported in English instead of the localized ANSI
  text Windows returns.
- The test corpus is marked binary in `.gitattributes`.
- Entropy values in heuristic messages are rounded, not truncated.
- The build with `BINWEAVER_WERROR=ON` on MSVC.
- `robust.diagnostic_catalog` failed on a fresh checkout because
  `docs/DIAGNOSTICS.md` was missing.
- `binweaver-bench` validates its arguments.

## 0.7.0

First public release.
