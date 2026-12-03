# BinWeaver

Static structure inspector for PE and ELF binaries: a C++20 core library with
no dependencies, a command-line tool, and a Qt 6 desktop workbench.

BinWeaver maps files read-only and never executes or loads them. It reports
header and table contents with their file offsets, and flags structures that
are malformed or unusual. It is meant for reverse engineering, malware triage
and toolchain work where you want the raw structure rather than disassembly
or a score.

- Every read from the file is bounds-checked with overflow-safe arithmetic
  (`include/binweaver/checked.hpp`). CI runs the test suite under ASan and
  UBSan and a five-minute libFuzzer session on every push.
- Files are memory-mapped, so the hex view and the parsers work on large
  inputs without copying them. See [docs/BENCHMARKS.md](docs/BENCHMARKS.md)
  for measured numbers.
- The parsers can be cross-checked against `pefile`, `dnfile` and
  `pyelftools` with the scripts in `tools/`.
- JSON output with a versioned schema, stable diagnostic codes and fixed exit
  codes make it usable in scripts and CI.

## What it reads

### PE / COFF

- DOS, COFF and optional headers (PE32 and PE32+), section table with COFF
  long names, RVA to file offset translation with the loader's rounding,
  data directory validation, checksum and overlay.
- Regular and delay-load imports, `pefile`-compatible imphash, exports and
  forwarders.
- Resource tree (type, name, language) with loop detection, `RT_STRING`
  tables, `VERSIONINFO`, manifest execution level, icon extraction to `.ico`.
- Load config (`/GS` cookie, SafeSEH, CFG flags and table sizes), x64
  `.pdata` with decoded `UNWIND_INFO`, TLS callbacks, base relocation blocks.
- Debug directory (CodeView/PDB, Repro hash, POGO, VC feature counters,
  extended DLL characteristics such as CET), Rich header with its XOR key and
  checksum, and .NET metadata (CLR header, streams, table row counts,
  `Module`, `Assembly`, `AssemblyRef`, `ModuleRef`, public key tokens).
- Certificate table, Authenticode signer details and image digest check
  (SHA-256 or SHA-1).

### ELF

- ELF32 and ELF64, either byte order, extended numbering through section 0,
  sections, segments and layout checks.
- Symbol tables including `SHN_XINDEX`, GNU symbol versions, dynamic section
  with resolved strings, `RELR` expansion, `REL`/`RELA` relocations with type
  names for the common architectures.
- Notes: GNU build ID, ABI tag, GNU properties, Go build info, FDO packaging.

### Analysis

- Structural diff (headers, sections, segments, imports, exports, versioned
  symbols, needed libraries, notes, resources, Rich header, certificates),
  each change marked exact or heuristic, plus a positional byte diff.
- Heuristics (`heur.*`): W+X mappings, packer section names, high-entropy
  code or overlays, code without file data, writable entry points, dynamic
  import resolution, TLS callbacks, executables embedded in overlays or
  resources, executable stacks, relative RPATH/RUNPATH entries, ELF without
  sections.
- Stable diagnostic codes, listed in [docs/DIAGNOSTICS.md](docs/DIAGNOSTICS.md).
- Header field map with offsets, extraction of sections, segments, resources
  and overlays, wildcard byte search, ASCII/UTF-16 strings, sliding-window
  entropy, SHA-256 (with x86 SHA extensions when present), SHA-1, MD5, and a
  multi-threaded directory scan to CSV.

What BinWeaver does not decode is listed in
[docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Documentation

| | |
|---|---|
| [docs/CLI.md](docs/CLI.md) | Every command and option of `binweaver-cli` |
| [docs/LIBRARY.md](docs/LIBRARY.md) | Using the core library from C++ |
| [docs/JSON.md](docs/JSON.md) | The JSON report format |
| [docs/RULES.md](docs/RULES.md) | The rule language |
| [docs/DIAGNOSTICS.md](docs/DIAGNOSTICS.md) | Diagnostic codes and severities |
| [docs/LIMITATIONS.md](docs/LIMITATIONS.md) | What is not decoded |
| [docs/BENCHMARKS.md](docs/BENCHMARKS.md) | How to measure, and one sample run |
| [CHANGELOG.md](CHANGELOG.md) | Changes per release |

## Building

Needs CMake 3.20 or newer and a C++20 compiler (GCC, Clang or MSVC). The
workbench also needs Qt 6.4 or newer with the `Widgets` and `Concurrent`
modules.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBINWEAVER_BUILD_GUI=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
```

| Option | Default | |
|---|---|---|
| `BINWEAVER_BUILD_GUI` | `OFF` | Qt workbench and its tests |
| `BINWEAVER_BUILD_TESTS` | `ON` | Test suite |
| `BINWEAVER_BUILD_BENCH` | `OFF` | `binweaver-bench` |
| `BINWEAVER_SANITIZE` | empty | GCC/Clang sanitizers, e.g. `address;undefined` |
| `BINWEAVER_FUZZ` | `OFF` | libFuzzer harness (Clang) |
| `BINWEAVER_WERROR` | `OFF` | Treat warnings as errors |

## Command line

```bash
binweaver-cli info *.dll                           # one summary line per file
binweaver-cli inspect app.exe                      # text report; exit 1 on structural errors
binweaver-cli inspect libfoo.so --json             # full analysis as JSON
binweaver-cli inspect app.exe --sarif > app.sarif  # diagnostics for code-scanning tools
binweaver-cli inspect app.exe --markdown           # summary for an issue or pull request
binweaver-cli list app.exe imports --csv           # one table
binweaver-cli map app.exe 0x2104                   # RVA or virtual address to file offset
binweaver-cli find app.exe "e8 ?? ?? ?? ?? 48"     # wildcard byte search
binweaver-cli strings app.exe --section .rdata     # strings from one section
binweaver-cli compare old.dll new.dll --exit-code  # structural and byte diff
binweaver-cli extract app.exe section:.text text.bin
binweaver-cli scan C:\Windows\System32 --recursive --jsonl out.jsonl
binweaver-cli match examples/rules/example.rules C:\Windows\System32
```

Every command and option is described in [docs/CLI.md](docs/CLI.md).

### Rules (`examples/rules/example.rules`)

`match` runs a small rule language over byte patterns, imports and analysis
properties. It is much simpler than YARA; see [docs/RULES.md](docs/RULES.md).

```text
rule process_injection_imports
  tags capability
  import $alloc = kernel32.dll!VirtualAllocEx
  import $write = kernel32.dll!WriteProcessMemory
  import $thread = kernel32.dll!CreateRemoteThread
  condition all
end
```

### Standalone Library Examples (`examples/`)
* `binweaver-hardening-check`: checks header-level mitigation flags (ASLR, DEP, high-entropy ASLR for PE; PIE, non-executable stack, RELRO for ELF) and exits non-zero when one is missing, so it can gate a CI job.
* `binweaver-deps`: lists the libraries a file imports from (PE, with import counts and delay-load marks) or its `DT_NEEDED` entries (ELF). It does not resolve them recursively.

## Desktop workbench

`binweaver [file] [other-file]` opens one file, or two files side by side in
compare mode. Files can also be dropped on the window.

- Selecting a row in any table (imports, exports, symbols, relocations,
  sections, functions, ...) selects its bytes in the hex view. Moving the hex
  cursor updates the inspector: file offset, RVA/VA, every structure that
  contains the offset, decoded integers in both byte orders, and the length,
  entropy and SHA-256 of the selection.
- The hex view draws only the visible rows straight from the mapping. Byte
  and text search with `??` wildcards runs in the background; Find All lists
  every hit.
- The entropy dock plots sliding-window entropy with section boundaries;
  click the graph to jump there.
- Compare mode lists structural changes next to two linked hex views with
  the differing bytes highlighted.
- Bookmarks with notes are stored per file, keyed by SHA-256, and come back
  when the same file is opened again.
- Rule files can be run against the open file (File > Run Rules).

| Shortcut | Action |
|---|---|
| `Ctrl+O` / `Ctrl+Shift+O` | Open / compare with another file |
| `Ctrl+G` / `Ctrl+Shift+G` | Go to file offset / to RVA or virtual address |
| `Ctrl+Shift+P` | Go to entry point |
| `Alt+Left` / `Alt+Right` | Back / forward in jump history |
| `Ctrl+F`, `F3`, `Shift+F3` | Find bytes or text, next, previous (next diff run in compare mode) |
| `Ctrl+D` / `Ctrl+Shift+D` | Add / remove bookmark |
| `F2` / `Shift+F2` | Next / previous bookmark |
| `Ctrl+C` | Copy selected bytes as hex |
| `Ctrl+Shift+S` | Save selected bytes to a file |
| `Ctrl+E` | Export report |
| `Ctrl+Shift+E` | Export the current table as CSV (with its filter, sort and column order) |
| `Ctrl+H` / `Ctrl+L` | Focus hex view / table filter |
| `Ctrl+PgUp` / `Ctrl+PgDown` | Previous / next category |
| `F1` | List all shortcuts |

## Cross-checking

The scripts in `tools/` run `binweaver-cli inspect --json` over a directory
and compare the result with an independent Python parser. Each one exits
with status 1 on any mismatch.

```bash
pip install pefile dnfile pyelftools
python tools/crosscheck_pefile.py build/binweaver-cli C:\Windows\System32
python tools/crosscheck_dnfile.py build/binweaver-cli C:\Windows\Microsoft.NET\assembly
python tools/crosscheck_pyelftools.py build/binweaver-cli /usr/lib/x86_64-linux-gnu
```

Results from the last full runs:

* `pefile`: 4,000 PE files from `System32` and `SysWOW64`, no differences in
  sections, imports, exports, imphash, Rich entries, resources, `RT_STRING`
  tables, `.pdata`, `UNWIND_INFO`, debug directories, version info and load
  config. Authenticode signer fields matched `Get-AuthenticodeSignature`, and
  the image digest matched for all 987 embedded signatures in `System32`.
* `dnfile`: 1,369 .NET Framework and GAC assemblies, no differences.
* `pyelftools`: 113 shared objects from x86-64 and AArch64 `manylinux`
  wheels, no differences in symbols (with GNU versions), relocations,
  sections and segments.

## Security

Treat every inspected file as hostile. BinWeaver never runs the code it
reads, but a parser bug is still a bug: open untrusted samples in a virtual
machine.
