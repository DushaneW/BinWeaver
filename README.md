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

## Features

### PE / COFF
* **Headers & Layout:** DOS, COFF, and Optional headers (PE32/PE32+), section tables (including COFF long names), RVA-to-offset mapping with loader rounding, data-directory validation, checksums, and overlays.
* **Imports & Exports:** Standard and delay-load imports, `pefile`-compatible `imphash`, exports, and forwarders.
* **Resources:** Loop-safe resource trees (type/name/language), `RT_STRING` tables, `VERSIONINFO` (fixed + string tables), manifest execution levels, and `.ico` extraction.
* **Internals & Mitigations:** Load Config (`/GS` cookie, SafeSEH, CFG guard flags and table sizes), x64 `.pdata` exception tables with decoded `UNWIND_INFO` (prolog, unwind codes, frame registers, handlers, chaining), TLS callbacks, and base-relocation block counts.
* **Debug & Metadata:** Full debug directory (`CodeView`/PDB, Repro hash, POGO, VC feature counters, `Ex-DllCharacteristics` including CET shadow stack), Rich header with XOR key and checksum verification, and .NET metadata (CLR header, streams, table row counts, `Module`/`Assembly`/`AssemblyRef`/`ModuleRef`, public-key tokens).
* **Signatures:** Certificate table entries, Authenticode signer metadata, and SHA-256/SHA-1 image-digest verification.

### ELF
* **Core & Layout:** ELF32/ELF64, little and big-endian, extended numbering (`e_shnum`, `e_shstrndx`, `e_phnum` via section 0), sections, segments, and structural layout validation.
* **Symbols & Linking:** Symbol tables (including `SHN_XINDEX`), GNU symbol versioning (`verdef`, `verneed`, `versym`), dynamic entries with string resolution, `RELR` relocation expansion, and `REL`/`RELA` relocations with type names for x86, x86-64, and AArch64.
* **Notes:** `NT_GNU_BUILD_ID`, ABI tags, GNU properties, Go build info, and FDO packaging notes.

### Analysis, Diff & Tooling
* **Structural & Byte Diff:** Raw positional byte diff with changed runs alongside structural comparison (headers, sections, segments, imports, exports, versioned symbols, needed libraries, notes, resources, Rich headers, certificates) with confidence levels and explicit caveats.
* **Heuristics:** structural observations (`heur.*`), including W+X mappings, known packer section names, high-entropy code/overlays, code without file backing, writable entry points, dynamic import resolution, TLS callbacks, executable stacks, and sectionless ELF files.
* **Diagnostics:** stable diagnostic codes with severity levels for malformed or unusual structures; see [docs/DIAGNOSTICS.md](docs/DIAGNOSTICS.md).
* **Search & Extraction:** Byte-accurate header field maps, section/segment/resource/overlay dumping, chunked wildcard byte search (`??`), ASCII/UTF-16 string extraction, sliding-window entropy, SHA-256 (hardware-accelerated via x86 SHA extensions), SHA-1, MD5, and multi-threaded directory scanning to CSV.

### Out of Scope / Not Implemented
* Disassembly, decompilation, unpacking, or emulation.
* PE dialogs, menus, message tables, ROM images, ARM64 unwind data, .NET IL/signatures/custom attributes, Authenticode chain/root validation, nested signatures, and Rich product-ID name lookups.
* ELF dynamic symbol recovery without section headers, DWARF debugging info, and relocation names outside x86/x86-64/AArch64.

---

## Quick Start & Build

Requires **CMake 3.20+** and a **C++20 compiler** (GCC, Clang, or MSVC). The desktop GUI requires **Qt 6.4+** (`Widgets` and `Concurrent`).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBINWEAVER_BUILD_GUI=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
```

### CMake Options

| Option | Default | Description |
| :--- | :--- | :--- |
| `-DBINWEAVER_BUILD_GUI` | `OFF` | Build Qt 6 desktop workbench and GUI test suite |
| `-DBINWEAVER_BUILD_BENCH` | `OFF` | Build performance benchmark tool |
| `-DBINWEAVER_SANITIZE` | `""` | Enable sanitizers on GCC/Clang (e.g., `"address;undefined"`) |
| `-DBINWEAVER_FUZZ` | `OFF` | Build libFuzzer harnesses (Clang on Linux/macOS) |
| `-DBINWEAVER_WERROR` | `OFF` | Treat compiler warnings as errors |

---

## CLI Usage

```bash
# Inspection & Reporting
binweaver-cli inspect app.exe                         # Text report (exits 1 on structural errors)
binweaver-cli inspect libfoo.so --json                # JSON output (schema v2)
binweaver-cli inspect app.exe --html > report.html    # Self-contained HTML report
binweaver-cli fields app.exe                          # Dump every header field with offset and value
binweaver-cli diagnostics                             # List every diagnostic code

# Addressing & Search
binweaver-cli map app.exe 0x2104                      # Convert RVA / VA to file offset
binweaver-cli locate app.exe 0x1a00                   # Show structures enclosing a file offset
binweaver-cli find app.exe "e8 ?? ?? ?? ?? 48"        # Wildcard byte search
binweaver-cli strings app.exe --min 8 --utf16         # Extract printable ASCII/UTF-16 strings
binweaver-cli entropy app.exe --window 4096           # Sliding-window entropy calculation

# Diffing, Extraction & Batch Processing
binweaver-cli compare old.dll new.dll                 # Structural + raw positional byte diff
binweaver-cli icon app.exe app.ico                    # Extract application icon to .ico
binweaver-cli extract app.exe section:.text text.bin  # Dump section:, segment:, resource:, overlay, or range:
binweaver-cli scan C:\Windows\System32 --csv out.csv --recursive
binweaver-cli match examples/rules/example.rules C:\Windows\System32
```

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

---

## Desktop Workbench

Launch `binweaver [file] [other-file]` to inspect a single binary or open a side-by-side comparison (supports drag-and-drop).

* **Bi-Directional Synchronization:** Selecting any table row (Imports, Exports, Symbols, Relocations, Sections, Functions, etc.) highlights the exact bytes in the hex view. Moving the hex cursor updates the **Inspector** with file offset, RVA/VA, all enclosing structures, decoded integer values (little/big-endian), selection length, entropy, and SHA-256.
* **High-Performance Hex View:** Renders visible rows directly from the memory map. Supports background wildcard search (`??`) with an interactive **Find All** results table, navigation history, and instant jumps to offsets, addresses, or the entry point.
* **Entropy Dock:** Visualizes sliding-window entropy across the file with section boundary overlays; click anywhere on the graph to jump to that offset.
* **Compare Mode:** Displays structural changes with confidence ratings alongside dual synchronized hex views with highlighted byte differences.
* **Persistent Bookmarks:** Add notes to specific offsets; bookmarks are automatically indexed and restored by file SHA-256.

### Keyboard Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Ctrl+G` / `Ctrl+Shift+G` | Go to File Offset / Go to RVA or Virtual Address |
| `Ctrl+Shift+P` | Jump to Entry Point |
| `Alt+Left` / `Alt+Right` | Navigate Back / Forward in jump history |
| `Ctrl+F` / `F3` / `Shift+F3` | Search bytes or text (with `??` wildcards) / Next / Previous match (or diff run) |
| `Ctrl+D` / `Ctrl+Shift+D` | Add Bookmark with note / Remove Bookmark |
| `F2` / `Shift+F2` | Jump to Next / Previous Bookmark |
| `Ctrl+C` | Copy selected bytes as hex string |
| `Ctrl+Shift+E` | Export current table view (respecting active filter, sort, and column order) to CSV |
| `F1` | Show complete live shortcut reference |

---

## Cross-checking

The scripts in `tools/` run `binweaver-cli inspect --json` over a directory
and compare the result with an independent Python parser. Each one exits
with status 1 on any mismatch.

```bash
pip install pefile dnfile pyelftools
python tools/crosscheck_pefile.py build/binweaver-cli C:\Windows\System32
python tools/crosscheck_dnfile.py build/binweaver-cli C:\Windows\Microsoft.NETssembly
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
