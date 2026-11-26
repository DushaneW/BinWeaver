# Architecture

## Layering

```
binweaver_core (static lib, no Qt)
  file_image.cpp     -- read-only mmap, platform-specific (Win32 vs POSIX)
  pe.cpp / elf.cpp    -- format parsers, populate an Analysis
  authenticode.cpp    -- Authenticode metadata (called from pe.cpp)
  dotnet.cpp          -- CLR metadata (called from pe.cpp)
  heuristics.cpp       -- heur.* observations over a finished Analysis
  diagnostics.cpp       -- the stable code/severity/summary catalog
  diff.cpp               -- structural + byte diff between two Analysis results
  rules.cpp                -- the rule DSL (docs/RULES.md)
  fields.cpp, icons.cpp, hash.cpp, metrics.cpp, model.cpp, ordinal_names.cpp
  report.cpp                 -- text/JSON/HTML rendering of an Analysis

binweaver-cli  -- src/cli.cpp, links binweaver_core only
binweaver (GUI) -- src/gui/*, links binweaver_core + Qt Widgets/Concurrent
```

Everything under `binweaver_core` has zero Qt dependency and zero exceptions across its public API --
functions report failure through `Result`/optional-returning signatures, not `throw`. That's what lets
`binweaver-cli` stay dependency-free and lets the fuzz harnesses in `fuzz/` link against the core alone
without pulling in a windowing toolkit.

## The `Analysis` struct is the one data model

`analyze(FileImage)` in `analyzer.cpp` dispatches to `pe.cpp` or `elf.cpp` based on the file's magic bytes
and fills in a single `Analysis` struct (defined in `include/binweaver/binweaver.hpp`). The CLI's text/
JSON/HTML renderers (`report.cpp`), the GUI's table/hex views, `diff_structure()`, and the rule engine's
`property`/structural atoms all read from that same struct -- there's no separate "GUI model" or
"CLI-only" representation to keep in sync. If you add a field to a parser, decide whether `report.cpp`
should render it before you call the feature done; nothing currently enforces that at compile time.

## Why the GUI is a static library plus a thin executable

`binweaver_gui` (`qt_add_library(... STATIC ...)`) holds every actual widget/window class; `src/gui/
main.cpp` (the `binweaver` executable target) is just a `main()` that constructs the main window. Tests
in `tests/gui_tests.cpp` link against `binweaver_gui` directly, so they exercise the exact same compiled
code the shipped app runs, not a parallel test-only build of the widgets.

## Where to add things

- **A new parsed field or structural check**: `pe.cpp`/`elf.cpp` for the raw decode, a diagnostic code in
  `diagnostics.cpp` if it can be malformed, `docs/DIAGNOSTICS.md` is regenerated from that catalog by
  `tools/gen_diagnostics_doc.py` -- don't hand-edit it. Add the field to `report.cpp`'s renderers.
- **A new heuristic**: `heuristics.cpp`, reading only from an already-populated `Analysis` -- heuristics
  never touch the file bytes or offsets directly, they reason about what the parsers already extracted.
- **A new rule-engine atom kind**: `rules.cpp`'s parser and `match_rules()`, plus `docs/RULES.md`.
- **A new CLI subcommand**: `cli.cpp`; keep it a thin wrapper over `binweaver_core` calls, no parsing
  logic belongs in the CLI layer.
