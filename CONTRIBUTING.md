# Contributing

## Building

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DBINWEAVER_WERROR=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Build with `-DBINWEAVER_WERROR=ON` locally — CI treats new warnings as failures on the core library and CLI.

## Before opening a PR

- If you touched a parser (`src/pe.cpp`, `src/elf.cpp`, `src/dotnet.cpp`, `src/authenticode.cpp`), add a test in the matching `tests/test_*.cpp` file. Parsers in this project exist specifically to survive hostile input, so a feature without a malformed-input test isn't done.
- If you can run Clang locally, build with `-DBINWEAVER_SANITIZE="address;undefined"` and run the test suite before pushing. CI runs this too, but catching it locally is faster.
- Run `tools/crosscheck_pefile.py` / `tools/crosscheck_dnfile.py` / `tools/crosscheck_pyelftools.py` against whatever corpus you have if you changed PE, .NET, or ELF parsing respectively. These aren't automated in CI (no portable corpus), so it's on the author to check before merge.
- Keep diagnostic codes (`src/diagnostics.cpp`) additive. Existing codes are part of the JSON output's stable contract — don't renumber or repurpose one, add a new one.

## Code style

Match what's already in the file you're editing rather than introducing a new style. The broad strokes: no exceptions across the public API boundary (functions return `Result`/status types), bounds-checked reads only, `camelCase` for Qt-facing GUI code and `snake_case` elsewhere. `.clang-format` in the repo root defines the formatting; run `clang-format -i` on changed files before committing.

## Reporting a parser bug

A single file that reproduces the issue is worth more than a description. If it's a crash, attach the ASan/UBSan output. If it's a divergence from `pefile`/`dnfile`/`pyelftools`, say which field and what the reference tool reported.
