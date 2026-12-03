# Using the core library

The parsers, diff, rules and report writers live in `binweaver_core`, a
static library with no dependencies outside the C++20 standard library. The
whole API is in [`include/binweaver/binweaver.hpp`](../include/binweaver/binweaver.hpp).

## Getting it into a build

Installed copy:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBINWEAVER_BUILD_TESTS=OFF
cmake --build build
cmake --install build --prefix /opt/binweaver
```

```cmake
find_package(BinWeaver 0.8 REQUIRED)
target_link_libraries(app PRIVATE BinWeaver::core)
```

[`examples/find_package`](../examples/find_package) is a complete project
built this way; pass `-DCMAKE_PREFIX_PATH=/opt/binweaver` when configuring
it.

As a subdirectory, `add_subdirectory(binweaver)` and link `BinWeaver::core`
the same way. Set `BINWEAVER_BUILD_TESTS=OFF` first if you do not want the
test targets.

## Analyzing a file

```cpp
#include <binweaver/binweaver.hpp>

std::string error;
auto image = bw::FileImage::open("app.exe", error);  // read-only memory map
if (!image) { /* error says why */ }
const bw::Analysis a = bw::analyze(*image);
```

`bw::analyze(path)` opens the file itself and reports a failure as a
`file.open` diagnostic. `FileImage::from_bytes()` wraps a buffer you already
have.

An `Analysis` is plain data: vectors of sections, segments, imports,
exports, symbols, relocations, resources and so on, plus `properties` (the
name/value list `inspect` prints) and `diagnostics`. Tables that do not
apply to the format are empty. `a.has_errors()` is true when any diagnostic
has severity `error`.

The `FileImage` must outlive anything that refers to its bytes, such as
`header_fields()`, `extract_icon()`, `match_rules()` and `diff_structure()`.
The `Analysis` itself owns all its strings and can outlive the image.

## Options

`bw::AnalyzeOptions` turns off section entropy, the PE checksum and the
`heur.*` heuristics, and holds `bw::Limits`, the caps on table sizes that
keep a hostile file from exhausting memory. Lower them for untrusted input
in a constrained process.

## Other entry points

| Function | |
|---|---|
| `address_to_offset`, `offset_to_addresses`, `locate` | Address translation and "what is at this offset" |
| `header_fields`, `field_at` | Byte-level map of the fixed headers |
| `diff_structure`, `compare` | Structural and raw byte diff of two files |
| `parse_rules`, `match_rules` | The rule language from [RULES.md](RULES.md) |
| `parse_pattern`, `find_pattern`, `find_all` | Wildcard byte search, with progress and cancellation |
| `extract_strings`, `entropy`, `entropy_windows` | |
| `sha256`, `sha1`, `md5`, `Sha256`, `Sha1` | |
| `json_report`, `text_report`, `html_report`, `sarif_report`, `markdown_report` | The CLI's report formats |
| `extract_icon`, `icon_group_count` | PE icons as `.ico` files |

## Threads

`analyze()` and the other free functions keep no global state, so separate
files can be analyzed on separate threads, as `binweaver-cli scan` does.
The one exception is `Sha256::set_hardware_enabled()`, a process-wide
switch meant for tests.

## Version

`#include <binweaver/version.hpp>` provides `bw::kVersion` and the
`BINWEAVER_VERSION_MAJOR/MINOR/PATCH` macros.
