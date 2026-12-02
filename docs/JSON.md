# JSON output

`inspect --json` and `compare --json` print one JSON object. Both carry
`schema_version` (currently `2`, `bw::kJsonSchemaVersion`). The version goes
up when a field is renamed, removed or changes meaning; new fields can be
added without a version change, so ignore keys you do not know.

All offsets, addresses and sizes are plain JSON numbers. Values above 2^53
lose precision in JavaScript and other parsers that use doubles. Strings
hold the bytes found in the file. The output is always valid UTF-8: bytes
that are not part of a well-formed UTF-8 sequence are replaced with U+FFFD,
and control characters are `\u00XX`-escaped.

## inspect

| Key | Type | |
|---|---|---|
| `schema_version` | number | |
| `binweaver_version` | string | Version of the tool that wrote the report |
| `path`, `file_size`, `sha256` | | The file |
| `format` | string | `PE`, `ELF` or `Unknown` |
| `architecture`, `bitness`, `byte_order`, `file_type` | string | `unknown` when not determined |
| `imphash` | string | PE only; empty without imports |
| `entry_point` | number | PE: RVA, ELF: virtual address |
| `image_base` | number | |
| `structurally_valid` | bool | `false` when any diagnostic has severity `error` |
| `properties` | object | Name to value, the same list `inspect` prints under Properties |
| `sections`, `segments` | array | See below |
| `structures` | array | `{name, kind, offset, size}` for headers, tables and the overlay |
| `directories` | array | PE data directories: `{index, name, address, size, file_offset, status}` |
| `imports` | array | `{library, name, ordinal, hint, delayed, thunk_rva}`; `ordinal` is `null` for imports by name |
| `exports` | array | `{name, ordinal, rva, forwarder}` |
| `symbols` | array | ELF: `{table, index, name, value, size, type, bind, visibility, section_index, version}` |
| `dynamic` | array | ELF: `{tag, tag_name, value, text}` |
| `relocations` | array | ELF: `{section, offset, type, type_name, symbol_index, symbol, addend}`; `addend` is `null` for `REL` |
| `notes` | array | ELF: `{source, owner, type, type_name, offset, size, descriptor_size, description}` |
| `resources` | array | PE: `{type, name, language, rva, size, codepage, offset}`; `offset` is `null` when not file-backed |
| `signatures` | array | PE Authenticode: digest algorithm, signed and computed digest, `digest_status`, signer fields, embedded certificate subjects |
| `functions` | array | PE x64 `.pdata` entries with decoded `UNWIND_INFO` |
| `debug_entries` | array | PE debug directory: `{type, type_name, timestamp, size, rva, pointer, detail}` |
| `resource_strings` | array | PE `RT_STRING`: `{id, language, text}` |
| `dotnet` | object or absent | CLR header, metadata version, streams, table row counts, module, assembly and references |
| `rich` | array | PE Rich header: `{product_id, build, count}` |
| `certificates` | array | PE certificate table: `{offset, length, revision, type, type_name}` |
| `diagnostics` | array | `{severity, code, message, offset}`; codes are listed in [DIAGNOSTICS.md](DIAGNOSTICS.md) |

Each section or segment:

| Key | |
|---|---|
| `id` | Stable identity used by the diff, e.g. `section:.text` or `section:.text#1` for a second `.text` |
| `index`, `name`, `kind`, `type` | `kind` is `PE section`, an `SHT_*` or a `PT_*` name |
| `offset`, `size` | File-backed bytes |
| `address`, `virtual_size` | PE: RVA, ELF: virtual address |
| `flags`, `flags_text` | Raw flags and a short rendering such as `R-X CODE` |
| `alignment`, `file_range_valid` | |
| `entropy` | Bits per byte of the file-backed bytes, or `null` |

## compare

| Key | |
|---|---|
| `schema_version`, `path_a`, `path_b` | |
| `raw` | Byte diff: `size_a`, `size_b`, `compared`, `changed`, `changed_percent`, `longest_equal`, `longest_changed`, `changed_ranges`, `ranges_truncated` |
| `summary` | Counts of `added`, `removed`, `modified`, `unchanged` changes, and `truncated` |
| `changes` | `{category, subject, kind, confidence, detail, range_a, range_b}`; ranges are `{offset, size}` or `null` |
| `caveats` | Strings explaining what could not be compared reliably |

`confidence` is `exact`, `heuristic` (matched by name or position rather
than by a stable identity) or `not-comparable`.
