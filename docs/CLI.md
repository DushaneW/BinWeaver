# binweaver-cli

```text
binweaver-cli <command> [arguments]
```

Numbers (offsets, addresses, sizes, counts) are decimal or `0x`-prefixed
hex. Options a command does not know are rejected with exit status 2.

| Exit status | Meaning |
|---|---|
| 0 | Success |
| 1 | The command failed (file unreadable, nothing found, write error), `inspect` or `info` found structural errors, or `compare --exit-code` found differences |
| 2 | Usage error: missing argument, unknown option, bad number, rule file with errors |

## Reports

### inspect

```text
binweaver-cli inspect <file> [--json | --html | --sarif | --markdown] [--no-mmap]
```

Analyzes one file and prints a report. Without an option the report is
plain text.

- `--json`: the full analysis, see [JSON.md](JSON.md).
- `--html`: one self-contained page with inline CSS and no scripts.
- `--sarif`: diagnostics as a SARIF 2.1.0 log, one result per diagnostic
  with its byte offset. Suitable for GitHub code scanning.
- `--markdown`: overview, properties, sections, imports, exports and
  diagnostics as Markdown tables.
- `--no-mmap`: read the file into memory instead of mapping it.

Exits with 1 when the file has error-level diagnostics.

### compare

```text
binweaver-cli compare <a> <b> [--json | --brief] [--all] [--exit-code]
```

Structural diff of two files plus a positional byte diff. `--all` also
lists unchanged items. `--brief` prints one line: `identical` or `differ`
with the number of changed bytes and added, removed and modified items. `--exit-code` exits with 1 when the files differ in
bytes or structure.

### scan

```text
binweaver-cli scan <path>... [--recursive] [--csv <out>] [--jsonl <out>] [--jobs <n>]
```

Analyzes every regular file under the given paths on `--jobs` threads
(default: one per CPU) and prints a summary. `--csv` writes one row per
file (the last column, `detected_format`, names non-PE/ELF formats); `--jsonl` writes one JSON object per line with the path, size,
format, architecture, file type, hashes, error and warning counts, the
diagnostic codes, the Authenticode signer and any open error.

### info

```text
binweaver-cli info <file>...
```

One line per file: format, architecture, file type, section count, size
and the number of error and warning diagnostics. Exits with 1 when any file
has errors.

### match

```text
binweaver-cli match <rules> <path>... [--recursive]
```

Runs a rule file ([RULES.md](RULES.md)) against files and directories.
Prints one line per matching rule and file. A rule file with errors exits
with 2 before anything is scanned; unreadable files exit with 1.

## Tables and fields

### list

```text
binweaver-cli list <file> <table> [--csv]
```

Prints one table with aligned columns, or CSV with `--csv`. Tables:
`sections`, `segments`, `imports`, `exports`, `symbols`, `relocations`,
`resources`, `dynamic`, `notes`, `directories`, `debug`, `diagnostics`.

### fields

```text
binweaver-cli fields <file> [--csv]
```

Every field of the fixed-layout headers (DOS, COFF, optional header, data
directories and section table for PE; ELF, program and section headers)
with its file offset and value.

### diagnostics

Prints the diagnostic code catalog: severity, code and summary, or a JSON
array of `{code, severity, summary, retired}` with `--json`. The same list
with explanations is in [DIAGNOSTICS.md](DIAGNOSTICS.md).

## Bytes

### hash

```text
binweaver-cli hash <file> [--all]
```

SHA-256 of the file. `--all` prints MD5, SHA-1 and SHA-256, and the imphash
for PE files with imports.

### entropy

```text
binweaver-cli entropy <file> [--window <bytes>]
```

Shannon entropy of the whole file in bits per byte. With `--window`, also
one line per consecutive window.

### strings

```text
binweaver-cli strings <file> [--min <n>] [--max <n>] [--ascii | --utf16] [--section <name>]
```

Printable ASCII and UTF-16LE strings of at least `--min` characters
(default 5), up to `--max` strings (`0` for no limit). `--section` searches one file-backed
section; offsets are still file offsets.

### find

```text
binweaver-cli find <file> <pattern> [--text] [--max <n>]
```

Prints the file offset of each match, up to `--max` (default 100, `0` for
no limit). The
pattern is hex bytes with `??` wildcards (`"e8 ?? ?? ?? ??"`), or a literal
ASCII string with `--text`. Exits with 1 when nothing matched.

### extract

```text
binweaver-cli extract <file> <what> <out>
```

Writes a byte range to `out`. `what` is one of `section:<name>`,
`segment:<index>`, `resource:<index>` (index as in `list resources`),
`overlay`, or `range:<offset>:<size>`.

### icon

```text
binweaver-cli icon <file> <out.ico> [--index <n>]
```

Rebuilds a `.ico` file from the n-th `RT_GROUP_ICON` of a PE file and the
`RT_ICON` images it references.

## Addresses

### map

```text
binweaver-cli map <file> <address>
```

Translates a PE RVA or an ELF virtual address to a file offset. For PE, an
address that is not a valid RVA but lies above the image base is treated as
a VA. Exits with 1 when the address is unmapped or zero-filled.

### locate

```text
binweaver-cli locate <file> <offset>
```

Lists every structure, section, segment and directory that contains a file
offset, smallest first, and the addresses the offset is mapped at.
