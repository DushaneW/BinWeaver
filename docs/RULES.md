# Rule language

Deliberately much simpler than YARA: no modules, no loops, no nested boolean logic. A match from this
engine is a structural/byte-level observation, not a verdict — treat it the same way you'd treat any
other `heur.*` diagnostic.

Grammar, implemented in `src/rules.cpp`:

```
rule NAME
  tags word word ...                              (optional, free-form labels)
  scope file | section <name> | overlay            (optional, default: file)
  hex      $id = 4D 5A ?? 00                        (byte pattern, ?? wildcards a nibble pair... a whole byte)
  text     $id = "literal"                          (ASCII; \\, \", \n, \t, \xNN escapes)
  wide     $id = "literal"                          (same literal, encoded UTF-16LE)
  import   $id = library.dll!FunctionName           (case-insensitive; "*" as the function matches any import from that library)
  property $id = <key> contains <text>              (substring match against a parsed property value)
  condition any | all | <N>                         (any = 1+ atoms match, all = every atom matches, N = at least N)
end
```

- A rule needs at least one pattern atom (`hex`/`text`/`wide`/`import`/`property`) and a `condition`.
- `scope section <name>` restricts byte patterns (`hex`/`text`/`wide`) to that section's raw bytes; it has
  no effect on `import`/`property` atoms, which aren't tied to a byte range.
- `#` starts a comment, but only at the start of a line or after whitespace outside a quoted string —
  `#` inside `"..."` and ordinal syntax like `kernel32.dll!#17` are left alone.
- `property` keys are whatever string the parser attached to the binary via `add_property` while
  analyzing it (section counts, `ASLR (DYNAMIC_BASE)`, `Signer`, …) — there's no fixed enum of keys.
  Run `binweaver-cli inspect <file>` and look at the "Properties" section of the text report to see what's
  available for a given file before writing a `property` atom against it.

Matching against known patterns — see `examples/rules/*.rules` for working rules (packer markers, known
process-injection import sets, self-extracting overlay signatures) and `tools/*.rules` if present.

## Running rules

```bash
binweaver-cli match rules.rules file_or_directory [--recursive]
```

Exits non-zero if any rule matched, so it composes with CI the same way `binweaver-hardening-check` does.
