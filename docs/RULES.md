# Rule language

`binweaver-cli match <rules> <file-or-dir>...` and the workbench's rule panel
run rules written in a small line-based language. It covers byte patterns,
imports and analysis properties. It has no boolean expressions, no regular
expressions and no modules; if you need those, use YARA.

A match is an observation about the file, not a verdict.

## Syntax

```text
# comment
rule NAME
  tags a b c
  scope file | section <name> | overlay
  hex      $id = 4D 5A ?? 00
  text     $id = "literal"
  wide     $id = "literal"
  import   $id = kernel32.dll!VirtualAlloc
  property $id = <key> contains|equals <text>
  section  $id = <name>
  diagnostic $id = <code> | <prefix>.*
  condition any | all | <N>
end
```

One statement per line. `#` starts a comment when it is the first character
of a line or follows whitespace and is not inside a string, so
`ws2_32.dll!#23` keeps its ordinal.

| Statement | Meaning |
|---|---|
| `rule NAME` | Starts a rule. Every rule ends with `end`. |
| `tags` | Free-form words printed with each match. Optional. |
| `scope` | Byte range searched by `hex`, `text` and `wide`. `file` (default), `section <name>` (first file-backed section with that exact name), or `overlay`. When the scope does not exist in a file, byte patterns do not match. |
| `hex` | Hex bytes, spaces optional, `??` matches any byte. |
| `text` | ASCII string. Escapes: `\\`, `\"`, `\n`, `\t`, `\xNN`. |
| `wide` | The same literal encoded as UTF-16LE (each byte followed by `00`). |
| `import` | PE import, `library!function`. The library compares case-insensitively with or without `.dll`; the function compares case-insensitively. `*` matches any function from the library, `#N` matches an import by ordinal. |
| `property` | Case-insensitive test on one of the analysis properties printed by `inspect` (for example `Subsystem`, `PDB path`, `Interpreter`, `RUNPATH`): `contains` matches a substring, `equals` the whole value. A quoted value may use the `text` escapes. |
| `section` | True when the file has a section with exactly this name. Its file offset is reported when the section has file data. |
| `diagnostic` | True when the analysis reported this diagnostic code. A trailing `.*` matches every code with that prefix, e.g. `heur.*`. Codes are listed in [DIAGNOSTICS.md](DIAGNOSTICS.md). |
| `condition` | `any` (default) needs one atom, `all` needs every atom, `N` needs at least N. |

Pattern ids start with `$` and must be unique inside a rule. A rule holds at
most 256 patterns.

## Errors

The parser reports every problem with its line number and drops the rules
that have errors. `match` exits with status 2 if the rule file has any
error, so a typo cannot silently disable a rule in CI.

## Output

One line per matching rule and file: the rule name with its tags, the path,
and each matched pattern id. Byte patterns also show the file offset of
their first match:

```text
fixture_exports_forwarder [test] tests/corpus/pe/clean-pe32plus.dll $fwd@0x8b0
```

## Example

[`examples/rules/example.rules`](../examples/rules/example.rules) has a few
rules for packers, injection-style imports and installer overlays.
