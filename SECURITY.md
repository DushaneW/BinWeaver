# Security

BinWeaver's entire job is to parse untrusted, potentially adversarial binaries, so parser bugs are treated as security bugs by default — not just crashes.

## Reporting

Open a GitHub Security Advisory (Security tab -> Report a vulnerability) rather than a public issue if the bug is a memory-safety issue (OOB read/write, UAF, signed overflow treated as a size) reachable from parsing a file, as opposed to a plain logic bug. Include:

- The input file, or a script that generates it.
- The ASan/UBSan output if you have it (`-DBINWEAVER_SANITIZE="address;undefined"`).
- Whether it reproduces on the CLI, the library directly, or only through the GUI.

For anything else (bad output, missing diagnostic, confusing CLI flag), a normal issue is fine.

## Scope

In scope: anything reachable by pointing `binweaver-cli inspect` or the GUI at a file — the mapped-file core library, the CLI, and the GUI's file-loading path.

Out of scope: the GUI's non-file-parsing paths (Qt itself, not us), and the fuzz/bench harnesses, which are dev tooling, not something that runs on attacker-supplied input in a deployment.

## What "safe" means here

The core library maps files read-only and never executes or loads the target as code. Every parser is fuzzed continuously under `fuzz/` with libFuzzer + ASan/UBSan (see `.github/workflows/build.yml`), and the project targets zero known crashes on corpus input. That's a target, not a guarantee — if you find a counterexample, see above.
