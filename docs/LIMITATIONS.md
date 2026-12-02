# Limitations

BinWeaver reads file structure. It does not disassemble, decompile, unpack,
emulate or load anything. This page lists what it does not decode, so a
missing table in a report is not mistaken for an absent one.

## Authenticode

BinWeaver parses the PKCS#7 `SignedData` in each `WIN_CERTIFICATE` entry,
reports the signer and embedded certificates, and recomputes the image
digest (SHA-256 or SHA-1) to compare it with the signed one.

It does **not** verify the signature over that digest, build or validate the
certificate chain, check revocation, timestamps or catalogs, or follow nested
signatures. A `digest_status` of `match` means the file bytes are the ones
that were signed. It does not mean the signature is trustworthy. Use
`signtool verify` or `Get-AuthenticodeSignature` for that.

## PE

Not decoded:

- dialogs, menus, accelerators and message tables in resources
- ARM64 and ARM unwind data (`.pdata` ranges are validated, not decoded)
- .NET IL, signatures, custom attributes and most metadata tables beyond
  row counts, `Module`, `Assembly`, `AssemblyRef` and `ModuleRef`
- ROM images and COFF object files
- names for Rich header product ids (the raw ids and build numbers are shown)

## ELF

Not decoded:

- DWARF debugging information
- dynamic symbols in files without section headers
- relocation type names outside x86, x86-64, AArch64, ARM, RISC-V, PowerPC,
  PowerPC64, s390 and LoongArch (`kRelocationTables` in `src/elf.cpp`); those
  are shown as `type N`. For the listed ones, rare static relocations may
  also show as `type N`.

## Other formats

Only PE and ELF are parsed. Anything else is reported as `format.unknown`.
For Mach-O, Java class, WebAssembly, ZIP, PDF, gzip and `#!` scripts the
diagnostic and the `Detected format` property name the format, but nothing
inside the file is decoded. COFF object files (`.obj`) have no `MZ` header
and are reported as unknown.

## Resource limits

`bw::Limits` caps table sizes (sections, symbols, relocations, ...) so a
hostile file cannot exhaust memory. When a cap is hit the table is truncated
and a `*.limit` diagnostic says so. Per-entry diagnostics are capped at 16
per code; the rest are counted in one `diag.suppressed` entry.

## Heuristics

`heur.*` diagnostics are structural observations. Installers, JIT runtimes,
DRM and plenty of other legitimate software trigger them. They are not a
malware verdict.
