# Limitations

BinWeaver reports static structure. It is not a disassembler, not an unpacker, and not a verdict engine.
Specifics, since "not implemented" is more useful than "limited support":

## Authenticode (`Signature` / `pe.signature.*`)

`src/authenticode.cpp` decodes the PKCS#7 `SignedData` far enough to extract the signer certificate and
the digest that was signed, and recomputes the image digest to compare against it. It does **not**:

- Verify the cryptographic signature over the signed attributes.
- Build or validate a certificate chain, or check revocation (no CRL/OCSP).
- Check timestamp countersignatures.
- Handle nested signatures (only the first `WIN_CERTIFICATE` entry per offset is decoded as Authenticode).

`digest_status == "match"` means *the file's bytes are the ones that were hashed at signing time*. It is
not a statement about whether the signature or the signer are trustworthy. Use
`Get-AuthenticodeSignature` (Windows) or `osslsigncode verify` if you need actual trust verification.

## .NET (`pe.clr.*`)

CLR header, stream headers, and `#~` table row counts are decoded. IL method bodies, signature blobs,
and custom attribute blobs are not — `pe.clr.partial` is emitted on every analyzed .NET image as a
standing reminder that this is intentionally incomplete, not a bug.

## Rich header (`pe.rich.*`)

The XOR key and checksum are verified and the raw (key, count) pairs are reported. Mapping a given pair to
"linked with MSVC 14.29, compiled with /O2" by product ID requires a lookup table this project doesn't
ship (see `pe.rich.malformed` / the Rich section of the text report for the raw values instead).

## ELF without section headers

Symbol/relocation/version info requires section headers (`SHT_DYNSYM`, `SHT_SYMTAB`, etc.). A stripped
executable with only program headers and no section headers (`heur.elf.no_section_headers`) will report
segments and dynamic entries but no symbols — this is a structural fact about the file, not something a
smarter parser could recover without the section table.

## Out of scope entirely

Disassembly, decompilation, unpacking, emulation, DWARF debug info, PE dialog/menu/message-table
resources, ROM optional headers, ARM64 exception unwind data, and relocation type names for machines
other than x86/x86-64/AArch64. None of these are "coming eventually" — they're outside what a static
structure inspector is for; see the README's "Out of Scope" section.
