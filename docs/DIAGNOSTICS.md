# Diagnostic codes

Every diagnostic BinWeaver emits has a stable code. Codes are the contract for scripts and CI checks; the
human-readable message may change between releases, the code will not. A code is never renamed or reused;
retired codes stay listed here (marked *retired*) and are never emitted.

The test suite (`robust.diagnostic_catalog`) enforces this file: every code used in `src/` must be in the
catalog in `src/diagnostics.cpp`, every non-retired catalogued code must be used, and every catalogued code must
appear below. Regenerate with `tools/gen_diagnostics_doc.py`; `binweaver-cli diagnostics` prints the catalog.

## Severity policy

| Severity | Meaning | Effect |
|---|---|---|
| `error` | A structure is inconsistent with the file or the format, so some metadata could not be interpreted. | `structurally_valid` becomes `false`; `binweaver-cli inspect` exits with status 1. |
| `warning` | Interpretable but unusual, suspicious, or relevant to how a loader would treat the file. | None. |
| `info` | A noteworthy fact, or a feature BinWeaver explicitly does not decode. | None. |

Codes starting with `heur.` are **heuristics**: structural traits common in packed, self-modifying or
tampered binaries, each stated with its reason. They are observations, not verdicts; legitimate software
(installers with appended archives, JIT runtimes, DRM) triggers them too. `AnalyzeOptions::heuristics = false`
disables them.

In `inspect --sarif` output each code is a SARIF rule id, so code-scanning tools can filter or suppress codes
individually.

Every diagnostic carries a file `offset` pointing at the field or structure involved, or `0` when no single
location applies. Repeated per-entry problems (for example thousands of broken symbol names) are reported 16
times per code; the rest are counted in one `diag.suppressed` entry.

## General

| Code | Severity | Meaning |
|---|---|---|
| `file.open` | error | The file could not be opened, mapped or read. |
| `format.unknown` | warning | Neither a PE ('MZ') nor an ELF signature was found. |
| `diag.suppressed` | info | Repeated diagnostics of one code were suppressed after the first 16. |

## PE / COFF

| Code | Severity | Meaning |
|---|---|---|
| `pe.dos.truncated` | error | The file is shorter than the 64-byte DOS header. |
| `pe.dos.lfanew_overlap` | warning | e_lfanew points inside the DOS header. |
| `pe.nt.out_of_range` | error | The PE signature/COFF header lies outside the file. |
| `pe.nt.signature` | error | The 'PE\0\0' signature is missing at e_lfanew. |
| `pe.coff.machine_unknown` | warning | The COFF machine type is not recognized. |
| `pe.coff.not_image` | warning | IMAGE_FILE_EXECUTABLE_IMAGE is not set. |
| `pe.optional.absent` | warning | SizeOfOptionalHeader is 0. |
| `pe.optional.out_of_range` | error | The optional header extends beyond the file. |
| `pe.optional.unsupported_magic` | info | ROM optional headers (0x107) are not supported. |
| `pe.optional.magic` | error | Unknown optional header magic. |
| `pe.optional.short` | error | The optional header is too short for its standard fields. |
| `pe.optional.alignment` | warning | SectionAlignment/FileAlignment violate the PE specification. |
| `pe.optional.headers_size` | warning | SizeOfHeaders exceeds the file size. |
| `pe.optional.image_size` | warning | SizeOfImage is not a multiple of SectionAlignment. |
| `pe.directories.count` | warning | NumberOfRvaAndSizes exceeds 16. |
| `pe.directories.truncated` | warning | The optional header is too small for the declared directories. |
| `pe.sections.count_high` | warning | More than 96 sections. |
| `pe.sections.out_of_range` | error | The section table extends beyond the file. |
| `pe.section.raw_pointer_rounded` | info | PointerToRawData is not 512-aligned; the loader rounds it down. |
| `pe.section.raw_out_of_range` | error | A section's raw data extends beyond the file. |
| `pe.section.va_misaligned` | warning | A section address is not SectionAlignment-aligned. |
| `pe.section.order` | warning | Sections are not in ascending address order. |
| `pe.section.virtual_overlap` | warning | Two sections overlap in memory. |
| `pe.entry.zero` | warning | AddressOfEntryPoint is 0 in a non-DLL image. |
| `pe.entry.not_executable` | warning | The entry point lies in a section without execute permission. |
| `pe.entry.outside_sections` | warning | The entry point is not inside any section. |
| `pe.directory.out_of_range` | error | The security directory (a file offset) extends beyond the file. |
| `pe.directory.reserved` | warning | The reserved data directory is non-zero. |
| `pe.directory.partial` | warning | A data directory has a zero address or a zero size, but not both. |
| `pe.directory.out_of_image` | error | A data directory extends beyond SizeOfImage. |
| `pe.directory.partial_backing` | warning | A data directory is only partly backed by file data. |
| `pe.directory.unmapped` | warning | A data directory RVA does not map to file data. |
| `pe.import.limit` | warning | Import parsing stopped at a safety limit. |
| `pe.import.unterminated` | error | The import descriptor table has no null terminator. |
| `pe.import.library_name` | error | An import descriptor's DLL name is unreadable. |
| `pe.import.library_unreadable` | error | An import lookup table is unreadable. |
| `pe.import.thunk_unmapped` | error | An import lookup entry is not file-backed. |
| `pe.import.name_invalid` | error | An import hint/name entry is unreadable. |
| `pe.import.ordinal_reserved` | warning | An ordinal import uses reserved bits. |
| `pe.import.thunk_reserved` | warning | A name import uses reserved high bits. |
| `pe.import.bound_without_int` | warning | A bound import has no lookup table; names may be unrecoverable. |
| `pe.delay_import.unterminated` | error | The delay-load descriptor table has no null terminator. |
| `pe.delay_import.va_format` | info | A delay-load descriptor uses the legacy VA format. |
| `pe.export.truncated` | error | The export directory is shorter than 40 bytes. |
| `pe.export.limit` | error | Export counts exceed the configured limit. |
| `pe.export.table_unmapped` | error | An export table is not file-backed. |
| `pe.export.ordinal_range` | error | An export name ordinal is out of range. |
| `pe.export.name_invalid` | error | An export name is unreadable. |
| `pe.export.forwarder_invalid` | error | An export forwarder string is unreadable. |
| `pe.certificate.misaligned` | warning | The certificate table is not 8-byte aligned. |
| `pe.certificate.limit` | warning | Certificate parsing stopped at a safety limit. |
| `pe.certificate.truncated` | error | A certificate entry header is truncated. |
| `pe.certificate.length` | error | A certificate entry length is invalid. |
| `pe.certificate.revision` | warning | Unknown WIN_CERTIFICATE revision. |
| `pe.certificate.not_verified` | info | Certificates are parsed as metadata only; signatures are not verified. |
| `pe.signature.malformed` | warning | A certificate entry is not a decodable Authenticode PKCS#7 structure. |
| `pe.signature.digest_mismatch` | warning | The image digest differs from the signed digest (modified after signing). |
| `pe.signature.unsupported_digest` | info | The Authenticode digest algorithm is not implemented. |
| `pe.exception.size` | warning | The exception directory size is not a multiple of 12 bytes. |
| `pe.exception.limit` | warning | Exception table parsing stopped at the configured limit. |
| `pe.exception.unmapped` | error | Exception table entries run past file-backed data. |
| `pe.exception.range` | warning | A RUNTIME_FUNCTION has an empty, inverted or out-of-image range. |
| `pe.exception.order` | warning | RUNTIME_FUNCTION entries are not sorted or overlap. |
| `pe.unwind.unmapped` | warning | An UNWIND_INFO structure (or its handler/chain) is not file-backed. |
| `pe.unwind.version` | warning | An UNWIND_INFO version is neither 1 nor 2. |
| `pe.string_table.block` | warning | An RT_STRING block id is outside 1..4096. |
| `pe.string_table.truncated` | warning | An RT_STRING block is shorter than its entries. |
| `pe.string_table.limit` | warning | Resource string parsing stopped at the configured limit. |
| `pe.certificate.not_at_end` | warning | Data follows the certificate table. |
| `pe.debug.size` | warning | The debug directory size is not a multiple of 28. |
| `pe.debug.data_out_of_range` | error | Debug data extends beyond the file. |
| `pe.debug.codeview_path` | warning | The CodeView PDB path is not NUL-terminated. |
| `pe.reloc.block_size` | error | A base relocation block has an invalid size. |
| `pe.tls.truncated` | error | The TLS directory is truncated. |
| `pe.tls.callbacks_unmapped` | info | TLS callbacks cannot be listed from file data. |
| `pe.resource.not_parsed` | *retired* | Retired in 0.3.0: resource trees are now decoded. |
| `pe.resource.loop` | error | A resource directory is referenced more than once (loop). |
| `pe.resource.outside_directory` | warning | A resource table lies outside the resource directory size. |
| `pe.resource.unmapped` | error | A resource directory table or entry is not file-backed. |
| `pe.resource.name_invalid` | warning | A resource name string is not file-backed. |
| `pe.resource.depth` | warning | The resource tree is deeper than 8 levels. |
| `pe.resource.limit` | warning | Resource parsing stopped at the configured limit. |
| `pe.resource.data_unmapped` | warning | Resource data is not file-backed. |
| `pe.version.malformed` | warning | The VERSION resource is malformed. |
| `pe.rich.malformed` | warning | A 'Rich' marker exists without a valid 'DanS' start. |
| `pe.rich.checksum` | warning | The Rich header checksum does not match its key. |
| `pe.clr.not_parsed` | *retired* | Retired in 0.5.0: .NET metadata is now partially decoded (see pe.clr.partial). |
| `pe.clr.partial` | info | .NET metadata decoded except IL, signatures and custom attributes. |
| `pe.clr.header` | error | The CLR header is truncated or not file-backed. |
| `pe.clr.metadata_range` | error | The metadata directory is not file-backed. |
| `pe.clr.metadata_signature` | error | The metadata root lacks the 'BSJB' signature. |
| `pe.clr.metadata_root` | error | The metadata root (version string or stream count) is truncated. |
| `pe.clr.streams` | warning | A metadata stream header is truncated or a stream lies outside the metadata. |
| `pe.clr.tables` | error | The #~ table stream is truncated. |
| `pe.clr.unknown_tables` | info | The #~ stream declares tables beyond 0x2c that are not decoded. |
| `pe.load_config.not_parsed` | *retired* | Retired in 0.3.0: load configuration fields are now decoded. |
| `pe.load_config.truncated` | warning | The load configuration is shorter than its declared Size. |
| `pe.checksum.mismatch` | info | The stored PE checksum differs from the computed one. |
| `pe.overlay` | info | Data after the last section is not mapped by the loader. |

## ELF

| Code | Severity | Meaning |
|---|---|---|
| `elf.ident.truncated` | error | The file is shorter than e_ident. |
| `elf.ident.class` | error | Unsupported ELF class or data encoding. |
| `elf.ident.version` | warning | EI_VERSION is not 1. |
| `elf.header.truncated` | error | The file is shorter than the ELF header. |
| `elf.header.machine_unknown` | info | The e_machine value is not recognized. |
| `elf.header.version` | warning | e_version is not 1. |
| `elf.header.ehsize` | warning | e_ehsize differs from the header size for this class. |
| `elf.extnum.unreadable` | error | Extended numbering is required but section header 0 is unreadable. |
| `elf.extnum.used` | info | Counts or the string table index were taken from section header 0. |
| `elf.shdr.offset_without_count` | warning | e_shoff is set but there are no section headers. |
| `elf.shdr.entsize` | error | e_shentsize is smaller than the section header size. |
| `elf.shdr.limit` | error | The section header count exceeds the configured limit. |
| `elf.shdr.out_of_range` | error | The section header table extends beyond the file. |
| `elf.shdr.first_not_null` | warning | Section header 0 is not SHT_NULL. |
| `elf.shstrndx.range` | error | e_shstrndx is not a valid section index. |
| `elf.shstrndx.out_of_range` | error | The section name string table lies outside the file. |
| `elf.shstrndx.type` | warning | The section name table is not SHT_STRTAB. |
| `elf.section.name` | warning | A section name offset is invalid or unterminated. |
| `elf.section.out_of_range` | error | A section extends beyond the file. |
| `elf.section.alignment` | warning | A section alignment is not a power of two. |
| `elf.section.link` | warning | A section's sh_link is not a valid section index. |
| `elf.section.overlap` | warning | Two file-backed sections overlap. |
| `elf.phdr.entsize` | error | e_phentsize is smaller than the program header size. |
| `elf.phdr.limit` | error | The program header count exceeds the configured limit. |
| `elf.phdr.out_of_range` | error | The program header table extends beyond the file. |
| `elf.segment.out_of_range` | error | A segment's file range extends beyond the file. |
| `elf.segment.filesz` | warning | A PT_LOAD segment has p_filesz > p_memsz. |
| `elf.segment.alignment` | warning | A PT_LOAD alignment is not a power of two. |
| `elf.segment.congruence` | warning | p_vaddr and p_offset are not congruent modulo p_align. |
| `elf.segment.order` | warning | PT_LOAD segments are not sorted by p_vaddr. |
| `elf.segment.duplicate` | warning | More than one PT_INTERP or PT_DYNAMIC segment. |
| `elf.interp.unterminated` | warning | The PT_INTERP string is not NUL-terminated. |
| `elf.entry.outside_segments` | warning | The entry point is not inside any PT_LOAD segment. |
| `elf.entry.not_executable` | warning | The entry point lies in a non-executable segment. |
| `elf.symtab.entsize` | error | A symbol table's sh_entsize is too small. |
| `elf.symtab.strtab` | warning | A symbol table's string table is missing or invalid. |
| `elf.symtab.size` | warning | A symbol table's size is not a multiple of sh_entsize. |
| `elf.symtab.limit` | warning | Symbol parsing stopped at the configured limit. |
| `elf.symbol.name` | warning | A symbol name offset is invalid or unterminated. |
| `elf.symbol.xindex` | warning | A symbol uses SHN_XINDEX without a usable SHT_SYMTAB_SHNDX entry. |
| `elf.symbol.section` | warning | A symbol refers to a section index that does not exist. |
| `elf.dynamic.limit` | warning | Dynamic entry parsing stopped at the configured limit. |
| `elf.dynamic.unterminated` | warning | The dynamic array has no DT_NULL terminator. |
| `elf.dynamic.strtab` | warning | DT_STRTAB/DT_STRSZ do not describe a file-backed range. |
| `elf.dynamic.string` | warning | A dynamic string offset is invalid. |
| `elf.dynamic.textrel` | warning | The image requires text relocations (DT_TEXTREL or DF_TEXTREL in DT_FLAGS). |
| `elf.reloc.entsize` | error | A relocation section's sh_entsize is too small. |
| `elf.reloc.symtab` | warning | A relocation section's sh_link is not a parsed symbol table. |
| `elf.reloc.symbol_range` | warning | A relocation refers to a symbol beyond the symbol table. |
| `elf.reloc.limit` | warning | Relocation parsing stopped at the configured limit. |
| `elf.version.strtab` | warning | A version definition/requirement section has no valid string table. |
| `elf.version.chain` | error | A version definition/requirement chain leaves its section. |
| `elf.version.versym_link` | warning | SHT_GNU_versym is not linked to a parsed symbol table. |
| `elf.version.count` | warning | SHT_GNU_versym and its symbol table have different entry counts. |
| `elf.version.index` | warning | A symbol refers to an undefined version index. |
| `elf.relr.not_expanded` | *retired* | Retired in 0.4.0: SHT_RELR relocations are now expanded. |
| `elf.relr.entsize` | warning | An SHT_RELR section's sh_entsize is not the word size. |
| `elf.relr.bitmap_first` | warning | An SHT_RELR bitmap entry appears before any address entry. |
| `elf.note.limit` | warning | Note parsing stopped at the configured limit. |
| `elf.note.truncated` | error | A note header or payload extends beyond its section or segment. |

## Heuristics

| Code | Severity | Meaning |
|---|---|---|
| `heur.section.writable_executable` | warning | Heuristic: a section is both writable and executable. |
| `heur.section.virtual_only_code` | info | Heuristic: an executable section has memory but no file data. |
| `heur.section.high_entropy_code` | info | Heuristic: an executable section has entropy above 7.2 bits/byte. |
| `heur.section.unusual_name` | info | Heuristic: a PE section name is empty or not printable ASCII. |
| `heur.section.packer_name` | info | Heuristic: a section name commonly produced by a packer/protector. |
| `heur.entry.writable_section` | warning | Heuristic: the entry point lies in a writable section. |
| `heur.imports.dynamic_resolution` | info | Heuristic: very few imports including GetProcAddress. |
| `heur.overlay.high_entropy` | info | Heuristic: a large overlay with entropy above 7.5 bits/byte. |
| `heur.overlay.embedded_executable` | warning | Heuristic: the overlay starts with a PE or ELF image. |
| `heur.resource.embedded_executable` | warning | Heuristic: a resource holds a PE or ELF image. |
| `heur.tls.callbacks` | info | Heuristic: TLS callbacks run code before the entry point. |
| `heur.segment.writable_executable` | warning | Heuristic: an ELF PT_LOAD segment is writable and executable. |
| `heur.stack.executable` | warning | Heuristic: PT_GNU_STACK requests an executable stack. |
| `heur.elf.relative_search_path` | warning | Heuristic: RPATH/RUNPATH has an empty or relative entry. |
| `heur.elf.audit_library` | warning | Heuristic: DT_AUDIT/DT_DEPAUDIT names an rtld-audit library to inject. |
| `heur.elf.no_section_headers` | info | Heuristic: an ELF executable has no section headers. |
