#!/usr/bin/env python3
# Regenerates docs/DIAGNOSTICS.md from the catalog in src/diagnostics.cpp.
# Run from the repo root: python3 tools/gen_diagnostics_doc.py
import re

text = open('src/diagnostics.cpp', encoding='utf-8').read()
start = text.index('catalog = {') + len('catalog = {')
end = text.index('\n    };', start)
body = text[start:end]

entry_re = re.compile(
    r'\{\s*"([^"]+)"\s*,\s*([EWI])\s*,\s*"((?:[^"\\]|\\.)*)"\s*(?:,\s*(true))?\s*\}'
)
entries = []
for m in entry_re.finditer(body):
    code, sev, summary, retired = m.groups()
    summary = summary.replace(chr(92) + chr(34), chr(34)).replace(chr(92) * 2, chr(92))
    entries.append((code, sev, summary, bool(retired)))

print("parsed", len(entries), "entries")
sev_name = {'E': 'error', 'W': 'warning', 'I': 'info'}

groups = [
    ("General", lambda c: c.split('.')[0] in ('file', 'format', 'diag')),
    ("PE / COFF", lambda c: c.startswith('pe.')),
    ("Heuristics", lambda c: c.startswith('heur.')),
    ("ELF", lambda c: c.startswith('elf.')),
]

out = []
out.append("# Diagnostic codes\n")
out.append(
    "Generated from the catalog in `src/diagnostics.cpp` -- do not hand-edit the tables below without "
    "regenerating them, or `tests/test_robustness.cpp`'s `robust.diagnostic_catalog` case will drift from "
    "the source again. Codes are never renamed or reused; a retired code stays listed so the identifier "
    "stays reserved, but BinWeaver no longer emits it.\n"
)
out.append("{} codes total ({} retired).\n".format(len(entries), sum(1 for e in entries if e[3])))

for title, pred in groups:
    members = [e for e in entries if pred(e[0])]
    if not members:
        continue
    out.append("\n## {}\n".format(title))
    out.append("| Code | Severity | Meaning |")
    out.append("| :--- | :--- | :--- |")
    for code, sev, summary, retired in members:
        label = "`{}`".format(code) + (" *(retired)*" if retired else "")
        out.append("| {} | {} | {} |".format(label, sev_name[sev], summary))
    out.append("")

open('docs/DIAGNOSTICS.md', 'w', encoding='utf-8', newline='\n').write("\n".join(out).rstrip() + "\n")
print("wrote docs/DIAGNOSTICS.md")
