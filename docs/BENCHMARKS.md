# Benchmarks

`binweaver-bench` times the core operations on real files. Build it with
`-DBINWEAVER_BUILD_BENCH=ON`:

```bash
binweaver-bench --repeat 5 path/to/file.dll
binweaver-bench --repeat 5 --synthetic-mib 256
```

Each row is the median of `--repeat` runs. `--synthetic-mib N` writes an
N MiB file to the system temp directory (alternating zero and pseudo-random
1 MiB chunks) and reuses it on later runs; delete it when you are done.

The numbers depend on storage, page-cache state, CPU features and compiler.
Always publish them with the machine they came from, and do not compare runs
from different machines.

## Sample run

AMD Ryzen 7 250, 16 GB RAM, Windows 11, MSVC 19.44 `Release`, warm page
cache, `--repeat 3`.

256 MiB synthetic file:

| Operation | Time | Throughput |
|---|---:|---:|
| open (memory map) | 0.09 ms | |
| open (read into memory) | 166 ms | 1539 MiB/s |
| sha256 (SHA extensions) | 134 ms | 1916 MiB/s |
| sha256 (portable) | 1367 ms | 187 MiB/s |
| analyze (full) | 132 ms | 1937 MiB/s |
| strings (ASCII + UTF-16) | 247 ms | 1036 MiB/s |
| find, 8-byte pattern, no match | 31 ms | 8214 MiB/s |
| raw compare, identical inputs | 25 ms | 10248 MiB/s |

`C:\Windows\System32\kernel32.dll` (842 KiB, 1294 imports, 1698 exports):

| Operation | Time |
|---|---:|
| analyze (full) | 5.95 ms |
| analyze (no section entropy or checksum) | 4.50 ms |
| JSON report | 16.75 ms |
| structural diff, identical inputs | 5.36 ms |

For an unrecognised file `analyze` is dominated by SHA-256, so its time
tracks the hash. Without the x86 SHA extensions hashing is about ten times
slower.
