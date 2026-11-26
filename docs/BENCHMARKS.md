# Benchmarking

`bench/bench.cpp` (built with `-DBINWEAVER_BUILD_BENCH=ON`) times the core operations — mapping, reading,
SHA-256, entropy windows, full `analyze()` — against real files or synthetic buffers, and reports the
median of several runs:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBINWEAVER_BUILD_BENCH=ON
cmake --build build -j
./build/bench/binweaver-bench --repeat 7 --synthetic-mib 256 app.exe libfoo.so
```

- `--repeat N` (default 5): number of timed runs per operation; the result is the median, not the mean,
  so one page-cache-cold outlier doesn't skew it.
- `--synthetic-mib N`: generates (and reuses, if already present in the temp dir) an N-MiB file that's
  half zero-filled and half pseudo-random, to exercise both the fast path on repetitive data and
  high-entropy windows.
- The first run against any given file pays the OS page-cache cost; with `--repeat` below 3 you're
  measuring disk I/O, not the library.

## Reporting numbers

Throughput numbers are meaningless on their own — "MiB/s" from a benchmark run on a laptop with thermal
throttling three runs in doesn't tell anyone anything. If you're filing a performance issue or a
regression report, include:

- CPU, and whether it's a laptop under sustained load (thermal throttling skews repeat runs downward over
  time) or a fresh process.
- Storage medium for the test file (NVMe vs. a network share changes `open (read into memory)` by an
  order of magnitude; `open (memory map)` is less sensitive since pages fault in lazily).
- Compiler and `CMAKE_BUILD_TYPE` — Debug builds are not representative and shouldn't be compared against
  Release numbers from anyone else's run.
- `--repeat` value used.

There's no committed baseline here yet (the README's "~1.1s for a 256 MiB file" figure under Design notes
is one data point from one machine, not a guarantee). If you add a tracked baseline, timestamp it with
the commit it was measured against; without that it rots the moment a parser changes.
