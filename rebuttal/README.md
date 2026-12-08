# November 2026 rebuttal sources

This directory preserves the C++ sources used in the November 8–9 local
rebuttal experiments. `source-manifest.json` records SHA-256 hashes of the
44 original C++ source/header files. Those files were copied without changing
their protocol logic. The CMake integration and loopback runner were added
when synchronizing the sources to this repository.

The sources use the vendored dependencies in the repository root, including
the concurrent Base-OT hash and channel FIN fixes. No other checkout, archived
binary, absolute workspace path, or download is required to build them.

## Build and check

From the repository root, with the system dependencies in the root README:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_TESTING=ON -DPSI_BUILD_REBUTTAL=ON
cmake --build build --parallel 4
ctest --test-dir build --output-on-failure
python3 rebuttal/run.py --build-dir build/rebuttal
```

The runner starts independent server/client processes on loopback, checks
DensePSI and DensePSI+ intersections, checks SparsePSI intersections and
cross-party byte accounting, and checks the OSN output shares against its
permutation. Use `--mode dense`, `packed`, `sparse`, or `osn` to select one
check. `--port` sets the first local port and `--timeout` sets the per-pair
timeout in seconds. Temporary logs are printed on failure and then removed.

## Implementations

| Target | Source | Purpose |
| --- | --- | --- |
| `RebuttalDensePSI` | `dense/main.cpp`, mode 0 | Dense lookup and selector ablations |
| `RebuttalDensePSI+` | `dense/main.cpp`, mode 1 | Packed lookup and private bit extraction |
| `RebuttalSparsePSI` | `sparse/ps-main.cpp` | PermuteShare with fresh OSN/OT and response flooding |

The two dense targets accept the flags used by the submission targets.
The optional `REBUTTAL_CP=1` environment variable enables their public-bound
response flooding experiment; it requires suitable HE parameters. The loopback
dense smoke checks leave this option disabled. They do not measure flooding
overhead or reproduce the large benchmark profiles.

The sparse driver uses:

```text
RebuttalSparsePSI server|client nx_exp ny_exp port seedfile intersection
```

Its supported profiles have `18 <= nx_exp <= 28` and `10 <= ny_exp <= 12`.
Set `PS_REBALANCED=1` for the rebalanced modulus chain used by the flooded
experiments. An insufficient public flooding bound is rejected before the
protocol starts. `PS_HOST` defaults to loopback. `AUDIT_DIR` must be unset.
The driver fixes 32 HE threads; the smoke runner uses the smallest supported
profile `(18, 10)` with intersection size 103.

`sparse/reference/` contains the reference lookup implementation required by
PermuteShare. It is intentionally preserved as a snapshot alongside the
separate submission implementation in `src/`.

## Measurement scope

This snapshot is later than the November 6 manuscript update. Its flooding
and PermuteShare measurements must be distinguished from the earlier paper
tables, which omitted response-side flooding. The correctness checks are not
an independent security proof or a rerun of the LAN/WAN benchmark matrix.
Network shaping, archived benchmark results, and external baseline systems
are not included. `RebuttalOSNTests` exports synthetic test shares only into
the runner's temporary directory to check the permutation relation; the
SparsePSI executable does not export plaintext shares or keys.
