# Scalable Unbalanced Private Set Intersection in Dense Regimes

This is the source artifact for the paper *Scalable Unbalanced Private Set
Intersection in Dense Regimes* (USENIX Security '27) by Kang Liu, Qizhi Zhang,
Jiangnan Luo, Quanwei Cai, Yu Lin, Jue Hong, Yuan Zhang, Ye Wu, and Sheng
Zhong (State Key Laboratory for Novel Software Technology, Nanjing University,
and ByteDance). It contains the prototype implementations described in the
paper:

| Binary | Protocol |
| --- | --- |
| `DensePSI` | Dense-universe indexed PSI |
| `DensePSI+` | Packed DensePSI with private bit extraction |
| `DensePSI_sparse` | Sparse/compressed extension |
| `SparsePSI_PermuteShare` | Sparse extension with the PermuteShare output phase (added during the rebuttal, see below) |

The package contains source code only. It intentionally excludes generated
binaries, build directories, experiment logs, result tables, private datasets,
and repository history. The executables generate deterministic synthetic sets
internally, so no dataset is required for the included correctness runs.
SparsePSI samples fresh public hashing/fingerprint seeds and private masks for
each session; its synthetic inputs remain deterministic.

## Quick start

On a configured Linux machine, build and verify all three variants with:

```sh
./scripts/build.sh
./scripts/run.sh all
```

A successful verification prints one line like the following for each binary:

```text
[ok] DensePSI: intersection_count = 8/8
```

The build and verification scripts do not invoke a package manager, Git,
`git submodule`, `curl`, `wget`, or any other network download. Microsoft SEAL,
ABY, ENCRYPTO_utils, OTExtension, and RELIC are included under `extern/`.
CMake is configured to use those copies and to stop with an error if any
required vendored source is missing.

## Environment

Required system environment:

- 64-bit Linux on an x86-64 CPU with SSE4.2 and PCLMUL support
- CMake 3.13 or newer
- a C++20 compiler (GCC 11 or newer is recommended)
- OpenMP
- OpenSSL development headers
- zstd development headers (only for the compressed DensePSI benchmark build)
- GMP/GMPXX development headers
- Boost System and Boost Thread development headers (Boost 1.66 or newer)
- Bash and GNU coreutils (for the helper scripts); Python 3 for
  `scripts/summarize.py`; iproute2 `tc` with the `sch_netem` module for
  optional network emulation

For Ubuntu 22.04/24.04, the environment can be installed once with:

```sh
sudo apt-get update
sudo apt-get install --no-install-recommends \
  build-essential cmake libboost-system-dev libboost-thread-dev \
  libgmp-dev libssl-dev
```

These are operating-system toolchain packages; no additional source package is
downloaded during artifact configuration, compilation, or execution.

The artifact was verified on Ubuntu 24.04.4 LTS (x86-64), GCC 13.3.0, and
CMake 3.28.3. Compilation uses portable defaults for the stated x86-64
environment. Set `PSI_NATIVE=1` when running `scripts/build.sh` only if
host-specific `-march=native` optimization is desired.

## Build

The supported entry point is:

```sh
./scripts/build.sh
```

Optional environment variables are `BUILD_DIR`, `JOBS`, and `PSI_NATIVE`.
For example:

```sh
BUILD_DIR="$PWD/build-release" JOBS=8 ./scripts/build.sh
```

The equivalent direct commands are:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 4 \
  --target DensePSI DensePSI+ DensePSI_sparse SparsePSI_PermuteShare
cmake --build build --parallel 4 --target SparseProtocolTests CryptoHashTests ChannelFinTests \
  PermuteShareWaksmanTests PermuteShareFloodBoundsTests PermuteShareHEBoundTests PermuteShareOSNTests
ctest --test-dir build --output-on-failure
```

No initialization command such as `git submodule update` is needed.
The tests include concurrent counter-prefixed hashing on a shared crypto
instance, as used by the two Base OT directions. The vendored implementation
uses per-call hash scratch storage to avoid cross-thread digest corruption.
The channel regression deterministically delivers a final payload and FIN
between the channel-state checks, and also checks concurrent draining. Channel
closure observes FIN before checking whether all queued payloads were consumed.

## Local correctness and benchmark runs

`scripts/run.sh` starts a server and a client on loopback, validates the
reported intersection, and discards its temporary logs. Its first argument is
one of `dense`, `packed`, `sparse`, or `all`:

```sh
./scripts/run.sh dense
./scripts/run.sh packed
./scripts/run.sh sparse
./scripts/run.sh all
```

Useful common overrides are:

- `THREADS` (default `4`)
- `PORT` (default `19880`; DensePSI+ also uses `PORT+1`)
- `REPETITIONS` (default `1`)
- `TIMEOUT_SECONDS` (default `180`)
- `BUILD_DIR` (default `build` below the artifact root)
- `BIT_EXTRACTION` (`mul-msb`, the default, or `a2b-and`)

DensePSI and DensePSI+ parameters can be changed with
`DENSE_SERVER_ELEMENTS`, `DENSE_CLIENT_ELEMENTS`, `DENSE_INTERSECTION`,
`DENSE_POLY_DEGREE`, `DENSE_IN_BITLEN`, `DENSE_ADDR_BITLEN`, and
`DENSE_OUT_BITLEN`. SparsePSI parameters use `SPARSE_SERVER_ELEMENTS`,
`SPARSE_CLIENT_ELEMENTS`, `SPARSE_INTERSECTION`, `SPARSE_POLY_DEGREE`,
`SPARSE_SOURCE_BITLEN`, `SPARSE_EPSILON`, and `SPARSE_HAMMING_WEIGHT`
(default `2`). Set `SPARSE_PUBLIC_SEED_FILE` to pass the corresponding
archive path to both local roles. SparsePSI fixes the downstream Cuckoo choice
count to `k=2` and jointly routes all candidates into three lookup executions.
Its validated HE parameter set requires Hamming weight `2` and polynomial
modulus degree `16384` (degree `32768` is also accepted, only for the
debug-only noise audit added during the rebuttal); the binary rejects other
values instead of silently using an unvalidated modulus chain.

After its local input is fixed, the SparsePSI server samples the three
affine-fingerprint coefficients, a 256-bit compression-location seed, and a
256-bit downstream master seed from the system CSPRNG. The server sends the
92-byte version-3 public-seed object on a separate setup connection. The
client closes that connection, expands the public parameters and routes its
queries, and only then opens the three timed request/response connections.
Thus public expansion is setup rather than server online wait. A
domain-separated SHA-256 digest of each `(location seed,item)`
produces all three compression locations in one call. Both roles expand the
downstream seed with domain-separated SHAKE256 and unbiased
Fisher--Yates shuffling into one permutation of `[0,B-1]` for every
`(choice,x_low)`, where `B=nbins/2`. The analysis models SHAKE256 as a public
random oracle and likewise models the location hashes as SHA-256 random-oracle
outputs. The implementation stores only the forward permutations and
releases them after server table construction or client query routing. Seed
communication is included in the public-parameter and total-wire counts, and
expansion time is included in setup and logged separately.

Runs can replay the public seed printed in both logs by passing
`--sparse-public-seed location256,downstream256,a_low,a_high,b` to both roles.
The two 256-bit fields are exactly 64 hexadecimal digits, optionally prefixed
by `0x`; the other words accept decimal or `0x` notation. For binary
archive/replay, pass `--sparse-public-seed-file PATH`: the server loads an
existing version-3 seed file, or samples and saves a fresh seed when `PATH`
does not exist; the client verifies an existing file or saves the received
seed. These overrides are intended for reproducible experiments; fresh public
parameters are the protocol default.

For example, the following repeats the packed local run three times without
creating a results directory:

```sh
THREADS=8 REPETITIONS=3 ./scripts/run.sh packed
```

For a two-machine run, start the same binary manually on both machines with
matching parameters. Start the server first. `P` carries HE traffic and, for
DensePSI+, `P+1` carries ABY traffic:

```sh
# Server
./build/DensePSI+ -j 4 -i 24 -a 13 -o 12 \
  -s 4096 -c 32 -n 8 -p 8192 -h 2 -w 4 \
  --bit-extraction mul-msb -S -A 0.0.0.0 -P 9998

# Client (replace SERVER_IP)
./build/DensePSI+ -j 4 -i 24 -a 13 -o 12 \
  -s 4096 -c 32 -n 8 -p 8192 -h 2 -w 4 \
  --bit-extraction mul-msb -C -A SERVER_IP -P 9998
```

The basic artifact check above needs no root privileges or network shaping.
To emulate the paper's LAN/WAN links, use `scripts/netem.sh` as described
below.

## Reproducing the paper's measurements

`bench/experiments.tsv` lists every DensePSI, SparsePSI, and DensePSI+
configuration reported in Section 7 (Tables 2–6) and the constant-weight
sweep of Appendix C (Figure 4), one row per table entry, with its universe
size `N`, set sizes `NX`/`NY`, constant weight `h`, and network profile.
`scripts/bench.sh` runs the selected rows with the fixed parameters of
Section 7.1 (DensePSI/DensePSI+: `D = b = 8192`, `k = 2`; SparsePSI:
`D = b = 2^14`, `k = 2`, `h = 2`), 32 threads, and three repetitions, checks
each intersection, and keeps all logs. `scripts/summarize.py` then writes
`runs.csv` (every metric and the status of every repetition) and
`summary.csv` (arithmetic means), and prints the paper-facing columns:
offline/online time in seconds and communication in MB (10^6 bytes).

Each repetition leaves a `rep<N>.<role>.status` file. A repetition enters
the means only if every status file says `ok`, the intersection is correct,
and all paper-facing metrics of its mode are present. `summary.csv` reports
`repetitions` (ok repetitions averaged), `failed` (a binary exited non-zero,
the intersection was wrong, the run never wrote a status, or, for a
two-machine run, the server or client status is missing), and
`incomplete` (for example a client-only directory without the server logs);
the excluded repetitions are listed with their reason.

The DensePSI rows (Tables 2 and 4, Figure 4) report communication with
SEAL's zstd serialization compression; the DensePSI+ and SparsePSI rows were
measured without compression. Build both variants once; each row names the
one it uses in its last column:

```sh
sudo apt-get install --no-install-recommends libzstd-dev
./scripts/build.sh                                      # build/, no compression
PSI_SEAL_COMPRESSION=zstd BUILD_DIR="$PWD/build-zstd" ./scripts/build.sh
```

`PSI_SEAL_COMPRESSION` (`none`, `zstd`, or `zlib`) links SEAL against the
system library; nothing is downloaded.

```sh
scripts/bench.sh --list all            # show the matrix
scripts/bench.sh --dry-run table2      # print the exact commands
scripts/bench.sh table3                # run Table 3 on loopback
scripts/bench.sh t5-packed-lan-NX26-NY10
```

A selector is a table name (`table2` ... `table6`, `fig4`), a row id, or
`all`. `--network lan|wan` restricts a run to the rows of one profile.
Overrides: `THREADS` (default `32`), `REPETITIONS` (default `3`), `PORT`
(default `20000`), `TIMEOUT_SECONDS` (default `7200`), `BIT_EXTRACTION`,
`INTERSECTION` (default `103`), `SPARSE_EPSILON` (default `0.2`),
`BUILD_DIR`, `ZSTD_BUILD_DIR` (default `build-zstd`), `RESULTS_DIR` (default `results/<timestamp>-<role>`), and
`EXPERIMENTS` (an alternative matrix file in the same format).

The largest rows (`NX = 2^30`) need a server with memory comparable to the
192 GB evaluation machine. Each results directory records the host, commit,
parameters, and active `tc` queueing disciplines in `environment.txt`.

### LAN and WAN profiles

`scripts/netem.sh` applies the paper's profiles with Linux `tc`/`netem`
(root required): `lan` is 10 Gbps with 0.2 ms RTT, `wan` is 50 Mbps with
80 ms RTT. On one host it shapes the loopback device:

```sh
sudo scripts/netem.sh apply wan        # dev defaults to lo
scripts/bench.sh --network wan table5 table6
sudo scripts/netem.sh clear
```

For two machines, apply the same profile to the outgoing interface on both
hosts (`sudo scripts/netem.sh apply wan eth0`), then start the same selection
on both, server first:

```sh
# Server host
scripts/bench.sh --role server --network wan table5
# Client host
scripts/bench.sh --role client --peer SERVER_IP --network wan table5
```

Both roles walk the matrix in the same order and use the same ports
(`PORT + 2i`, plus `PORT + 2i + 1` for DensePSI+'s ABY channel). The client
binary retries its connection until the server listens. Offline time and
response sizes are printed by the server, so copy the server's results
directory to the client host and summarize both:

```sh
python3 scripts/summarize.py results/<client-dir> results/<server-dir>
```

### Metric mapping

- DensePSI: offline = server `setup_time`; online = server `online_time`;
  communication = relinearization keys + query ciphertexts + response.
- SparsePSI: offline = server Cuckoo-table `setup_time`; online = server
  `online_time`; communication = `total_wire` (public seed, three requests
  and responses, framing).
- DensePSI+: offline = server HE preparation + MPC connection and Base OT;
  online = client `online_total_time`; HE communication = both parties' HE
  traffic; MPC communication = both parties' ABY setup and online traffic;
  offline communication = the Base-OT payload. Table 6's lookup, MUL,
  exposed MSB, and total columns are `he_online_time` (server),
  `mpc_mul_wall_time`, `exposed_mpc_time`, and `online_total_time` (client).

Figure 4 rows (`h = 2..8`, `N = 2^28, 2^30, 2^32`, `NX = 2^20`,
`NY = 2^10`) use the parameters of that sweep: `D = 8192` with coefficient
modulus `58,36,36,48` (`h = 2`) or `58,36,36,36,48` (`h = 3, 4`), and
`D = 16384` with `58,36,36,36,36,48` for `h >= 5`, because the depth needed
for `h > 4` does not fit SEAL's 128-bit bound at `D = 8192`. The matrix
passes these chains with `--coeff-modulus` and sets `b = D`. Figure 4 plots
the query and response ciphertexts without the relinearization keys; this is
the `query_resp_MB` column (`comm_MB` includes the keys, as in Tables 2
and 4).

External baselines in Table 2 (PEPSI) and Table 5 (APSI, Recurrent PSI,
CI-CM PSI) are separate public projects and are not run by these scripts.

## Layout

- `src/`: protocol implementation and executable driver
- `src/permute_share/`: PermuteShare output phase for SparsePSI (OSN,
  Waksman network, flooding bounds) and its driver
- `src/circuit_privacy.h`: public-bound response flooding for DensePSI(+)
- `tests/`: unit and regression tests run by `ctest`
- `extern/`: complete vendored cryptographic dependencies
- `scripts/build.sh`: offline configuration and build entry point
- `scripts/run.sh`: parameterized two-party local runner
- `bench/experiments.tsv`: benchmark matrix for Tables 2–6 and Figure 4
- `scripts/bench.sh`: benchmark runner (loopback or two machines)
- `scripts/netem.sh`: LAN/WAN network emulation with `tc`/`netem`
- `scripts/summarize.py`: per-run and mean result tables from benchmark logs
- `scripts/check_extensions.py`: loopback checks for the rebuttal additions
- `DEPENDENCIES.lock`: upstream dependency revisions
- `THIRD_PARTY_NOTICES.md`: dependency and license locations

## Additions from the rebuttal (November 2026)

Code added during the rebuttal is part of the main sources. Every such
addition is marked with a `[Rebuttal, Nov 2026]` comment that states its
purpose. All additions are off by default or are extra correctness checks, so
the commands above keep the parameters and measurement conventions of the
paper's tables. The rebuttal additions are:

- **SparsePSI with PermuteShare** (`SparsePSI_PermuteShare`,
  `src/permute_share/`): fresh oblivious switching network over a Waksman
  network with IKNP OT, additive masking of the lookup, and response flooding
  sized from public noise bounds. Usage:
  `SparsePSI_PermuteShare server|client nx_exp ny_exp port seedfile intersection`
  with `18 <= nx_exp <= 28` and `10 <= ny_exp <= 12`. Set `PS_REBALANCED=1`
  for the rebalanced modulus chain used by the flooded experiments; an
  insufficient public flooding bound is rejected before the protocol starts.
  `PS_HOST` (default loopback) names the server. The driver fixes 32 HE
  threads.
- **Circuit privacy for DensePSI and DensePSI+** (`src/circuit_privacy.h`):
  with `REBUTTAL_CP=1` the client also sends its public key and the server
  floods the response with noise derived from a public worst-case bound. The
  bound must fit the modulus chain, for example `-p 16384` for the default
  DensePSI parameters; otherwise both roles stop before the protocol starts.
- **Selector ablations** (DensePSI and DensePSI+): `-w 1` uses one-hot
  selectors without ciphertext products, and `REBUTTAL_NO_REUSE=1` recovers
  every selector with its own product tree. The server prints a
  `SELECTOR_METRICS` line. `REBUTTAL_MATCH_CHAIN=1` keeps the Table 5 chain at
  degree 8192 for all weights, and `REBUTTAL_CHAIN=b1,b2,...` sets the chain's
  prime sizes explicitly (`--coeff-modulus`, used by the benchmark scripts,
  takes precedence over both).
- **Wide identifiers**: DensePSI and DensePSI+ accept input domains of up to
  36 bits (`-i`); synthetic inputs then span the full domain, and the client
  adds a negative that shares its low 32 bits with a positive.
- **Correctness and metrics**: exact per-lane membership checks in DensePSI
  and DensePSI+ (`exact_lane_check=`), an exact per-element check in
  SparsePSI, a SEAL 128-bit security check, and an `E2E_METRICS` line for
  DensePSI.
- **SparsePSI parameter options**: `REVIEW_BETA=2|3` sets the number of query
  executions (default 3), and degree `32768` is accepted for the debug-only
  noise audit (`AUDIT_DIR`, see `src/audit_noise.h`).

To check them on loopback after building:

```sh
ctest --test-dir build --output-on-failure
python3 scripts/check_extensions.py --build-dir build
```

`--mode dense|packed|selector|flooding|sparse|osn` runs one check; `--port`
and `--timeout` set the first port and the per-pair timeout. The checks do
not measure flooding overhead or reproduce the large benchmark profiles.
Measurements with flooding or PermuteShare are later than, and must be
distinguished from, the earlier paper tables, which omit response-side
flooding.

## Scope and security notice

This is a research prototype intended to reproduce the paper's algorithms and
measurements. It is not hardened for production deployment. The reported
arithmetic pipelines have the limitations stated in the paper, including the
scheme-dependent circuit-privacy requirement.

## License

The license for the artifact's own code has not been decided yet. The
vendored dependencies in `extern/` keep their own licenses, listed in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## Citation

If you use this artifact, please cite the paper (see also
[`CITATION.cff`](CITATION.cff)):

```bibtex
@inproceedings{liu2027scalable,
  title     = {Scalable Unbalanced Private Set Intersection in Dense Regimes},
  author    = {Liu, Kang and Zhang, Qizhi and Luo, Jiangnan and Cai, Quanwei and
               Lin, Yu and Hong, Jue and Zhang, Yuan and Wu, Ye and Zhong, Sheng},
  booktitle = {36th USENIX Security Symposium (USENIX Security 27)},
  year      = {2027},
  publisher = {USENIX Association}
}
```
