# Scalable Unbalanced Private Set Intersection in Dense Regimes

This is the artifact for the paper *Scalable Unbalanced Private Set
Intersection in Dense Regimes* (USENIX Security '27) by Kang Liu, Qizhi Zhang,
Jiangnan Luo, Quanwei Cai, Yu Lin, Jue Hong, Yuan Zhang, Ye Wu, and Sheng
Zhong (State Key Laboratory for Novel Software Technology, Nanjing University,
and ByteDance).

It contains the C++ implementations of the paper's three protocols, built on
Microsoft SEAL (BGV) and ABY, together with the scripts and configurations
used for the measurements in Section 7 and Appendix C.

| Binary | Protocol in the paper |
| --- | --- |
| `DensePSI` | DensePSI: indexed lookup over a dense universe (Section 4) |
| `DensePSI_sparse` | SparsePSI: Cuckoo-based compression for large universes (Section 5) |
| `DensePSI+` | DensePSI+: packed lookup with private shifted-MSB extraction (Section 6) |
| `SparsePSI_PermuteShare` | SparsePSI with the PermuteShare output phase, added during the rebuttal ([see below](#5-additions-from-the-rebuttal)) |

All inputs are synthetic identifiers that the binaries generate
deterministically, so no dataset is needed.

**Contents**

1. [Requirements](#1-requirements)
2. [Quick check (5–10 minutes)](#2-quick-check-510-minutes)
3. [Paper claims and experiments](#3-paper-claims-and-experiments)
4. [Reproducing the measurements](#4-reproducing-the-measurements)
5. [Additions from the rebuttal](#5-additions-from-the-rebuttal)
6. [Advanced usage](#6-advanced-usage)
7. [Repository layout](#7-repository-layout)
8. [Scope, license, and citation](#8-scope-license-and-citation)

## 1. Requirements

**Hardware.**

- Quick check: an x86-64 CPU with SSE4.2 and PCLMUL, 4 cores, and 8 GB of
  RAM.
- Full reproduction: the paper's numbers were measured with 32 threads on two
  Intel Xeon Gold 6326 processors with 192 GB of RAM. The rows with
  `NX = 2^30` need a server with comparable memory. Smaller rows run on
  smaller machines, with longer times.
- Two-machine LAN/WAN runs need two such hosts, or one host with the loopback
  device shaped by `tc`/`netem` (root or the `NET_ADMIN` capability).

**Software.** Choose one of the two options.

- **Docker (recommended for reviewers).** The [`Dockerfile`](Dockerfile)
  builds the exact verified toolchain, compiles everything, and runs the unit
  tests. See [`docker/README.md`](docker/README.md) for every command in this
  README in its Docker form.
- **Native.** 64-bit Linux with CMake ≥ 3.13, a C++20 compiler (GCC ≥ 11),
  OpenMP, and the development packages for OpenSSL, GMP, Boost (≥ 1.66), and
  zstd; Python 3 for the result scripts; iproute2 for network emulation. On
  Ubuntu 22.04 or 24.04:

  ```sh
  sudo apt-get update
  sudo apt-get install --no-install-recommends \
    build-essential cmake libboost-dev libboost-system-dev libboost-thread-dev \
    libgmp-dev libssl-dev libzstd-dev python3 iproute2
  ```

The artifact was verified on Ubuntu 24.04 (x86-64) with GCC 13.3 and
CMake 3.28. Microsoft SEAL, ABY, ENCRYPTO_utils, OTExtension, and RELIC are
vendored under [`extern/`](extern/) at the revisions in
[`DEPENDENCIES.lock`](DEPENDENCIES.lock). Building and running never use the
network: no `git submodule`, `curl`, or package download.

## 2. Quick check (5–10 minutes)

This builds all binaries, runs the unit tests, and runs every protocol once
between a server and a client on loopback with a small input.

With Docker:

```sh
docker build -t psi-artifact .     # builds and runs the unit tests
docker run --rm psi-artifact       # runs ./scripts/run.sh all
```

Natively:

```sh
./scripts/build.sh                          # about 2 minutes on 4 cores
ctest --test-dir build --output-on-failure  # a few seconds
./scripts/run.sh all                        # about 10 seconds
```

Expected output of `run.sh all`:

```text
[ok] DensePSI: intersection_count = 8/8
[ok] DensePSI+ (mul-msb): intersection_count = 8/8
[ok] SparsePSI: intersection_count = 8/8
```

`run.sh all` covers the three protocols of the paper. The rebuttal additions
have their own check, described [below](#5-additions-from-the-rebuttal).

## 3. Paper claims and experiments

`bench/experiments.tsv` contains one row for every DensePSI, SparsePSI, and
DensePSI+ entry of Tables 2–6 and Figure 4. A table name selects all its rows
in `scripts/bench.sh`. The per-run times below are the paper's
offline + online times on the evaluation server; `bench.sh` runs each row
three times, and DensePSI key generation and setup add to them.

| Claim (paper section) | Result | `bench.sh` selector | Paper time per run | Notes |
| --- | --- | --- | --- | --- |
| **C1** (§7.2) At `N = 2^32`, DensePSI online time stays near 40 s and communication near 7.86 MB as `NX` grows from `2^24` to `2^30`. | Table 2 | `table2` | 0.6 s (`N = 2^24`) to 40 s (`N = 2^32`) online | `NX = 2^30` row needs ~192 GB RAM |
| **C2** (§7.3) SparsePSI cost follows `NX`, not `N`: at `NX = 2^22`, `N = 2^48` and `N = 2^64` cost almost the same. | Table 3 | `table3` | 1.6 s to 400 s | |
| **C3** (§7.4) Packing cuts LAN online time from about 40 s (DensePSI) to 3.35–4.25 s (DensePSI+), with communication rising from 7.86 to 24.63 MB. | Table 4 | `table4` | 4 s to 40 s online | |
| **C4** (§7.4) The arithmetic multiplication is almost entirely hidden behind the HE lookup. | Table 6 | `table6` | 0.3 s to 8.4 s online | LAN and WAN rows |
| **C5** (§7.5) DensePSI+ has the lowest offline + online total at `N = 2^32` on LAN and WAN. | Table 5 | `table5` | 6 s to 30 s | Only the DensePSI+ rows; see [baselines](#external-baselines) |
| **C6** (App. C) `h = 4` gives the best runtime/communication trade-off. | Figure 4 | `fig4` | not reported | 21 rows; `h ≥ 5` uses `D = 16384` |

Table 1 is an asymptotic comparison and has no experiment.

**Comparing with the paper.** [`bench/paper_results.tsv`](bench/paper_results.tsv)
lists the values printed in Tables 2–6, and
`python3 scripts/compare.py RESULTS_DIR` prints measured means next to them
with their ratio. Communication does not depend on the machine and should
match closely. Times depend on the CPU, thread count, and link, so on other
hardware compare the trends that the claims state (for example, flat
DensePSI online time across `NX`) rather than the absolute numbers. Figure 4
has no printed values; plot `query_resp_MB` (communication) and `online_s`
(runtime) from `summary.csv` against `h`.

## 4. Reproducing the measurements

### 4.1 Build both variants

The DensePSI rows (Tables 2 and 4, Figure 4) report communication with SEAL's
zstd serialization compression; the DensePSI+ and SparsePSI rows were
measured without compression. Each row names the build it uses in its
`seal_compression` column, so build both once (the Docker image already
contains both):

```sh
./scripts/build.sh                                                # build/
PSI_SEAL_COMPRESSION=zstd BUILD_DIR="$PWD/build-zstd" ./scripts/build.sh
```

### 4.2 Run a table on one machine

```sh
scripts/bench.sh --list all          # show the matrix
scripts/bench.sh --dry-run table2    # print the exact commands
scripts/bench.sh table3              # run Table 3 on loopback
scripts/bench.sh t5-packed-lan-NX26-NY10    # run a single row
python3 scripts/compare.py results/<dir>    # compare with the paper
```

A selector is a table name (`table2` ... `table6`, `fig4`), a row id, or
`all`; `--network lan|wan` keeps only the rows of one profile. Each run writes
`results/<timestamp>-<role>/` with all logs, `environment.txt` (host, commit,
parameters, active `tc` queueing disciplines), `runs.csv` (every repetition),
and `summary.csv` (means), and prints the paper-facing columns: times in
seconds and communication in MB (10^6 bytes).

Overrides (environment variables): `THREADS` (default `32`), `REPETITIONS`
(`3`), `PORT` (`20000`), `TIMEOUT_SECONDS` (`7200`), `BIT_EXTRACTION`
(`mul-msb` or `a2b-and`), `INTERSECTION` (`103`), `SPARSE_EPSILON` (`0.2`),
`BUILD_DIR`, `ZSTD_BUILD_DIR` (`build-zstd`), `RESULTS_DIR`, and
`EXPERIMENTS` (another matrix file in the same format).

A repetition enters the means only if both parties exited successfully, the
intersection is correct, and all paper-facing metrics of its mode are
present. `summary.csv` counts the averaged (`repetitions`), `failed`, and
`incomplete` repetitions, and `summarize.py` lists every excluded one with
its reason.

### 4.3 LAN and WAN profiles

The paper's DensePSI+ rows use a 10 Gbps / 0.2 ms RTT LAN and a 50 Mbps /
80 ms RTT WAN. `scripts/netem.sh` applies them with `tc`/`netem` (root
required). On one host it shapes the loopback device:

```sh
sudo scripts/netem.sh apply wan        # device defaults to lo
scripts/bench.sh --network wan table5 table6
sudo scripts/netem.sh clear
```

### 4.4 Two machines

Apply the same profile to the outgoing interface on both hosts
(`sudo scripts/netem.sh apply wan eth0`), then start the same selection on
both, server first:

```sh
# Server host
scripts/bench.sh --role server --network wan table5
# Client host
scripts/bench.sh --role client --peer SERVER_IP --network wan table5
```

Both roles walk the matrix in the same order and use ports `PORT + 2i`, plus
`PORT + 2i + 1` for DensePSI+'s ABY channel. The client retries until the
server listens. Offline time and response sizes are printed by the server, so
copy the server's results directory to the client host and summarize both:

```sh
python3 scripts/summarize.py results/<client-dir> results/<server-dir>
```

### 4.5 Parameters and metric definitions

`scripts/bench.sh` fixes the parameters of Section 7.1: DensePSI and
DensePSI+ use `D = b = 8192`, `k = 2`, `h = 4`; SparsePSI uses
`D = b = 2^14`, `k = 2`, `h = 2`. The coefficient-modulus chain is the one the
binary selects for `(h, D)` unless the matrix names one.

Figure 4 sweeps `h = 2..8` at `N = 2^28, 2^30, 2^32`, `NX = 2^20`,
`NY = 2^10`. For `h ≤ 4` it uses `D = 8192` and the same default chains as the
tables (`58,36,36,48` for `h = 2`; `58,30,30,30,30,40` for `h = 3, 4`), so its
`h = 4` points use exactly the configuration of Tables 2 and 4–6. The depth
needed for `h ≥ 5` does not fit SEAL's 128-bit bound at `D = 8192`, so those
points use `D = 16384` with `58,36,36,36,36,48`.

How the columns of `summary.csv` map to the paper:

- **DensePSI** (Tables 2, 4; Figure 4): offline = server `setup_time`;
  online = server `online_time`; `comm_MB` = relinearization keys + query
  ciphertexts + response. Figure 4 plots query and response ciphertexts
  without the keys, which is `query_resp_MB`.
- **SparsePSI** (Table 3): offline = server Cuckoo-table `setup_time`;
  online = server `online_time`; `comm_MB` = `total_wire` (public seed, three
  requests and responses, framing).
- **DensePSI+** (Tables 4–6): offline = server HE preparation + MPC
  connection and Base OT; online = client `online_total_time`; `he_MB` = both
  parties' HE traffic; `mpc_MB` = both parties' ABY setup and online traffic;
  `offline_comm_MB` = the Base-OT payload. Table 6's lookup, MUL, exposed MSB,
  and total columns are `lookup_ms`, `mul_ms`, `exposed_msb_ms`, and
  `online_total_ms`.

### External baselines

The baselines in Table 2 (PEPSI) and Table 5 (APSI, Recurrent PSI, CI-CM PSI)
are separate public projects. They are not included or run by these scripts.
Section 7.5 of the paper describes how they were run.

## 5. Additions from the rebuttal

Code added during the rebuttal (November 2026) is part of the main sources and
marked with a `[Rebuttal, Nov 2026]` comment that states its purpose. All
additions are off by default or are extra correctness checks, so the commands
above keep the parameters and measurement conventions of the paper's tables.

Check them on loopback after building:

```sh
python3 scripts/check_extensions.py --build-dir build
```

`--mode dense|packed|selector|flooding|sparse|osn` runs one check; `--port`
and `--timeout` set the first port and the per-pair timeout. These checks
confirm correctness only; they do not measure flooding overhead. Measurements
with flooding or PermuteShare are later than, and must be distinguished from,
the paper's Tables 2–6, which omit response-side flooding (Section 7.1).

- **SparsePSI with PermuteShare** (`SparsePSI_PermuteShare`,
  `src/permute_share/`): a fresh oblivious switching network over a Waksman
  network with IKNP OT, additive masking of the lookup, and response flooding
  sized from public noise bounds. Usage:
  `SparsePSI_PermuteShare server|client nx_exp ny_exp port seedfile intersection`
  with `18 ≤ nx_exp ≤ 28` and `10 ≤ ny_exp ≤ 12`. `PS_REBALANCED=1` selects
  the rebalanced modulus chain used by the flooded experiments; an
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
- **SparsePSI options**: `REVIEW_BETA=2|3` sets the number of query
  executions (default 3), and degree `32768` is accepted for the debug-only
  noise audit (`AUDIT_DIR`, see `src/audit_noise.h`).

## 6. Advanced usage

### Build options

`scripts/build.sh` accepts `BUILD_DIR`, `JOBS`, `PSI_NATIVE=1` (compile with
`-march=native`; the default is portable x86-64), and `PSI_SEAL_COMPRESSION`
(`none`, `zstd`, or `zlib`, linked against the system library). The
equivalent direct commands are:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 4 \
  --target DensePSI DensePSI+ DensePSI_sparse SparsePSI_PermuteShare
cmake --build build --parallel 4 --target SparseProtocolTests CryptoHashTests ChannelFinTests \
  PermuteShareWaksmanTests PermuteShareFloodBoundsTests PermuteShareHEBoundTests PermuteShareOSNTests
ctest --test-dir build --output-on-failure
```

### Custom local runs

`scripts/run.sh dense|packed|sparse|all` starts a server and a client on
loopback, validates the intersection, and discards its temporary logs.
Common overrides: `THREADS` (default `4`), `PORT` (`19880`; DensePSI+ also uses
`PORT+1`), `REPETITIONS` (`1`), `TIMEOUT_SECONDS` (`180`), `BUILD_DIR`, and
`BIT_EXTRACTION` (`mul-msb` or `a2b-and`).

DensePSI and DensePSI+ inputs are set with `DENSE_SERVER_ELEMENTS`,
`DENSE_CLIENT_ELEMENTS`, `DENSE_INTERSECTION`, `DENSE_POLY_DEGREE`,
`DENSE_IN_BITLEN`, `DENSE_ADDR_BITLEN`, and `DENSE_OUT_BITLEN`. SparsePSI uses
`SPARSE_SERVER_ELEMENTS`, `SPARSE_CLIENT_ELEMENTS`, `SPARSE_INTERSECTION`,
`SPARSE_POLY_DEGREE`, `SPARSE_SOURCE_BITLEN`, `SPARSE_EPSILON`,
`SPARSE_HAMMING_WEIGHT` (default `2`), and `SPARSE_PUBLIC_SEED_FILE`. For
example:

```sh
THREADS=8 REPETITIONS=3 ./scripts/run.sh packed
```

### Starting the binaries by hand

Start the same binary on both machines with matching parameters, server
first. Port `P` carries HE traffic and, for DensePSI+, `P+1` carries ABY
traffic:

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

`scripts/bench.sh --dry-run SELECTOR` prints the exact flags of every paper
configuration.

SparsePSI's parameter constraints, its per-session public randomness, and how
to replay a public seed are described in
[`docs/PROTOCOL_NOTES.md`](docs/PROTOCOL_NOTES.md).

## 7. Repository layout

| Path | Contents |
| --- | --- |
| `src/` | Protocol implementation and executable driver |
| `src/permute_share/` | PermuteShare output phase for SparsePSI (OSN, Waksman network, flooding bounds) and its driver |
| `src/circuit_privacy.h` | Public-bound response flooding for DensePSI(+) |
| `tests/` | Unit and regression tests run by `ctest` |
| `extern/` | Vendored cryptographic dependencies |
| `bench/experiments.tsv` | Benchmark matrix for Tables 2–6 and Figure 4 |
| `bench/paper_results.tsv` | Values printed in Tables 2–6 |
| `scripts/build.sh` | Offline configuration and build |
| `scripts/run.sh` | Two-party correctness run on loopback |
| `scripts/bench.sh` | Benchmark runner (loopback or two machines) |
| `scripts/netem.sh` | LAN/WAN emulation with `tc`/`netem` |
| `scripts/summarize.py` | Per-run and mean result tables from benchmark logs |
| `scripts/compare.py` | Measured means next to the paper's values |
| `scripts/check_extensions.py` | Loopback checks for the rebuttal additions |
| `Dockerfile`, `docker/README.md` | Container build and usage |
| `docs/PROTOCOL_NOTES.md` | Implementation notes |
| `DEPENDENCIES.lock`, `THIRD_PARTY_NOTICES.md` | Dependency revisions and licenses |

## 8. Scope, license, and citation

This is a research prototype intended to reproduce the paper's algorithms and
measurements. It is not hardened for production deployment. The reported
arithmetic pipelines have the limitations stated in the paper, including the
scheme-dependent circuit-privacy requirement.

The license for the artifact's own code has not been decided yet. The
vendored dependencies in `extern/` keep their own licenses, listed in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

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
