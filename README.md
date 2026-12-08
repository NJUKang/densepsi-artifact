# PSI protocol artifact

This is the source artifact for the USENIX Security '27 paper *Scalable
Unbalanced Private Set Intersection in Dense Regimes*. It contains the three
prototype implementations described in the paper:

| Binary | Protocol |
| --- | --- |
| `DensePSI` | Dense-universe indexed PSI |
| `DensePSI+` | Packed DensePSI with private bit extraction |
| `DensePSI_sparse` | Sparse/compressed extension |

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
- GMP/GMPXX development headers
- Boost System and Boost Thread development headers (Boost 1.66 or newer)
- Bash and GNU coreutils (for the two helper scripts)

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
  --target DensePSI DensePSI+ DensePSI_sparse
cmake --build build --parallel 4 --target SparseProtocolTests CryptoHashTests ChannelFinTests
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
modulus degree `16384`; the binary rejects other values instead of silently
using an unvalidated modulus chain.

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

Network shaping is deliberately treated as environment configuration rather
than embedded in the artifact: configure the desired bandwidth/RTT outside the
program, then run the same commands. This avoids requiring root privileges,
pre-created network namespaces, or additional scripts for the basic artifact
check.

## Layout

- `src/`: protocol implementation and executable driver
- `extern/`: complete vendored cryptographic dependencies
- `scripts/build.sh`: offline configuration and build entry point
- `scripts/run.sh`: parameterized two-party local runner
- `DEPENDENCIES.lock`: upstream dependency revisions
- `THIRD_PARTY_NOTICES.md`: dependency and license locations

## November rebuttal source snapshot

The latest experimental implementations are preserved in [`rebuttal/`](rebuttal/README.md).
They include the DensePSI circuit-privacy experiments and the SparsePSI
PermuteShare implementation used in the November 8–9 experiments. They have
separate build targets, so the submission drivers above retain their parameter
and measurement conventions. Both sets of targets use the repaired vendored
Base-OT hashing and channel FIN handling.

The snapshot contains source code and correctness checks. Historical binaries,
private review notes, raw logs, and baseline repositories are not part of it.
See the snapshot README for build commands and the distinction between the
submission implementation and the later experimental variants.

## Archival and citation

The version of this artifact referenced in the paper's Open Science appendix
is permanently archived on Zenodo. Each GitHub release of this repository is
archived automatically and receives its own DOI; the Zenodo record lists all
versions and the citation metadata.

## Scope and security notice

This is a research prototype intended to reproduce the paper's algorithms and
measurements. It is not hardened for production deployment. The reported
arithmetic pipelines have the limitations stated in the paper, including the
scheme-dependent circuit-privacy requirement.
