# PSI protocol artifact

This is the anonymous source artifact for *Scalable Unbalanced Private Set
Intersection over Compact Identifier Universes*. It contains the three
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
```

No initialization command such as `git submodule update` is needed.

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
`SPARSE_SOURCE_BITLEN`, and `SPARSE_EPSILON`.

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

## Scope and security notice

This is a research prototype intended to reproduce the paper's algorithms and
measurements. It is not hardened for production deployment. The reported
arithmetic pipelines have the limitations stated in the paper, including the
scheme-dependent circuit-privacy requirement.
