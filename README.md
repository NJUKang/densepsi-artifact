# Scalable Unbalanced Private Set Intersection in Dense Regimes

C++ implementations of the unbalanced private set intersection (PSI)
protocols from the paper *Scalable Unbalanced Private Set Intersection in
Dense Regimes* (USENIX Security '27) by Kang Liu, Qizhi Zhang, Jiangnan Luo,
Quanwei Cai, Yu Lin, Jue Hong, Yuan Zhang, Ye Wu, and Sheng Zhong (Nanjing
University and ByteDance). The protocols are built on Microsoft SEAL (BGV) and
ABY.

| Binary | Protocol |
| --- | --- |
| `DensePSI` | Indexed lookup over a membership bitmap of a dense universe (Section 4) |
| `DensePSI+` | Packed lookup with private shifted-MSB extraction (Section 6) |
| `SparsePSI` | Cuckoo-based universe compression for large universes (Section 5) |

All binaries generate deterministic synthetic inputs, so no dataset is
needed. To reproduce the paper's measurements, see
[`bench/README.md`](bench/README.md).

## Build

**With Docker.** The image contains the verified toolchain (Ubuntu 24.04,
GCC 13, CMake 3.28), compiles everything, and runs the unit tests. See
[`docker/README.md`](docker/README.md).

```sh
docker build -f docker/Dockerfile -t psi-artifact .
docker run --rm psi-artifact
```

**Natively.** Requirements: 64-bit Linux on x86-64 (SSE4.2 and PCLMUL),
CMake ≥ 3.13, a C++20 compiler (GCC ≥ 11), OpenMP, and the development
packages for OpenSSL, GMP, Boost (≥ 1.66), and zstd. On Ubuntu 22.04 or 24.04:

```sh
sudo apt-get install --no-install-recommends \
  build-essential cmake libboost-dev libboost-system-dev libboost-thread-dev \
  libgmp-dev libssl-dev libzstd-dev python3 iproute2
./scripts/build.sh                          # about 2 minutes on 4 cores
ctest --test-dir build --output-on-failure
```

Microsoft SEAL, ABY, ENCRYPTO_utils, OTExtension, and RELIC are vendored
under `extern/` at the revisions listed in [`extern/README.md`](extern/README.md),
so the build never downloads anything. `scripts/build.sh` accepts `BUILD_DIR`,
`JOBS`, `PSI_NATIVE=1` (`-march=native`), and `PSI_SEAL_COMPRESSION`
(`none`, `zstd`, or `zlib`).

## Usage

`scripts/run.sh dense|packed|sparse|all` runs a server and a client on
loopback and checks the intersection:

```sh
$ ./scripts/run.sh all
[ok] DensePSI: intersection_count = 8/8
[ok] DensePSI+: intersection_count = 8/8
[ok] SparsePSI: intersection_count = 8/8
```

Its parameters are set with environment variables (`THREADS`, `PORT`,
`REPETITIONS`, `DENSE_*`, `SPARSE_*`); see the top of
[`scripts/run.sh`](scripts/run.sh).

To run two parties on different machines, start the same binary with the
same parameters on both, server first. `-P PORT` carries the HE traffic;
DensePSI+ (ABY) and SparsePSI (oblivious switching network) also use
`PORT+1`.

```sh
# DensePSI+
./build/DensePSI+ -j 4 -i 24 -a 13 -o 12 -s 4096 -c 32 -n 8 \
  -p 8192 -h 2 -w 4 -S -A 0.0.0.0 -P 9998          # server
./build/DensePSI+ -j 4 -i 24 -a 13 -o 12 -s 4096 -c 32 -n 8 \
  -p 8192 -h 2 -w 4 -C -A SERVER_IP -P 9998        # client

# SparsePSI with NX = 2^18 server items, NY = 2^10 client items, N = 2^64
./build/SparsePSI -j 4 -s 262144 -c 1024 -n 103 -S -A 0.0.0.0 -P 9998    # server
./build/SparsePSI -j 4 -s 262144 -c 1024 -n 103 -C -A SERVER_IP -P 9998  # client
```

DensePSI and DensePSI+ print their options on an unknown option such as
`--help`;
[`src/sparse_psi.cpp`](src/sparse_psi.cpp) documents those of
SparsePSI.

### Optional features of DensePSI and DensePSI+

| Setting | Effect |
| --- | --- |
| `PSI_CIRCUIT_PRIVACY=1` | The server floods its response with noise from a public worst-case bound. Needs a long enough modulus chain, for example `-p 16384`. |
| `-w 1` | One-hot selectors without ciphertext products. |
| `PSI_NO_SELECTOR_REUSE=1` | Recover every selector with its own product tree instead of sharing products. |
| `PSI_COEFF_MODULUS=b1,b2,...` | Set the coefficient-modulus prime sizes (`--coeff-modulus` takes precedence). |
| `-i BITS` | Identifier universe `N = 2^BITS` (default 32); `-o` must be `BITS + log2(k) - a`, where `k` is the number of hash functions set by `-h` (for example, with `-i 32 -a 13`, `-o 20` for `-h 2` and `-o 21` for `-h 4`). |

`python3 scripts/check_extensions.py --build-dir build` checks these features
and the oblivious-alignment components on loopback.

## Repository layout

| Path | Contents |
| --- | --- |
| `src/dense_psi.cpp` | DensePSI and DensePSI+ driver |
| `src/sparse_psi.cpp` | SparsePSI driver |
| `src/` | Protocol implementations shared by both drivers (`psi_common.h`, `client.h`, `server.h`, ...) |
| `src/oblivious_alignment/` | Oblivious-alignment output phase: Waksman network, oblivious switching network, flooding bounds |
| `tests/` | Unit and regression tests run by `ctest` |
| `scripts/` | Build, loopback run, benchmark, network emulation, and result scripts |
| `docker/` | Dockerfile and its documentation |
| `bench/` | Benchmark matrix and instructions for reproducing the paper |
| `docs/PROTOCOL_NOTES.md` | Implementation notes |
| `extern/` | Vendored dependencies, their versions, licenses, and local changes ([`extern/README.md`](extern/README.md)) |

## Scope

This is a research prototype. It is not hardened for production use.
