# syntax=docker/dockerfile:1
#
# Reproducible build and run environment for the PSI artifact.
#
#   docker build -f docker/Dockerfile -t psi-artifact .   # from the repository root
#   docker run --rm psi-artifact                 # ./scripts/run.sh all
#   docker run --rm -it psi-artifact bash        # interactive shell in /artifact
#
# The image matches the environment the artifact was verified on (Ubuntu 24.04,
# GCC 13, CMake 3.28). All cryptographic dependencies are vendored under
# extern/; apt is the only network access, and only during `docker build`.
# docker/Dockerfile.dockerignore limits the build context.
# See docker/README.md for benchmark and two-machine usage.

ARG UBUNTU_VERSION=24.04
FROM ubuntu:${UBUNTU_VERSION}

# libzstd-dev: the zstd SEAL build used by the DensePSI benchmark rows.
# libboost-dev: Boost.Multiprecision headers.
# python3: scripts/summarize.py and scripts/check_extensions.py.
# iproute2: tc for scripts/netem.sh.
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential \
      cmake \
      libboost-dev \
      libboost-system-dev \
      libboost-thread-dev \
      libgmp-dev \
      libssl-dev \
      libzstd-dev \
      python3 \
      iproute2 \
      procps \
      ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /artifact
COPY . /artifact

# Portable build by default; pass --build-arg PSI_NATIVE=1 for -march=native
# (the resulting image then only runs on CPUs compatible with the build host).
ARG PSI_NATIVE=0
ARG JOBS=4

# build/: no SEAL compression (run.sh, DensePSI+ and SparsePSI rows).
RUN PSI_NATIVE=${PSI_NATIVE} JOBS=${JOBS} BUILD_DIR=/artifact/build \
      ./scripts/build.sh \
 && ctest --test-dir /artifact/build --output-on-failure

# build-zstd/: SEAL zstd compression (DensePSI rows of bench/experiments.tsv).
RUN PSI_SEAL_COMPRESSION=zstd PSI_NATIVE=${PSI_NATIVE} JOBS=${JOBS} \
      BUILD_DIR=/artifact/build-zstd ./scripts/build.sh

ENV BUILD_DIR=/artifact/build \
    ZSTD_BUILD_DIR=/artifact/build-zstd
CMD ["./scripts/run.sh", "all"]
