#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
JOBS="${JOBS:-4}"
PSI_NATIVE="${PSI_NATIVE:-0}"
PSI_SEAL_COMPRESSION="${PSI_SEAL_COMPRESSION:-none}"

for tool in cmake c++; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        printf 'error: required tool not found: %s\n' "${tool}" >&2
        exit 1
    fi
done

if [[ ! "${JOBS}" =~ ^[1-9][0-9]*$ ]]; then
    printf 'error: JOBS must be a positive integer\n' >&2
    exit 1
fi

case "${PSI_SEAL_COMPRESSION}" in
    none|zstd|zlib) ;;
    *)
        printf 'error: PSI_SEAL_COMPRESSION must be none, zstd or zlib\n' >&2
        exit 1
        ;;
esac

case "${PSI_NATIVE}" in
    0|1) ;;
    *)
        printf 'error: PSI_NATIVE must be 0 or 1\n' >&2
        exit 1
        ;;
esac

required_sources=(
    "extern/SEAL/CMakeLists.txt"
    "extern/ABY/CMakeLists.txt"
    "extern/ABY/extern/ENCRYPTO_utils/CMakeLists.txt"
    "extern/ABY/extern/ENCRYPTO_utils/extern/relic/CMakeLists.txt"
    "extern/ABY/extern/OTExtension/CMakeLists.txt"
    "extern/ABY/src/abycore/ot/arithmtmasking.h"
)

for source_file in "${required_sources[@]}"; do
    if [[ ! -f "${ROOT_DIR}/${source_file}" ]]; then
        printf 'error: incomplete artifact; missing %s\n' "${source_file}" >&2
        exit 1
    fi
done

cmake -S "${ROOT_DIR}" -B "${BUILD_DIR}" \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_TESTING=ON \
    -DPSI_ENABLE_NATIVE_OPTIMIZATIONS="${PSI_NATIVE}" \
    -DPSI_SEAL_COMPRESSION="${PSI_SEAL_COMPRESSION}" \
    -DFETCHCONTENT_FULLY_DISCONNECTED=ON

cmake --build "${BUILD_DIR}" --parallel "${JOBS}" \
    --target DensePSI DensePSI+ DensePSI_sparse SparseProtocolTests CryptoHashTests ChannelFinTests \
             SparsePSI_PermuteShare PermuteShareWaksmanTests \
             PermuteShareFloodBoundsTests PermuteShareHEBoundTests PermuteShareOSNTests

printf '\nBuilt artifact binaries in %s\n' "${BUILD_DIR}"
