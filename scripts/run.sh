#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
THREADS="${THREADS:-4}"
BASE_PORT="${PORT:-19880}"
REPETITIONS="${REPETITIONS:-1}"
TIMEOUT_SECONDS="${TIMEOUT_SECONDS:-180}"
BIT_EXTRACTION="${BIT_EXTRACTION:-mul-msb}"

DENSE_SERVER_ELEMENTS="${DENSE_SERVER_ELEMENTS:-4096}"
DENSE_CLIENT_ELEMENTS="${DENSE_CLIENT_ELEMENTS:-32}"
DENSE_INTERSECTION="${DENSE_INTERSECTION:-8}"
DENSE_POLY_DEGREE="${DENSE_POLY_DEGREE:-8192}"
DENSE_IN_BITLEN="${DENSE_IN_BITLEN:-24}"
DENSE_ADDR_BITLEN="${DENSE_ADDR_BITLEN:-13}"
DENSE_OUT_BITLEN="${DENSE_OUT_BITLEN:-12}"

SPARSE_SERVER_ELEMENTS="${SPARSE_SERVER_ELEMENTS:-262144}"
SPARSE_CLIENT_ELEMENTS="${SPARSE_CLIENT_ELEMENTS:-32}"
SPARSE_INTERSECTION="${SPARSE_INTERSECTION:-8}"
SPARSE_POLY_DEGREE="${SPARSE_POLY_DEGREE:-16384}"
SPARSE_SOURCE_BITLEN="${SPARSE_SOURCE_BITLEN:-48}"
SPARSE_EPSILON="${SPARSE_EPSILON:-0.2}"
SPARSE_HAMMING_WEIGHT="${SPARSE_HAMMING_WEIGHT:-2}"
SPARSE_PUBLIC_SEED_FILE="${SPARSE_PUBLIC_SEED_FILE:-}"

usage() {
    printf 'Usage: %s {dense|packed|sparse|all}\n' "$0" >&2
}

for value_name in THREADS BASE_PORT REPETITIONS TIMEOUT_SECONDS \
    SPARSE_HAMMING_WEIGHT; do
    value="${!value_name}"
    if [[ ! "${value}" =~ ^[1-9][0-9]*$ ]]; then
        printf 'error: %s must be a positive integer\n' "${value_name}" >&2
        exit 1
    fi
done

if (( BASE_PORT > 65534 )); then
    printf 'error: PORT must be at most 65534\n' >&2
    exit 1
fi

case "${BIT_EXTRACTION}" in
    mul-msb|a2b-and) ;;
    *)
        printf 'error: BIT_EXTRACTION must be mul-msb or a2b-and\n' >&2
        exit 1
        ;;
esac

MODE="${1:-all}"
case "${MODE}" in
    dense|packed|sparse|all) ;;
    *)
        usage
        exit 2
        ;;
esac

RUN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/psi-artifact.XXXXXX")"
SERVER_PID=""

cleanup() {
    if [[ -n "${SERVER_PID}" ]] && kill -0 "${SERVER_PID}" 2>/dev/null; then
        kill "${SERVER_PID}" 2>/dev/null || true
        wait "${SERVER_PID}" 2>/dev/null || true
    fi
    if [[ -d "${RUN_DIR}" ]]; then
        find "${RUN_DIR}" -type f -delete
        rmdir "${RUN_DIR}" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

show_logs() {
    local label="$1"
    local server_log="$2"
    local client_log="$3"
    printf '\n---- %s server log ----\n' "${label}" >&2
    sed -n '1,240p' "${server_log}" >&2
    printf '\n---- %s client log ----\n' "${label}" >&2
    sed -n '1,240p' "${client_log}" >&2
}

run_pair() {
    local label="$1"
    local binary="$2"
    local expected="$3"
    local port="$4"
    shift 4
    local -a args=("$@")
    local safe_label="${label//[^[:alnum:]]/_}"
    local server_log="${RUN_DIR}/${safe_label}-${port}-server.log"
    local client_log="${RUN_DIR}/${safe_label}-${port}-client.log"
    local server_rc client_rc observed

    if [[ ! -x "${binary}" ]]; then
        printf 'error: binary not found: %s\n' "${binary}" >&2
        printf 'run scripts/build.sh first\n' >&2
        exit 1
    fi
    if (( port > 65534 )); then
        printf 'error: derived port %d is too large\n' "${port}" >&2
        exit 1
    fi

    printf '[run] %s on 127.0.0.1:%d\n' "${label}" "${port}"
    timeout "${TIMEOUT_SECONDS}" "${binary}" "${args[@]}" \
        -S -A 127.0.0.1 -P "${port}" >"${server_log}" 2>&1 &
    SERVER_PID=$!
    sleep 0.75

    set +e
    timeout "${TIMEOUT_SECONDS}" "${binary}" "${args[@]}" \
        -C -A 127.0.0.1 -P "${port}" >"${client_log}" 2>&1
    client_rc=$?
    if (( client_rc != 0 )); then
        kill "${SERVER_PID}" 2>/dev/null || true
    fi
    wait "${SERVER_PID}"
    server_rc=$?
    set -e
    SERVER_PID=""

    if (( server_rc != 0 || client_rc != 0 )); then
        printf 'error: %s failed (server=%d, client=%d)\n' \
            "${label}" "${server_rc}" "${client_rc}" >&2
        show_logs "${label}" "${server_log}" "${client_log}"
        return 1
    fi

    if ! grep -Fq "intersection_count = ${expected}/${expected}" \
        "${client_log}"; then
        printf 'error: %s did not report the expected intersection\n' \
            "${label}" >&2
        show_logs "${label}" "${server_log}" "${client_log}"
        return 1
    fi

    observed="$(grep -F 'intersection_count = ' "${client_log}" | tail -n 1)"
    printf '[ok] %s: %s\n' "${label}" "${observed}"
}

NEXT_PORT="${BASE_PORT}"

run_dense() {
    run_pair "DensePSI" "${BUILD_DIR}/DensePSI" \
        "${DENSE_INTERSECTION}" "${NEXT_PORT}" \
        -j "${THREADS}" -i "${DENSE_IN_BITLEN}" \
        -a "${DENSE_ADDR_BITLEN}" -o "${DENSE_OUT_BITLEN}" \
        -s "${DENSE_SERVER_ELEMENTS}" -c "${DENSE_CLIENT_ELEMENTS}" \
        -n "${DENSE_INTERSECTION}" -p "${DENSE_POLY_DEGREE}" \
        -h 2 -w 4
    NEXT_PORT=$((NEXT_PORT + 2))
}

run_packed() {
    run_pair "DensePSI+ (${BIT_EXTRACTION})" "${BUILD_DIR}/DensePSI+" \
        "${DENSE_INTERSECTION}" "${NEXT_PORT}" \
        -j "${THREADS}" -i "${DENSE_IN_BITLEN}" \
        -a "${DENSE_ADDR_BITLEN}" -o "${DENSE_OUT_BITLEN}" \
        -s "${DENSE_SERVER_ELEMENTS}" -c "${DENSE_CLIENT_ELEMENTS}" \
        -n "${DENSE_INTERSECTION}" -p "${DENSE_POLY_DEGREE}" \
        -h 2 -w 4 --bit-extraction "${BIT_EXTRACTION}"
    NEXT_PORT=$((NEXT_PORT + 2))
}

run_sparse() {
    local -a sparse_args=(
        -j "${THREADS}" -s "${SPARSE_SERVER_ELEMENTS}"
        -c "${SPARSE_CLIENT_ELEMENTS}" -n "${SPARSE_INTERSECTION}"
        -e "${SPARSE_EPSILON}" -p "${SPARSE_POLY_DEGREE}"
        -h 2 -w "${SPARSE_HAMMING_WEIGHT}"
        --source-bitlen "${SPARSE_SOURCE_BITLEN}"
    )
    if [[ -n "${SPARSE_PUBLIC_SEED_FILE}" ]]; then
        sparse_args+=(--sparse-public-seed-file
                     "${SPARSE_PUBLIC_SEED_FILE}")
    fi
    run_pair "SparsePSI" "${BUILD_DIR}/DensePSI_sparse" \
        "${SPARSE_INTERSECTION}" "${NEXT_PORT}" \
        "${sparse_args[@]}"
    NEXT_PORT=$((NEXT_PORT + 2))
}

for ((run_index = 1; run_index <= REPETITIONS; ++run_index)); do
    if (( REPETITIONS > 1 )); then
        printf '\n== repetition %d/%d ==\n' "${run_index}" "${REPETITIONS}"
    fi
    case "${MODE}" in
        dense) run_dense ;;
        packed) run_packed ;;
        sparse) run_sparse ;;
        all)
            run_dense
            run_packed
            run_sparse
            ;;
    esac
done
