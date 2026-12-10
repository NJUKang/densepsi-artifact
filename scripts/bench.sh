#!/usr/bin/env bash
# Run the paper's benchmark matrix (bench/experiments.tsv) and keep the logs.
#
#   scripts/bench.sh [options] SELECTOR...
#
# SELECTOR is a table name from the second column (table2 ... table7, fig4,
# ny, ablation, intersection, wide, flood), an experiment id from the first
# column, or "all". The last column of the matrix (env) can set INTERSECTION
# for one row and the switches PSI_NO_SELECTOR_REUSE and PSI_CIRCUIT_PRIVACY.
# Each selected experiment runs REPETITIONS times (default 3, as in the paper).
# Logs are written below RESULTS_DIR and summarized by scripts/summarize.py.
#
# Options:
#   --role local|server|client   local (default) runs both parties on loopback;
#                                server/client run one party for a two-machine
#                                run (start the same command on both hosts).
#   --peer ADDR                  server address for --role client.
#   --bind ADDR                  listen address for --role server (default 0.0.0.0).
#   --network lan|wan|any        only run rows whose network column matches
#                                (default any). The script does not shape the
#                                link itself; see scripts/netem.sh.
#   --dry-run                    print the commands without running them.
#   --list                       print the selected experiments and exit.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
# Build with PSI_SEAL_COMPRESSION=zstd, used for rows whose last column is zstd.
ZSTD_BUILD_DIR="${ZSTD_BUILD_DIR:-${ROOT_DIR}/build-zstd}"
EXPERIMENTS="${EXPERIMENTS:-${ROOT_DIR}/bench/experiments.tsv}"
THREADS="${THREADS:-32}"
REPETITIONS="${REPETITIONS:-3}"
BASE_PORT="${PORT:-20000}"
TIMEOUT_SECONDS="${TIMEOUT_SECONDS:-7200}"
BIT_EXTRACTION="${BIT_EXTRACTION:-mul-msb}"
INTERSECTION="${INTERSECTION:-103}"

# Fixed parameters from Section 7.1 of the paper. The polynomial degree D
# (and b = D bins), the coefficient-modulus chain, and the DensePSI(+) hash
# function count k come from the matrix.
SPARSE_NHASHFUNS=2       # k = 2
SPARSE_EPSILON="${SPARSE_EPSILON:-0.2}"

ROLE=local
PEER=""
BIND_ADDR=0.0.0.0
NETWORK=any
DRY_RUN=0
LIST_ONLY=0
SELECTORS=()

usage() {
    sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//' >&2
}

while (( $# > 0 )); do
    case "$1" in
        --role) ROLE="$2"; shift 2 ;;
        --peer) PEER="$2"; shift 2 ;;
        --bind) BIND_ADDR="$2"; shift 2 ;;
        --network) NETWORK="$2"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        --list) LIST_ONLY=1; shift ;;
        -h|--help) usage; exit 0 ;;
        -*) printf 'error: unknown option %s\n' "$1" >&2; usage; exit 2 ;;
        *) SELECTORS+=("$1"); shift ;;
    esac
done

if (( ${#SELECTORS[@]} == 0 )); then
    usage
    exit 2
fi
case "${ROLE}" in
    local|server) ;;
    client)
        if [[ -z "${PEER}" ]]; then
            printf 'error: --role client needs --peer ADDR\n' >&2
            exit 2
        fi
        ;;
    *) printf 'error: --role must be local, server or client\n' >&2; exit 2 ;;
esac
case "${NETWORK}" in
    lan|wan|any) ;;
    *) printf 'error: --network must be lan, wan or any\n' >&2; exit 2 ;;
esac
for value_name in THREADS REPETITIONS BASE_PORT TIMEOUT_SECONDS INTERSECTION; do
    if [[ ! "${!value_name}" =~ ^[1-9][0-9]*$ ]]; then
        printf 'error: %s must be a positive integer\n' "${value_name}" >&2
        exit 1
    fi
done

selected() {
    local id="$1" table="$2" sel
    for sel in "${SELECTORS[@]}"; do
        if [[ "${sel}" == all || "${sel}" == "${id}" || "${sel}" == "${table}" ]]; then
            return 0
        fi
    done
    return 1
}

ROWS=()
while IFS=$'\t' read -r id table mode net logn lognx logny weight compression degree chain k env; do
    [[ -z "${id}" || "${id}" == \#* ]] && continue
    selected "${id}" "${table}" || continue
    if [[ "${NETWORK}" != any && "${net}" != "${NETWORK}" ]]; then
        continue
    fi
    ROWS+=("${id}"$'\t'"${table}"$'\t'"${mode}"$'\t'"${net}"$'\t'"${logn}"$'\t'"${lognx}"$'\t'"${logny}"$'\t'"${weight}"$'\t'"${compression:-none}"$'\t'"${degree:-default}"$'\t'"${chain:-default}"$'\t'"${k:-2}"$'\t'"${env:--}")
done < "${EXPERIMENTS}"

if (( ${#ROWS[@]} == 0 )); then
    printf 'error: no experiment in %s matches the selection\n' "${EXPERIMENTS}" >&2
    exit 1
fi

if (( LIST_ONLY )); then
    printf 'id\ttable\tmode\tnetwork\tlog2_N\tlog2_NX\tlog2_NY\th\tseal_compression\tpoly_degree\tcoeff_modulus\tk\tenv\n'
    printf '%s\n' "${ROWS[@]}"
    exit 0
fi

RESULTS_DIR="${RESULTS_DIR:-${ROOT_DIR}/results/$(date +%Y%m%d-%H%M%S)-${ROLE}}"
if (( ! DRY_RUN )); then
    mkdir -p "${RESULTS_DIR}"
    {
        printf 'date=%s\n' "$(date -Is)"
        printf 'host=%s\n' "$(uname -nrm)"
        printf 'role=%s\npeer=%s\nnetwork_filter=%s\n' "${ROLE}" "${PEER}" "${NETWORK}"
        printf 'threads=%s\nrepetitions=%s\nbit_extraction=%s\n' \
            "${THREADS}" "${REPETITIONS}" "${BIT_EXTRACTION}"
        printf 'intersection=%s\nsparse_epsilon=%s\n' "${INTERSECTION}" "${SPARSE_EPSILON}"
        if command -v git >/dev/null 2>&1 && git -C "${ROOT_DIR}" rev-parse HEAD >/dev/null 2>&1; then
            printf 'commit=%s\n' "$(git -C "${ROOT_DIR}" rev-parse HEAD)"
        fi
        if command -v tc >/dev/null 2>&1; then
            printf 'qdisc:\n'
            tc qdisc show 2>/dev/null | sed 's/^/  /' || true
        fi
    } > "${RESULTS_DIR}/environment.txt"
fi

SERVER_PID=""
cleanup() {
    if [[ -n "${SERVER_PID}" ]] && kill -0 "${SERVER_PID}" 2>/dev/null; then
        kill "${SERVER_PID}" 2>/dev/null || true
        wait "${SERVER_PID}" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

# Parses the env column ("-" or KEY=VALUE pairs separated by ";") into
# ROW_INTERSECTION and ROW_ENV, the variables passed to both parties.
parse_env() {
    local spec="$1" pair key value
    ROW_INTERSECTION="${INTERSECTION}"
    ROW_ENV=()
    [[ "${spec}" == - || -z "${spec}" ]] && return 0
    IFS=';' read -r -a pairs <<< "${spec}"
    for pair in "${pairs[@]}"; do
        key="${pair%%=*}"
        value="${pair#*=}"
        case "${key}" in
            INTERSECTION)
                if [[ ! "${value}" =~ ^[0-9]+$ ]]; then
                    printf 'error: INTERSECTION must be a non-negative integer\n' >&2
                    exit 1
                fi
                ROW_INTERSECTION="${value}" ;;
            PSI_NO_SELECTOR_REUSE|PSI_CIRCUIT_PRIVACY) ROW_ENV+=("${key}=${value}") ;;
            *) printf 'error: unsupported env entry %s\n' "${pair}" >&2; exit 1 ;;
        esac
    done
}

# Builds the party-independent argument list for one experiment into ARGS.
build_args() {
    local mode="$1" logn="$2" lognx="$3" logny="$4" weight="$5" compression="$6"
    local degree="$7" chain="$8" k="$9"
    local nx=$((1 << lognx)) ny=$((1 << logny))
    if [[ "${degree}" == default ]]; then
        if [[ "${mode}" == sparse ]]; then degree=16384; else degree=8192; fi
    fi
    if [[ ! "${degree}" =~ ^(4096|8192|16384|32768)$ ]]; then
        printf 'error: unsupported poly_degree %s\n' "${degree}" >&2
        exit 1
    fi
    local -a chain_args=()
    if [[ "${chain}" != default ]]; then
        chain_args=(--coeff-modulus "${chain}")
    fi
    local bin_dir
    case "${compression}" in
        none) bin_dir="${BUILD_DIR}" ;;
        zstd) bin_dir="${ZSTD_BUILD_DIR}" ;;
        *) printf 'error: unknown seal_compression %s\n' "${compression}" >&2; exit 1 ;;
    esac
    case "${mode}" in
        dense|packed)
            if (( logn > 36 )); then
                printf 'error: dense modes support log2_N <= 36\n' >&2
                exit 1
            fi
            # b = D bins; inbitlen = addrbitlen + outbitlen - log2(k)
            local addrbitlen logk
            addrbitlen="$(awk -v d="${degree}" 'BEGIN { printf "%d", log(d) / log(2) + 0.5 }')"
            case "${k}" in
                2) logk=1 ;;
                4) logk=2 ;;
                *) printf 'error: unsupported k %s\n' "${k}" >&2; exit 1 ;;
            esac
            local outbitlen=$((logn - addrbitlen + logk))
            BINARY="${bin_dir}/DensePSI"
            ARGS=(-j "${THREADS}" -i "${logn}" -a "${addrbitlen}"
                  -o "${outbitlen}" -s "${nx}" -c "${ny}" -n "${ROW_INTERSECTION}"
                  -p "${degree}" -h "${k}" -w "${weight}"
                  "${chain_args[@]}")
            if [[ "${mode}" == packed ]]; then
                BINARY="${bin_dir}/DensePSI+"
                ARGS+=(--bit-extraction "${BIT_EXTRACTION}")
            fi
            ;;
        sparse)
            BINARY="${bin_dir}/SparsePSI"
            ARGS=(-j "${THREADS}" -s "${nx}" -c "${ny}" -n "${ROW_INTERSECTION}"
                  -e "${SPARSE_EPSILON}" -p "${degree}"
                  -h "${SPARSE_NHASHFUNS}" -w "${weight}"
                  --source-bitlen "${logn}")
            ;;
        *)
            printf 'error: unknown mode %s\n' "${mode}" >&2
            exit 1
            ;;
    esac
}

run_one() {
    local id="$1" rep="$2" port="$3"
    local dir="${RESULTS_DIR}/${id}"
    local server_log="${dir}/rep${rep}-server.log"
    local client_log="${dir}/rep${rep}-client.log"
    local -a server_cmd=(timeout "${TIMEOUT_SECONDS}" env "${ROW_ENV[@]}" "${BINARY}" "${ARGS[@]}"
                         -S -A "${BIND_ADDR}" -P "${port}")
    local -a client_cmd=(timeout "${TIMEOUT_SECONDS}" env "${ROW_ENV[@]}" "${BINARY}" "${ARGS[@]}"
                         -C -A "${PEER:-127.0.0.1}" -P "${port}")
    if [[ "${ROLE}" == local ]]; then
        server_cmd=(timeout "${TIMEOUT_SECONDS}" env "${ROW_ENV[@]}" "${BINARY}" "${ARGS[@]}"
                    -S -A 127.0.0.1 -P "${port}")
    fi

    if (( DRY_RUN )); then
        [[ "${ROLE}" != client ]] && printf '%q ' "${server_cmd[@]}" && printf '\n'
        [[ "${ROLE}" != server ]] && printf '%q ' "${client_cmd[@]}" && printf '\n'
        return 0
    fi

    mkdir -p "${dir}"
    local server_rc=0 client_rc=0
    case "${ROLE}" in
        local)
            "${server_cmd[@]}" >"${server_log}" 2>&1 &
            SERVER_PID=$!
            sleep 1
            "${client_cmd[@]}" >"${client_log}" 2>&1 || client_rc=$?
            if (( client_rc != 0 )); then
                kill "${SERVER_PID}" 2>/dev/null || true
            fi
            wait "${SERVER_PID}" || server_rc=$?
            SERVER_PID=""
            ;;
        server)
            "${server_cmd[@]}" >"${server_log}" 2>&1 || server_rc=$?
            ;;
        client)
            # The client binary retries the connection until the server listens.
            "${client_cmd[@]}" >"${client_log}" 2>&1 || client_rc=$?
            ;;
    esac

    # rep<N>.<role>.status records the outcome on this host; summarize.py
    # averages only repetitions whose status files all say "ok".
    local status_file="${dir}/rep${rep}.${ROLE}.status"
    if (( server_rc != 0 || client_rc != 0 )); then
        printf 'fail exit server=%d client=%d\n' "${server_rc}" "${client_rc}" > "${status_file}"
        printf '[fail] %s rep %d (server=%d, client=%d); logs in %s\n' \
            "${id}" "${rep}" "${server_rc}" "${client_rc}" "${dir}" >&2
        return 1
    fi
    if [[ "${ROLE}" != server ]] &&
        ! grep -Fq "intersection_count = ${ROW_INTERSECTION}/${ROW_INTERSECTION}" "${client_log}"; then
        printf 'fail intersection\n' > "${status_file}"
        printf '[fail] %s rep %d: unexpected intersection; see %s\n' \
            "${id}" "${rep}" "${client_log}" >&2
        return 1
    fi
    printf 'ok\n' > "${status_file}"
    printf '[ok] %s rep %d/%d\n' "${id}" "${rep}" "${REPETITIONS}"
}

FAILED=0
port="${BASE_PORT}"
for row in "${ROWS[@]}"; do
    IFS=$'\t' read -r id table mode net logn lognx logny weight compression degree chain k env <<< "${row}"
    parse_env "${env}"
    build_args "${mode}" "${logn}" "${lognx}" "${logny}" "${weight}" \
        "${compression}" "${degree}" "${chain}" "${k}"
    if (( ! DRY_RUN )); then
        if [[ ! -x "${BINARY}" ]]; then
            printf 'error: binary not found: %s (see README: Reproducing the paper'"'"'s measurements)\n' "${BINARY}" >&2
            exit 1
        fi
        mkdir -p "${RESULTS_DIR}/${id}"
        printf '%s\n' "${row}" > "${RESULTS_DIR}/${id}/experiment.tsv"
    fi
    printf '[run] %s (%s, %s, N=2^%s, NX=2^%s, NY=2^%s, h=%s, k=%s, SEAL compression %s, env %s)\n' \
        "${id}" "${table}" "${mode}" "${logn}" "${lognx}" "${logny}" "${weight}" "${k}" "${compression}" "${env}"
    for ((rep = 1; rep <= REPETITIONS; ++rep)); do
        # Ports advance identically on both hosts in a two-machine run.
        # DensePSI+ also uses port+1 for ABY.
        if ! run_one "${id}" "${rep}" "${port}"; then
            FAILED=$((FAILED + 1))
        fi
        port=$((port + 2))
        if (( port > 65000 )); then
            port="${BASE_PORT}"
        fi
    done
done

if (( DRY_RUN )); then
    exit 0
fi

printf '\nLogs: %s\n' "${RESULTS_DIR}"
if [[ "${ROLE}" != server ]] && command -v python3 >/dev/null 2>&1; then
    python3 "${ROOT_DIR}/scripts/summarize.py" "${RESULTS_DIR}" || true
fi
if (( FAILED > 0 )); then
    printf '%d run(s) failed\n' "${FAILED}" >&2
    exit 1
fi
