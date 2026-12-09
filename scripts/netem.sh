#!/usr/bin/env bash
# Emulate the paper's network profiles with Linux tc/netem (needs root).
#
#   sudo scripts/netem.sh apply lan|wan [DEV]
#   sudo scripts/netem.sh clear [DEV]
#   scripts/netem.sh show [DEV]
#
# Profiles (Section 7.1):
#   lan  10 Gbps bandwidth, 0.2 ms round-trip time
#   wan  50 Mbps bandwidth, 80 ms round-trip time
#
# DEV defaults to "lo" for single-host runs (scripts/bench.sh --role local).
# Every packet on loopback passes the qdisc once and a round trip passes it
# twice, so each traversal is delayed by RTT/2. For a two-machine run, apply
# the same profile to the outgoing interface on BOTH hosts; each direction is
# then delayed by RTT/2 and rate-limited to the profile bandwidth.
#
# Override the profile with RATE and RTT_MS, e.g.
#   sudo RATE=1gbit RTT_MS=20 scripts/netem.sh apply custom eth0
set -euo pipefail

ACTION="${1:-}"
case "${ACTION}" in
    apply)
        PROFILE="${2:-}"
        DEV="${3:-lo}"
        ;;
    clear|show)
        DEV="${2:-lo}"
        ;;
    *)
        sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//' >&2
        exit 2
        ;;
esac

if ! command -v tc >/dev/null 2>&1; then
    printf 'error: tc not found (install iproute2)\n' >&2
    exit 1
fi

case "${ACTION}" in
    show)
        tc qdisc show dev "${DEV}"
        exit 0
        ;;
    clear)
        tc qdisc del dev "${DEV}" root 2>/dev/null || true
        tc qdisc show dev "${DEV}"
        exit 0
        ;;
esac

case "${PROFILE}" in
    lan)    RATE="${RATE:-10gbit}"; RTT_MS="${RTT_MS:-0.2}" ;;
    wan)    RATE="${RATE:-50mbit}"; RTT_MS="${RTT_MS:-80}" ;;
    custom)
        if [[ -z "${RATE:-}" || -z "${RTT_MS:-}" ]]; then
            printf 'error: custom profile needs RATE and RTT_MS\n' >&2
            exit 2
        fi
        ;;
    *) printf 'error: profile must be lan, wan or custom\n' >&2; exit 2 ;;
esac

if (( EUID != 0 )); then
    printf 'error: tc needs root; rerun with sudo\n' >&2
    exit 1
fi

DELAY_US="$(awk -v rtt="${RTT_MS}" 'BEGIN { printf "%d", rtt * 1000 / 2 }')"
# Queue large enough for the bandwidth-delay product so netem does not drop.
LIMIT="${LIMIT:-1000000}"

tc qdisc del dev "${DEV}" root 2>/dev/null || true
tc qdisc add dev "${DEV}" root netem delay "${DELAY_US}us" rate "${RATE}" limit "${LIMIT}"
printf 'applied %s on %s: rate=%s one-way delay=%sus (RTT %s ms)\n' \
    "${PROFILE}" "${DEV}" "${RATE}" "${DELAY_US}" "${RTT_MS}"
tc qdisc show dev "${DEV}"
