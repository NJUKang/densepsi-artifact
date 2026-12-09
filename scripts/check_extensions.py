#!/usr/bin/env python3
"""Loopback checks for optional features and the PermuteShare output phase.

Starts separate server/client processes on loopback and checks: DensePSI and DensePSI+ with exact per-lane membership, the selector
ablations (hamming weight 1 and PSI_NO_SELECTOR_REUSE=1), DensePSI with
public-bound response flooding (PSI_CIRCUIT_PRIVACY=1), SparsePSI with the
PermuteShare output phase (matches and cross-party byte accounting), and the
OSN output shares against the client's permutation.
"""

import argparse
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import time


def run_pair(server_args, client_args, directory, env, timeout):
    paths = [directory / "server.log", directory / "client.log"]
    processes = []
    try:
        with paths[0].open("w") as server_log, paths[1].open("w") as client_log:
            deadline = time.monotonic() + timeout
            processes.append(subprocess.Popen(server_args, stdout=server_log,
                                              stderr=subprocess.STDOUT, env=env))
            time.sleep(0.75)
            processes.append(subprocess.Popen(client_args, stdout=client_log,
                                              stderr=subprocess.STDOUT, env=env))
            while True:
                codes = [process.poll() for process in processes]
                if any(code not in (None, 0) for code in codes):
                    raise RuntimeError(f"server/client exit codes: {codes}")
                if all(code == 0 for code in codes):
                    break
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"pair exceeded {timeout} seconds")
                time.sleep(0.05)
    finally:
        for process in processes:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    return [path.read_text() for path in paths]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def dense_pair(binary, port, directory, env, timeout, weight="4",
               degree="8192"):
    common = [str(binary), "-j", "4", "-i", "24", "-a", "13",
              "-o", "12", "-s", "4096", "-c", "32", "-n", "8",
              "-p", degree, "-h", "2", "-w", weight,
              "-A", "127.0.0.1", "-P", str(port)]
    return run_pair(common + ["-S"], common + ["-C"], directory, env, timeout)


def check(mode, build, port, directory, env, timeout):
    if mode in ("dense", "packed"):
        binary = build / ("DensePSI+" if mode == "packed" else "DensePSI")
        _, client = dense_pair(binary, port, directory, env, timeout)
        require("intersection_count = 8/8" in client, "dense intersection mismatch")
        require("exact_lane_check=" in client, "missing exact lane check")
    elif mode == "selector":
        # Hamming weight 1 (one-hot selectors), then weight 4 without reuse.
        server, client = dense_pair(build / "DensePSI", port, directory, env,
                                    timeout, weight="1")
        require("intersection_count = 8/8" in client, "weight-1 intersection mismatch")
        require("SELECTOR_METRICS recovery_ms=0 ctct=0" in server,
                "weight-1 selector metrics missing")
        no_reuse = dict(env, PSI_NO_SELECTOR_REUSE="1")
        server, client = dense_pair(build / "DensePSI", port, directory,
                                    no_reuse, timeout)
        require("intersection_count = 8/8" in client, "no-reuse intersection mismatch")
        require("SELECTOR_METRICS" in server, "no-reuse selector metrics missing")
    elif mode == "flooding":
        # Public-bound response flooding. The degree-8192 chain is too short
        # for the public bound, so this check uses degree 16384.
        flood = dict(env, PSI_CIRCUIT_PRIVACY="1")
        server, client = dense_pair(build / "DensePSI", port, directory, flood,
                                    timeout, degree="16384")
        require("intersection_count = 8/8" in client, "flooded intersection mismatch")
        require("exact_lane_check=" in client, "missing exact lane check")
        require("CP_FLOOD ms=" in server, "server did not flood the response")
    elif mode == "sparse":
        common = [str(build / "SparsePSI"), "-j", "4", "-s", str(1 << 18),
                  "-c", str(1 << 10), "-n", "103", "-A", "127.0.0.1",
                  "-P", str(port), "--sparse-public-seed-file",
                  str(directory / "seed.bin")]
        logs = run_pair([*common, "-S"], [*common, "-C"],
                        directory, env, timeout)
        metrics = []
        for log in logs:
            line = next(line for line in log.splitlines() if line.startswith("PS_METRICS "))
            metrics.append(dict(field.split("=", 1) for field in line.split()[1:]))
        server, client = metrics
        require(int(client["matches"]) == 103, "sparse intersection mismatch")
        for phase in ("offline", "online"):
            require(server[phase + "_sent"] == client[phase + "_received"],
                    f"{phase}: server-to-client byte accounting mismatch")
            require(server[phase + "_received"] == client[phase + "_sent"],
                    f"{phase}: client-to-server byte accounting mismatch")
    else:
        n = 1024
        binary = str(build / "PermuteShareOSNTests")
        server_file, client_file = directory / "server.bin", directory / "client.bin"
        run_pair([binary, "server", str(n), str(port), str(server_file)],
                 [binary, "client", str(n), str(port), str(client_file)],
                 directory, env, timeout)
        server_bytes, client_bytes = server_file.read_bytes(), client_file.read_bytes()
        a = struct.unpack_from("<" + "Q" * n, server_bytes)
        c = struct.unpack_from("<" + "Q" * n, server_bytes, n * 8)
        permutation = struct.unpack_from("<" + "I" * n, client_bytes)
        v = struct.unpack_from("<" + "Q" * n, client_bytes, n * 4)
        require(sorted(permutation) == list(range(n)), "invalid OSN permutation")
        prime = (1 << 57) - (1 << 18) + 1
        require(all((v[i] + c[i]) % prime == a[permutation[i]] for i in range(n)),
                "OSN share relation mismatch")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", type=Path,
                        default=Path(__file__).resolve().parents[1] / "build")
    parser.add_argument("--mode", choices=("all", "dense", "packed", "selector",
                                           "flooding", "sparse", "osn"),
                        default="all")
    parser.add_argument("--port", type=int, default=28760)
    parser.add_argument("--timeout", type=int, default=240)
    args = parser.parse_args()
    if not 1024 <= args.port <= 65527 or args.timeout <= 0:
        parser.error("port must be 1024..65527 and timeout must be positive")
    modes = (("dense", "packed", "selector", "flooding", "sparse", "osn")
             if args.mode == "all" else (args.mode,))
    env = dict(os.environ)
    for key in ("AUDIT_DIR", "PSI_CIRCUIT_PRIVACY", "PSI_NO_SELECTOR_REUSE",
                "PSI_COEFF_MODULUS", "PSI_FIXED_CHAIN",
                "PS_HOST"):
        env.pop(key, None)
    env["PS_REBALANCED"] = "1"
    with tempfile.TemporaryDirectory(prefix="psi-extension-check-") as temporary:
        for index, mode in enumerate(modes):
            directory = Path(temporary) / mode
            directory.mkdir()
            print(f"[run] {mode}", flush=True)
            try:
                check(mode, args.build_dir.resolve(), args.port + index * 2,
                      directory, env, args.timeout)
            except Exception:
                for log in directory.glob("*.log"):
                    print(f"{log.name}:\n{log.read_text()}", flush=True)
                raise
            print(f"[ok] {mode}", flush=True)


if __name__ == "__main__":
    main()
