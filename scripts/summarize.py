#!/usr/bin/env python3
"""Summarize logs written by scripts/bench.sh.

    python3 scripts/summarize.py RESULTS_DIR [MORE_DIRS...]

For a two-machine run, pass the client's and the server's results
directories (copy one to the other host first); logs are matched by
experiment id and repetition.

Writes runs.csv (one row per repetition, every metric the binaries print,
and its status) and summary.csv into the first directory, and prints the
paper-facing columns for each experiment.

A repetition counts as ok only if every status file bench.sh wrote for it
says ok, the client found the expected intersection, and every paper-facing
metric of its mode is present. Means in summary.csv use ok repetitions
only; failed and incomplete repetitions are counted separately and their
metrics never enter a mean. A repetition with logs but no status file (for
example an interrupted run) counts as failed, and so does a two-machine
repetition unless both the server and the client status files say ok.
Times are in seconds and communication in MB (10^6 bytes), as in the paper.
"""

import csv
import re
import statistics
import sys
from pathlib import Path

ANALYSIS_LINE = re.compile(r"^\s+([a-z_]+)\s+=\s+(-?[0-9.eE+-]+)\s*(ms|MB)?\s*$")
KV_PAIR = re.compile(r"([a-z_0-9]+)=(-?[0-9.eE+-]+)(?=\s|$)")
REP_LOG = re.compile(r"^rep(\d+)-(server|client)\.log$")
REP_STATUS = re.compile(r"^rep(\d+)\.(local|server|client)\.status$")

# Paper-facing columns that an ok repetition must have, per mode.
REQUIRED = {
    "dense": ["offline_s", "online_s", "comm_MB", "query_resp_MB"],
    "packed": ["offline_s", "online_s", "he_MB", "mpc_MB", "offline_comm_MB",
               "lookup_ms", "mul_ms", "exposed_msb_ms"],
    "sparse": ["offline_s", "online_s", "comm_MB"],
}


def parse_log(path):
    """Returns {metric: value} with metrics prefixed by the role."""
    role = REP_LOG.match(path.name).group(2)
    metrics = {}
    in_analysis = False
    for line in path.read_text(errors="replace").splitlines():
        if line.strip() == "Analysis":
            in_analysis = True
            continue
        if line.startswith(("E2E_METRICS", "PS_METRICS", "SELECTOR_METRICS",
                            "CP_FLOOD")):
            tag = {"E": "e2e", "P": "ps", "S": "sel", "C": "cp"}[line[0]]
            for key, value in KV_PAIR.findall(line):
                metrics[f"{role}.{tag}.{key}"] = float(value)
            continue
        if in_analysis:
            match = ANALYSIS_LINE.match(line)
            if match:
                key, value, _unit = match.groups()
                metrics[f"{role}.{key}"] = float(value)
        if line.startswith("intersection_count = "):
            found, _, expected = line.split("=", 1)[1].strip().partition("/")
            metrics["client.intersection_found"] = float(found)
            metrics["client.intersection_expected"] = float(expected)
    return metrics


def paper_columns(mode, m):
    """Derives the columns reported in the paper's tables."""
    get = m.get
    out = {}

    def ms(key):
        value = get(key)
        return None if value is None else value / 1000.0

    if mode == "dense":
        # Server-side means, as in Tables 2 and 3.
        out["offline_s"] = ms("server.setup_time")
        out["online_s"] = ms("server.online_time")
        out["client_online_s"] = ms("client.online_time")
        if out["offline_s"] is not None and out["online_s"] is not None:
            out["total_s"] = out["offline_s"] + out["online_s"]
        parts = [get("client.req_relin_keys"), get("client.req_cts_size"),
                 get("server.response_size")]
        if all(p is not None for p in parts):
            out["comm_MB"] = sum(parts)
            # Figure 4 counts query and response ciphertexts only.
            out["query_resp_MB"] = parts[1] + parts[2]
    elif mode == "packed":
        # Offline = the slower party's preparation (HE keys, hashing, table)
        # plus the slower party's Base OTs. The MPC setup wall time is not
        # used: it also counts the server waiting for the client to connect.
        out["offline_s"] = None
        prep = [get("server.e2e.prepare_time"), get("client.e2e.prepare_time")]
        base_ot = [get("server.mpc_base_ot_time"), get("client.mpc_base_ot_time")]
        if all(v is not None for v in prep + base_ot):
            out["offline_s"] = (max(prep) + max(base_ot)) / 1000.0
        out["online_s"] = ms("client.e2e.online_total_time")
        if out["offline_s"] is not None and out["online_s"] is not None:
            out["total_s"] = out["offline_s"] + out["online_s"]
        # Table 6 breaks one online run into lookup, MUL, and exposed MSB
        # time. All four columns come from the server, so they share one
        # timeline: the server's online window starts when the client
        # connects and ends when the server finishes MSB extraction.
        # (online_s above is the client's end-to-end time, as in Table 5.)
        out["lookup_ms"] = get("server.e2e.he_online_time")
        out["mul_ms"] = get("server.mpc_mul_wall_time")
        out["exposed_msb_ms"] = get("server.e2e.exposed_mpc_time")
        out["online_total_ms"] = get("server.e2e.online_total_time")
        he = [get("client.e2e.he_comm"), get("server.e2e.he_comm")]
        # The paper's MPC column counts ABY's setup (OT extension) and online
        # traffic of both parties; the Base-OT payload is offline.
        mpc = [get("client.e2e.mpc_setup_comm"), get("server.e2e.mpc_setup_comm"),
               get("client.e2e.mpc_online_comm"), get("server.e2e.mpc_online_comm")]
        base = [get("client.e2e.base_ot_comm"), get("server.e2e.base_ot_comm")]
        if all(v is not None for v in he):
            out["he_MB"] = sum(he) / 1e6
        if all(v is not None for v in mpc):
            out["mpc_MB"] = sum(mpc) / 1e6
        if "he_MB" in out and "mpc_MB" in out:
            out["online_comm_MB"] = out["he_MB"] + out["mpc_MB"]
        if all(v is not None for v in base):
            out["offline_comm_MB"] = sum(base) / 1e6
        if "online_comm_MB" in out and "offline_comm_MB" in out:
            out["total_comm_MB"] = out["online_comm_MB"] + out["offline_comm_MB"]
    elif mode == "sparse":
        # SparsePSI with the oblivious-alignment output phase (PS_METRICS line).
        # offline = public seed, key transfer, permutation expansion, server
        # Cuckoo table, and the OSN; online = queries, flooded lookups, and
        # the aggregation. table_s is the Cuckoo-table construction alone,
        # which is what the original Table 3 reported as offline time.
        out["offline_s"] = ms("server.ps.offline_ms")
        out["online_s"] = ms("server.ps.online_ms")
        out["client_online_s"] = ms("client.ps.online_ms")
        if out["offline_s"] is not None and out["online_s"] is not None:
            out["total_s"] = out["offline_s"] + out["online_s"]
        out["table_s"] = ms("server.ps.table_ms")
        out["flood_s"] = ms("server.ps.flood_ms")
        # The paper reports SparsePSI without the response-flooding step, as
        # for the dense protocols and the baselines; flooding adds no traffic.
        if out["online_s"] is not None and out["flood_s"] is not None:
            out["online_noflood_s"] = out["online_s"] - out["flood_s"]
            out["total_noflood_s"] = out["total_s"] - out["flood_s"]
        parts = [get(f"server.ps.{phase}_{direction}")
                 for phase in ("offline", "online")
                 for direction in ("sent", "received")]
        if all(p is not None for p in parts):
            out["comm_MB"] = sum(parts) / 1e6
            out["offline_comm_MB"] = sum(parts[:2]) / 1e6
            out["online_comm_MB"] = sum(parts[2:]) / 1e6
        osn = [get("server.ps.osn_sent"), get("server.ps.osn_received")]
        if all(p is not None for p in osn):
            out["osn_MB"] = sum(osn) / 1e6
    # Selector ablation (SELECTOR_METRICS) and response flooding (CP_FLOOD).
    out["selector_recovery_ms"] = get("server.sel.recovery_ms")
    out["selector_ctct"] = get("server.sel.ctct")
    out["flood_ms"] = get("server.cp.ms")
    return {k: v for k, v in out.items() if v is not None}


def classify(mode, row, metrics, status_files):
    """Returns (status, detail): ok, failed or incomplete."""
    if not status_files:
        return "failed", "no status file; run did not finish"
    bad = [f"{role}: {text}" for role, text in status_files if text != "ok"]
    if bad:
        return "failed", "; ".join(bad)
    # A loopback run writes one local status covering both parties. A
    # two-machine run needs an ok status from the server and the client.
    roles = {role for role, _ in status_files}
    if "local" not in roles:
        absent = sorted({"server", "client"} - roles)
        if absent:
            return "failed", ("no " + " or ".join(absent)
                              + " status file; that party did not finish")
    found = metrics.get("client.intersection_found")
    expected = metrics.get("client.intersection_expected")
    if found is not None and found != expected:
        return "failed", f"intersection {found:g}/{expected:g}"
    if found is None:
        return "incomplete", "no client log"
    missing = [k for k in REQUIRED.get(mode, []) if k not in row]
    if missing:
        return "incomplete", "missing " + ",".join(missing)
    return "ok", ""


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    dirs = [Path(a) for a in argv[1:]]
    experiments = {}
    runs = {}
    statuses = {}
    for root in dirs:
        for exp_dir in sorted(p for p in root.iterdir() if p.is_dir()):
            meta = exp_dir / "experiment.tsv"
            if meta.exists():
                fields = meta.read_text().strip().split("\t")
                experiments[exp_dir.name] = fields
            for log in sorted(exp_dir.iterdir()):
                status_match = REP_STATUS.match(log.name)
                if status_match:
                    key = (exp_dir.name, int(status_match.group(1)))
                    statuses.setdefault(key, []).append(
                        (status_match.group(2), log.read_text().strip()))
                    runs.setdefault(key, {})
                    continue
                match = REP_LOG.match(log.name)
                if not match:
                    continue
                key = (exp_dir.name, int(match.group(1)))
                runs.setdefault(key, {}).update(parse_log(log))

    if not runs:
        print("no logs found", file=sys.stderr)
        return 1

    run_rows = []
    for (exp_id, rep), metrics in sorted(runs.items()):
        fields = experiments.get(exp_id, [exp_id] + [""] * 10)
        mode = fields[2]
        row = {"id": exp_id, "rep": rep}
        row.update(paper_columns(mode, metrics))
        status, detail = classify(mode, row, metrics,
                                  statuses.get((exp_id, rep), []))
        row["status"] = status
        row["status_detail"] = detail
        row.update(metrics)
        run_rows.append(row)

    out_dir = dirs[0]
    columns = ["id", "rep", "status", "status_detail"]
    for row in run_rows:
        for key in row:
            if key not in columns:
                columns.append(key)
    with open(out_dir / "runs.csv", "w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(run_rows)

    summary = []
    by_id = {}
    for row in run_rows:
        by_id.setdefault(row["id"], []).append(row)
    for exp_id, all_rows in by_id.items():
        rows = [r for r in all_rows if r["status"] == "ok"]
        fields = experiments.get(exp_id, [exp_id] + [""] * 11)
        fields += [""] * (12 - len(fields))
        entry = {
            "id": exp_id, "table": fields[1], "mode": fields[2],
            "network": fields[3], "log2_N": fields[4], "log2_NX": fields[5],
            "log2_NY": fields[6], "h": fields[7],
            "seal_compression": fields[8],
            "poly_degree": fields[9], "coeff_modulus": fields[10],
            "k": fields[11] or "2",
            "repetitions": len(rows),
            "failed": sum(r["status"] == "failed" for r in all_rows),
            "incomplete": sum(r["status"] == "incomplete" for r in all_rows),
        }
        for key in columns[4:]:
            values = [r[key] for r in rows if isinstance(r.get(key), float)]
            if values:
                entry[key] = statistics.fmean(values)
        summary.append(entry)

    sum_columns = []
    for entry in summary:
        for key in entry:
            if key not in sum_columns:
                sum_columns.append(key)
    with open(out_dir / "summary.csv", "w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=sum_columns)
        writer.writeheader()
        writer.writerows(summary)

    shown = ["offline_s", "online_s", "total_s", "online_noflood_s",
             "total_noflood_s", "table_s", "comm_MB", "osn_MB",
             "query_resp_MB", "he_MB", "mpc_MB",
             "online_comm_MB", "total_comm_MB", "lookup_ms", "mul_ms", "exposed_msb_ms",
             "online_total_ms"]
    print(f"Mean over ok repetitions (full data: {out_dir / 'summary.csv'})")
    for entry in summary:
        parts = [f"{k}={entry[k]:.2f}" for k in shown if k in entry]
        bad = ""
        if entry["failed"] or entry["incomplete"]:
            bad = f" failed={entry['failed']} incomplete={entry['incomplete']}"
        print(f"  {entry['id']:<28} n={entry['repetitions']}{bad} "
              + " ".join(parts))
    problems = [r for r in run_rows if r["status"] != "ok"]
    if problems:
        print("Excluded repetitions:")
        for r in problems:
            print(f"  {r['id']} rep {r['rep']}: {r['status']} ({r['status_detail']})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
