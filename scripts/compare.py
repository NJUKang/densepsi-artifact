#!/usr/bin/env python3
"""Compare benchmark means with the values reported in the paper.

    python3 scripts/compare.py RESULTS_DIR [--paper bench/paper_results.tsv]

RESULTS_DIR is a directory that scripts/summarize.py has written summary.csv
into (scripts/bench.sh does this at the end of every run). For every
experiment in summary.csv that has paper values, the script prints the
measured mean, the paper value, and their ratio (measured / paper).

Absolute times depend on the CPU, thread count, and network. Compare the
trends across rows (for example, DensePSI online time staying flat as NX
grows at N = 2^32) rather than expecting identical numbers on other hardware.
Communication sizes should match closely, because they do not depend on the
machine.
"""

import argparse
import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_paper(path):
    values = {}
    for line in path.read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        exp_id, metric, value = line.split("\t")
        values.setdefault(exp_id, {})[metric] = float(value)
    return values


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("results_dir", type=Path)
    parser.add_argument("--paper", type=Path,
                        default=ROOT / "bench" / "paper_results.tsv")
    args = parser.parse_args(argv)

    summary_path = args.results_dir / "summary.csv"
    if not summary_path.is_file():
        print(f"{summary_path} not found; run scripts/summarize.py first",
              file=sys.stderr)
        return 2
    paper = load_paper(args.paper)

    with open(summary_path, newline="") as handle:
        summary = list(csv.DictReader(handle))

    print(f"{'experiment':<28} {'metric':<16} {'measured':>12} "
          f"{'paper':>12} {'ratio':>7}")
    shown = 0
    for entry in summary:
        exp_id = entry["id"]
        for metric, expected in paper.get(exp_id, {}).items():
            raw = entry.get(metric, "")
            if raw == "":
                measured, ratio = "-", "-"
            else:
                value = float(raw)
                measured = f"{value:.2f}"
                ratio = f"{value / expected:.2f}" if expected else "-"
            print(f"{exp_id:<28} {metric:<16} {measured:>12} "
                  f"{expected:>12.2f} {ratio:>7}")
            shown += 1
    if any(entry["id"].startswith("t3-") for entry in summary):
        print("\nNote: the Table 3 values are from the submitted paper, measured "
              "without the oblivious-alignment output phase; see bench/README.md.")
    if shown == 0:
        print("No experiment in summary.csv has paper values "
              "(Figure 4 rows have none).")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
