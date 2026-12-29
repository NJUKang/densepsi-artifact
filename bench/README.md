# Reproducing the paper's measurements

[`experiments.tsv`](experiments.tsv) has one row for every DensePSI,
SparsePSI, and DensePSI+ entry in Tables 2–7 and Figure 5 of the paper, and
for the measurements quoted in Sections 7.1 and 7.5 and Appendix F.1.
[`scripts/bench.sh`](../scripts/bench.sh) runs selected rows with the
parameters of Section 7.1, three repetitions each, and checks every
intersection.

| Paper | `bench.sh` selector | Protocol | What varies | Paper time per run |
| --- | --- | --- | --- | --- |
| Table 2 | `table2` | DensePSI | `NX = 2^16..2^20` at `N = 2^24`, `NX = 2^24..2^28` at `N = 2^32` | 0.6–42 s online |
| Table 3 | `table3` | SparsePSI | `NX = 2^18..2^28`, `N = 2^48, 2^64`, `NY = 2^10, 2^12` | 1.6–400 s ([see note](#table-3-and-oblivious-alignment)) |
| Table 4 | `table4` | DensePSI, DensePSI+ | `NX = 2^24, 2^28`; `NY = 2^10, 2^12` for DensePSI, `NY = 2^10` for DensePSI+ | 5–43 s online |
| Table 5 | `table5` | DensePSI+ | `NX = 2^26..2^30`, LAN and WAN | 7–47 s |
| Table 6 | `table6` | DensePSI+ | `N = 2^24, 2^32`, LAN and WAN | 0.3–8.4 s online |
| Figure 5 | `fig4` | DensePSI | `h = 2..8` at `N = 2^28, 2^30, 2^32` | not reported |
| Table 7 | `ny` | DensePSI+ | `NY = 2^8, 2^14` at `N = 2^32`, `NX = 2^26, 2^28`, LAN and WAN | 7–49 s ([see note](#client-set-size-rows)) |
| Section 7.5 | `table7` | SparsePSI | `NX = 2^26, 2^28` at `N = 2^64`, LAN and WAN | 92–405 s |
| Appendix F.1 | `ablation` | DensePSI | direct one-hot, constant weight without reuse, with reuse | 0.6–87 s |
| not in the paper | `intersection` | DensePSI+ | intersection of 0, 512, 1024 items | 7 s |
| Section 7.5 | `wide` | DensePSI+ | `N = 2^34, 2^36` | 18–81 s |
| Appendix F.3 | `flood` | DensePSI, DensePSI+ | response flooding on and off at `D = 16384` | not reported in the paper |

Times are the paper's offline + online times with 32 threads on two Intel Xeon
Gold 6326 CPUs; DensePSI key generation and setup come on top. Rows with
`NX = 2^30` and the `N = 2^36` row (about 37 GB on the server) need a machine
with memory comparable to the paper's 192 GB.
Table 1 is asymptotic and has no experiment. The baselines in Table 2 (PEPSI)
and Table 5 (APSI, Recurrent PSI, Ling et al.) are separate public
projects and are not run here. The `β = 2` comparison in Appendix E.2
needs a build with a different number of executions and is not in the matrix.

## Running

All rows whose communication the paper reports, including the DensePSI
ablation, use SEAL's zstd serialization compression; the flooding rows,
which report time only, use the build without it. Build both variants (the Docker
image already has both):

```sh
./scripts/build.sh
PSI_SEAL_COMPRESSION=zstd BUILD_DIR="$PWD/build-zstd" ./scripts/build.sh
```

Then, from the repository root:

```sh
scripts/bench.sh --list all            # show the matrix
scripts/bench.sh --dry-run table2      # print the exact commands
scripts/bench.sh table3                # run on loopback
scripts/bench.sh t5-packed-lan-NX26-NY10    # run a single row
python3 scripts/compare.py results/<dir>    # compare with the paper
```

A selector is a table name, a row id, or `all`; `--network lan|wan` keeps
only the rows of one profile. Environment overrides: `THREADS` (default 32),
`REPETITIONS` (3), `PORT` (20000), `TIMEOUT_SECONDS` (7200), `INTERSECTION`
(103), `BIT_EXTRACTION`, `BUILD_DIR`, `ZSTD_BUILD_DIR`, `RESULTS_DIR`, and
`EXPERIMENTS`. The optional last column of `experiments.tsv` (`env`) sets
`INTERSECTION` for one row, or passes `PSI_NO_SELECTOR_REUSE=1` or
`PSI_CIRCUIT_PRIVACY=1` to both parties.

Each run writes `results/<timestamp>-<role>/` with all logs, the host and
parameters (`environment.txt`), every repetition (`runs.csv`), and the means
(`summary.csv`). A repetition is averaged only if both parties succeeded, the
intersection is correct, and all metrics are present.
[`paper_results.tsv`](paper_results.tsv) holds the values printed in
Tables 2–6, and `scripts/compare.py` prints them next to the measured means.
Communication should match closely; times depend on the CPU, threads, and
link.

### LAN and WAN

The paper's LAN is 10 Gbps with 0.2 ms RTT and its WAN 50 Mbps with 80 ms
RTT. `scripts/netem.sh` applies them with `tc`/`netem` (root required):

```sh
sudo scripts/netem.sh apply wan        # shapes lo by default
scripts/bench.sh --network wan table5 table6
sudo scripts/netem.sh clear
```

For two machines, apply the profile on the outgoing interface of both hosts
(`sudo scripts/netem.sh apply wan eth0`), then start the same selection on
both, server first, and summarize both result directories on the client:

```sh
scripts/bench.sh --role server --network wan table5                  # server host
scripts/bench.sh --role client --peer SERVER_IP --network wan table5 # client host
python3 scripts/summarize.py results/<client-dir> results/<server-dir>
```

## Parameters

DensePSI uses `D = b = 8192`, `k = 2`, `h = 4`. DensePSI+ uses `D = b = 8192`,
`h = 2`, and `k = 2`, except that the Table 5 rows at `NY = 2^12` use `k = 4`.
Its chain is the 218-bit `58,30,30,30,30,40`: with `h = 4`, the
multiplication by the server's random mask plaintext leaves only 0–13 bits of
noise budget (one decryption failure in about 70 runs), while `h = 2` needs one
level less and leaves about 43 bits. The `NY = 2^14` rows use `D = 32768`,
`h = 4`, which leaves about 138 bits. SparsePSI uses
`D = b = 2^14`, `k = 2`, `h = 2`. The coefficient-modulus chain is the
binary's default for `(h, D)` unless the matrix names one.

Figure 5 uses `NX = 2^20` and `NY = 2^10`. For `h ≤ 4` it uses `D = 8192` and
the same default chains as the tables (`58,36,36,48` for `h = 2`,
`58,30,30,30,30,40` for `h = 3, 4`), so its `h = 4` points are the
configuration of Tables 2 and 4–6. For `h ≥ 5` the depth does not fit SEAL's
128-bit bound at `D = 8192`, so those points use `D = 16384` with
`58,36,36,36,36,36,48`, which leaves about 44 bits of noise budget (the
shorter `58,36,36,36,36,48` leaves 7–8 bits and occasionally fails).

## Metrics

| Protocol | Columns of `summary.csv` |
| --- | --- |
| DensePSI | `offline_s` = server setup; `online_s` = server online time; `total_s` = both (the ablation's cold-start time); `comm_MB` = relinearization keys + query + response; `query_resp_MB` = query + response only (Figure 5); `selector_recovery_ms`, `selector_ctct` = selector recovery time and ciphertext multiplications; `flood_ms` = response flooding |
| SparsePSI | `offline_s` = public seed, key transfer, permutation expansion, Cuckoo table, and oblivious switching network; `online_s` = queries, flooded lookups, and aggregation; `total_s` = both; `online_noflood_s`, `total_noflood_s` = the same without the response-flooding step (`flood_s`), as reported in the paper; `comm_MB` = all traffic of both phases, split into `offline_comm_MB` and `online_comm_MB`; `table_s` = Cuckoo table alone; `osn_MB` = switching-network traffic |
| DensePSI+ | `offline_s` = HE preparation + MPC connection and Base OT; `online_s` = client online time; `he_MB`, `mpc_MB` = both parties' HE and ABY traffic; `offline_comm_MB` = Base-OT payload; `total_comm_MB` = offline + online; Table 6 columns are `lookup_ms`, `mul_ms`, `exposed_msb_ms`, `online_total_ms`, all measured on the server so that they share one timeline |

Communication is in MB (10^6 bytes).

## Table 3 and oblivious alignment

`SparsePSI` always runs the oblivious-alignment output phase, and the
Table 3 values in `paper_results.tsv` include it. The submitted paper measured
SparsePSI without it. For reference, one repetition each on one 4-thread
machine, before SEAL compression was enabled for SparsePSI:

| Row | Offline (s) without → with | Online (s) without → with | Communication (MB) without → with |
| --- | --- | --- | --- |
| `t3-sparse-N64-NX18-NY10` | 0.22 → 0.71 | 1.56 → 1.78 | 41.56 → 81.82 |
| `t3-sparse-N64-NX20-NY10` | 0.98 → 1.47 | 3.05 → 3.35 | 52.57 → 92.83 |
| `t3-sparse-N48-NX22-NY10` | 4.44 → 4.91 | 7.25 → 7.81 | 63.58 → 103.84 |
| `t3-sparse-N64-NX22-NY10` | 4.55 → 5.27 | 7.19 → 7.64 | 63.58 → 103.84 |
| `t3-sparse-N64-NX22-NY12` | 4.42 → 4.91 | 7.26 → 7.50 | 63.58 → 103.84 |

Oblivious alignment adds a constant 40.26 MB of communication (34.66 MB of it for the
switching network), 0.5–0.7 s of offline time, and 3–14% online time. The
universe size still has no systematic effect (`N = 2^48` versus `2^64`).

## Client set size rows

The `ny` rows are the DensePSI+ rows of Table 7, measured at `N = 2^32` with a small and a large client set (32 threads, 103 common
items, no response flooding, three runs each). At `NX = 2^26`:

| `NY` | Parameters | WAN total (offline + online) | LAN total | Communication |
| --- | --- | --- | --- | --- |
| `2^8` | `D = b = 8192`, `k = 2`, chain `58,30,30,30,30,40` | 12.20 s (2.66 + 9.54) | 7.31 s | 27.04 MB |
| `2^14` | `D = b = 32768`, `k = 4` (load 0.5), chain `60,50,50,45,45,50,50,60` | 43.04 s (4.09 + 38.95) | 24.58 s | 109.01 MB |

The `k` column of `experiments.tsv` sets the number of Cuckoo hash functions
per row, and `bench.sh` derives the address and position bit lengths (`-a` and
`-o`) from it: `15` and `19` bits for the `NY = 2^14` rows, and `13` and `21`
bits for the Table 5 rows at `NY = 2^12`, which also use `k = 4`.
`paper_results.tsv` holds these values, so `compare.py` checks them like the table rows; the communication
column is `total_comm_MB` (offline + online).

## Rows for Sections 7.1 and 7.5 and Appendix F.1

- `ablation`: DensePSI at `N = 2^24, NX = 2^18` (LAN and WAN) and
  `N = 2^32, NX = 2^26` (LAN), `NY = 2^10`. The `direct` rows send one-hot
  selectors (`h = 1`), the `noreuse` rows set `PSI_NO_SELECTOR_REUSE=1`, and
  the `shared` rows are the default. All use the `h = 4` chain
  `58,30,30,30,30,40` with zstd, so communication differs from Table 2. Compare `total_s`.
- `intersection`: DensePSI+ at `N = 2^32, NX = 2^26`, LAN, with 0, 512 and
  1024 common items. The paper no longer reports these rows; they check that
  the cost does not depend on the intersection size.
- `wide`: DensePSI+ at `NX = 2^26`, LAN, beyond 32-bit identifiers, with the
  same `h = 2` setting as the other DensePSI+ rows.
- `flood`: DensePSI+ (`NX = 2^26, 2^28`, LAN and WAN) and DensePSI
  (`NX = 2^28`, LAN) at `D = b = 16384`, each with a `base` row and a `cp` row
  that sets `PSI_CIRCUIT_PRIVACY=1`. The binary checks before any work that
  the public flooding bound fits the modulus chain and stops otherwise. The
  difference between the two rows is the cost of flooding; `flood_ms` is the
  server's time for it.
