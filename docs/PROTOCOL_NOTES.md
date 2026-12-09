# Implementation notes

These notes describe implementation details that are not needed to build or
run the code. The main [README](../README.md) covers those steps.

## SparsePSI parameters

The SparsePSI driver (`src/sparse_psi_main.cpp`) runs one validated parameter
set: `epsilon = 0.2`, `D = b = 2^14`, Cuckoo choice count `k = 2`, Hamming
weight `h = 2`, and three lookup executions into which all client candidates
are jointly routed. The options `-e`, `-p`, `-h`, and `-w` are accepted only
with these values, so a run never silently uses an unvalidated modulus chain.
`NX` and `NY` must be powers of two with `2^18 ≤ NX ≤ 2^28` and
`2^10 ≤ NY ≤ 2^12`; `--source-bitlen` sets the identifier universe
`N = 2^source_bitlen` (default 64).

Before the protocol starts, both parties check that the public 40-bit
flooding bounds of the PermuteShare output phase fit the modulus chain.
`PS_REBALANCED=1` selects an alternative degree-16384 chain with a different
split between the lookup and aggregation levels.

## SparsePSI public randomness

After its local input is fixed, the SparsePSI server samples the three
affine-fingerprint coefficients, a 256-bit compression-location seed, and a
256-bit downstream master seed from the system CSPRNG, and sends the 92-byte
version-3 public-seed object to the client. Seed communication and expansion
time are part of the offline phase.

A domain-separated SHA-256 digest of each `(location seed, item)` produces all
three compression locations in one call. Both roles expand the downstream seed
with domain-separated SHAKE256 and unbiased Fisher–Yates shuffling into one
permutation of `[0,B-1]` for every `(choice, x_low)`, where `B=nbins/2`. The
analysis models SHAKE256 as a public random oracle and likewise models the
location hashes as SHA-256 random-oracle outputs. The implementation stores
only the forward permutations and releases them after server table
construction or client query routing.

Synthetic inputs are deterministic, but every session samples a fresh public
seed and fresh private masks.

### Replaying a public seed

Pass `--sparse-public-seed-file PATH` to both roles to archive or replay a
seed: the server loads an existing version-3 seed file, or samples a fresh
seed and saves it when `PATH` does not exist. With `scripts/run.sh`, set
`SPARSE_PUBLIC_SEED_FILE`. Fresh public parameters are the protocol default.

## PermuteShare output phase

The server masks each lookup result additively, the two parties run a fresh
oblivious switching network (Waksman network with IKNP OT, on `PORT+1`), and
the server aggregates the client's re-encrypted shares, so the client learns
only which of its items are members. Every response is flooded with noise
whose width comes from public worst-case bounds (`src/permute_share/flood.h`).
The driver refuses to run when `AUDIT_DIR` is set, so no debug export of
shares or ciphertexts can happen in a protocol run.

## Regression tests

The tests include concurrent counter-prefixed hashing on a shared crypto
instance, as used by the two Base OT directions. The vendored implementation
uses per-call hash scratch storage to avoid cross-thread digest corruption.

The channel regression deterministically delivers a final payload and FIN
between the channel-state checks, and also checks concurrent draining. Channel
closure observes FIN before checking whether all queued payloads were
consumed.
