# Implementation notes

These notes describe implementation details that are not needed to build the
artifact or reproduce the paper's measurements. The main
[README](../README.md) covers those steps.

## SparsePSI parameters

SparsePSI fixes the downstream Cuckoo choice count to `k=2` and jointly routes
all candidates into three lookup executions. Its validated HE parameter set
requires Hamming weight `2` and polynomial modulus degree `16384`. Degree
`32768` is also accepted, but only for the debug-only noise audit added during
the rebuttal (`AUDIT_DIR`, see `src/audit_noise.h`). The binary rejects other
values instead of silently using an unvalidated modulus chain.

## SparsePSI public randomness

After its local input is fixed, the SparsePSI server samples the three
affine-fingerprint coefficients, a 256-bit compression-location seed, and a
256-bit downstream master seed from the system CSPRNG. The server sends the
92-byte version-3 public-seed object on a separate setup connection. The
client closes that connection, expands the public parameters and routes its
queries, and only then opens the three timed request/response connections.
Thus public expansion is setup rather than server online wait.

A domain-separated SHA-256 digest of each `(location seed, item)` produces all
three compression locations in one call. Both roles expand the downstream seed
with domain-separated SHAKE256 and unbiased Fisher–Yates shuffling into one
permutation of `[0,B-1]` for every `(choice, x_low)`, where `B=nbins/2`. The
analysis models SHAKE256 as a public random oracle and likewise models the
location hashes as SHA-256 random-oracle outputs. The implementation stores
only the forward permutations and releases them after server table
construction or client query routing. Seed communication is included in the
public-parameter and total-wire counts, and expansion time is included in
setup and logged separately.

Synthetic inputs are deterministic, but SparsePSI samples fresh public
hashing/fingerprint seeds and private masks in every session.

### Replaying a public seed

Runs can replay the public seed printed in both logs by passing
`--sparse-public-seed location256,downstream256,a_low,a_high,b` to both roles.
The two 256-bit fields are exactly 64 hexadecimal digits, optionally prefixed
by `0x`; the other words accept decimal or `0x` notation.

For binary archive/replay, pass `--sparse-public-seed-file PATH`: the server
loads an existing version-3 seed file, or samples and saves a fresh seed when
`PATH` does not exist; the client verifies an existing file or saves the
received seed. With `scripts/run.sh`, set `SPARSE_PUBLIC_SEED_FILE` to pass the
same path to both local roles.

These overrides are intended for reproducible experiments; fresh public
parameters are the protocol default.

## Regression tests

The tests include concurrent counter-prefixed hashing on a shared crypto
instance, as used by the two Base OT directions. The vendored implementation
uses per-call hash scratch storage to avoid cross-thread digest corruption.

The channel regression deterministically delivers a final payload and FIN
between the channel-state checks, and also checks concurrent draining. Channel
closure observes FIN before checking whether all queued payloads were
consumed.
