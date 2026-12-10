# Implementation notes

These notes record implementation choices that are not visible from the
command line: security-relevant behaviour, fixed parameters, and where the
code goes beyond the paper's description. The main [README](../README.md)
covers building and running.

## DensePSI and DensePSI+

**Response circuit privacy.** SEAL's BGV does not provide circuit privacy. By
default the server does not flood its response with noise, which is also how
the paper's Tables 2 and 4–6 were measured (Section 7.1). With
`PSI_CIRCUIT_PRIVACY=1` the client also sends its public key, and the server
floods the response with noise whose width comes from a public worst-case
bound on the response noise (`src/circuit_privacy.h`), so the flooding never
depends on secret data. The bound needs a longer modulus chain than the
default, for example `-p 16384`; both parties stop before the protocol starts
if it does not fit.

**Public hash functions.** The Cuckoo and simple-hashing tables are generated
from a fixed seed (`std::mt19937` seeded with 19260817 in `src/hashing.h`), so
every session uses the same public hash functions. This matches the analysis,
which assumes inputs chosen independently of the public binning seed; a
deployment should sample the tables freshly.

**Bit lengths.** An identifier splits into `a − log2(k)` bin bits and `o`
in-bin bits, so the options must satisfy `-i = -a + -o − log2(-h)`, with
`b = 2^a` bins (`-a 13` for `D = b = 8192`). Both binaries reject other
combinations at startup.

**Plaintext modulus.** Both protocols use `t = 65537`. DensePSI+ packs
`α = 16` bitmap bits per slot and encodes them as powers of `ξ = 3`, which
has order `2^16` modulo `t`.

**DensePSI+ online phase.** The server's arithmetic multiplication (MUL)
starts as soon as its fresh mask exists and runs concurrently with request
receipt and the HE lookup; the persistent MPC connection and the Base OTs are
part of the offline phase. `--bit-extraction mul-msb` (the default) is the
shifted-MSB extraction of Section 6 used for all measurements; `a2b-and` is an
alternative that converts the shares to Boolean form and selects the bit with
AND gates.

**Selector recovery.** By default the row and column selectors share their
ciphertext products (Section 4.2). `-w 1` uses one-hot selectors without
products, and `PSI_NO_SELECTOR_REUSE=1` computes every selector with its own
product tree; the server prints a `SELECTOR_METRICS` line with the recovery
time and product count.

**Synthetic inputs and checks.** Inputs come from deterministic affine maps,
and the first `-n` client items are the intersection. With `-i` above 32 the
server items span the whole domain and the client adds a non-member that
shares its low 32 bits with a member. After the protocol, the client checks
every slot against the expected membership (`exact_lane_check`).

## SparsePSI

**Parameters.** The driver (`src/sparse_psi.cpp`) runs one validated
parameter set: `epsilon = 0.2`, `D = b = 2^14`, `k = 2`, `h = 2`, and three
lookup executions into which all client candidates are jointly routed. The
options `-e`, `-p`, `-h`, and `-w` are accepted only with these values. `NX`
and `NY` must be powers of two with `2^18 ≤ NX ≤ 2^28` and
`2^10 ≤ NY ≤ 2^12`; `--source-bitlen` sets the universe `N = 2^bits`
(default 64). The modulus chain is `60,46,53,53,53,53,60,60`, which uses
SEAL's 438-bit limit at degree 16384.

**Public randomness.** After its input is fixed, the server samples the three
affine-fingerprint coefficients, a 256-bit compression-location seed, and a
256-bit downstream seed from the system CSPRNG, and sends them to the client
(92 bytes); seed transfer and expansion are part of the offline phase. A
domain-separated SHA-256 digest of each `(location seed, item)` gives all three
compression locations. Both parties expand the downstream seed with
domain-separated SHAKE256 and unbiased Fisher–Yates shuffling into one
permutation of `[0, B−1]` per `(choice, x_low)`, where `B = nbins/2`. The
analysis models SHA-256 and SHAKE256 as random oracles. Private masks are also
fresh in every session.

**Seed replay.** With `--sparse-public-seed-file PATH`, the server loads the
seed from `PATH` if it exists and otherwise samples one and saves it there;
the client checks the received seed against `PATH` if it exists and otherwise
saves it. Fresh seeds are the default.

**Oblivious-alignment output phase.** The server masks each lookup result
additively, the parties run a fresh oblivious switching network (a Waksman
network with IKNP OT, on `PORT+1`), and the server aggregates the client's
re-encrypted shares, so the client learns only which of its items are
members. Every response is flooded with noise whose width comes from public
worst-case bounds (`src/oblivious_alignment/flood.h`), and both parties check that
these bounds fit the modulus chain before the protocol starts. The driver
refuses to run when the debug variable `AUDIT_DIR` is set, so no share or
ciphertext is exported during a protocol run.
