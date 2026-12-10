# Docker image

`docker/Dockerfile` builds a container with the exact
toolchain the artifact was verified on (Ubuntu 24.04, GCC 13, CMake 3.28),
compiles all binaries (with and without SEAL zstd compression), and runs the
unit tests during `docker build`. It is an
alternative to installing the packages listed in the main README by hand.

All cryptographic dependencies are vendored under `extern/`. The only network
access is `apt-get` while the image is built; building the artifact and running
it inside the container never touch the network.

## Build

From the repository root (the build context must be the root):

```sh
docker build -f docker/Dockerfile -t psi-artifact .
```

The build fails if any unit test fails. Optional build arguments:

- `--build-arg JOBS=8`: number of parallel compile jobs (default `4`)
- `--build-arg PSI_NATIVE=1`: compile with `-march=native`. The image then only
  runs on CPUs compatible with the build host, so keep the default `0` for an
  image that is shared with others.

## Correctness check

```sh
docker run --rm psi-artifact
```

The default command is `./scripts/run.sh all`. It runs every protocol between
a server and a client on loopback inside the container and prints one line per
binary:

```text
[ok] DensePSI: intersection_count = 8/8
[ok] DensePSI+: intersection_count = 8/8
[ok] SparsePSI: intersection_count = 8/8
```

All environment variables of `scripts/run.sh` can be passed with `-e`, for
example:

```sh
docker run --rm -e THREADS=8 -e REPETITIONS=3 psi-artifact ./scripts/run.sh packed
```

The unit tests (`ctest`) already ran during `docker build`. The loopback
checks for the optional features and the oblivious-alignment components run
with:

```sh
docker run --rm psi-artifact python3 scripts/check_extensions.py --build-dir build
```

For an interactive shell in `/artifact`, with the binaries in `/artifact/build`:

```sh
docker run --rm -it psi-artifact bash
```

## Benchmarks

The image contains both builds that `scripts/bench.sh` uses: `build/`
(no SEAL compression, for the DensePSI+ and SparsePSI rows) and `build-zstd/`
(SEAL zstd compression, for the DensePSI rows). `BUILD_DIR` and
`ZSTD_BUILD_DIR` already point to them, so no extra build step is needed.

Mount a host directory on `/artifact/results` to keep the logs.
`scripts/bench.sh` writes each run to `results/<timestamp>-<role>/` and
summarizes it with `scripts/summarize.py` at the end. It uses 32 threads by
default (`THREADS`), so give the container enough CPUs:

```sh
mkdir -p results
docker run --rm psi-artifact ./scripts/bench.sh --list all          # show the matrix
docker run --rm psi-artifact ./scripts/bench.sh --dry-run table2    # print the commands
docker run --rm -v "$PWD/results:/artifact/results" \
  psi-artifact ./scripts/bench.sh table3
```

To summarize again later, run
`python3 scripts/summarize.py results/<dir>` on the host or in the container.
`python3 scripts/compare.py results/<dir>` prints the means next to the
values reported in the paper.

### LAN and WAN profiles

`scripts/netem.sh` can shape the container's own loopback interface, so the
host's network configuration is not changed. The container runs as root, so
`sudo` is not needed, but it needs the `NET_ADMIN` capability and the host
kernel needs the `sch_netem` module (`sudo modprobe sch_netem` on the host):

```sh
docker run --rm --cap-add NET_ADMIN -v "$PWD/results:/artifact/results" \
  psi-artifact bash -c \
  './scripts/netem.sh apply wan && ./scripts/bench.sh --network wan table5 table6'
```

The shaping ends with the container, so `netem.sh clear` is not needed.

Timings measured in a container are close to bare-metal runs on the same
machine, but the numbers in the paper were measured on bare metal. Use the
same host and the same thread count when comparing configurations.

## Two machines

Use host networking so that the protocol ports are reachable from the other
machine (`PORT + 2i`, and `PORT + 2i + 1` for DensePSI+ and SparsePSI; `PORT` defaults to
`20000`). With `--network host`, `netem.sh` shapes the host's interface, so
apply it on the host as described in [`bench/README.md`](../bench/README.md). Start the server first:

```sh
# Server host
docker run --rm --network host -v "$PWD/results:/artifact/results" \
  psi-artifact ./scripts/bench.sh --role server --network wan table5
# Client host
docker run --rm --network host -v "$PWD/results:/artifact/results" \
  psi-artifact ./scripts/bench.sh --role client --peer SERVER_IP --network wan table5
```

Copy the server's results directory to the client host and summarize both:

```sh
python3 scripts/summarize.py results/<client-dir> results/<server-dir>
```

## Saving the image

To archive the exact image, for example next to the source on Zenodo:

```sh
docker save psi-artifact | gzip > psi-artifact-image.tar.gz
# later, on another machine
docker load < psi-artifact-image.tar.gz
```
