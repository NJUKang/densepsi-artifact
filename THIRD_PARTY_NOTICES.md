# Third-party source notices

The repository vendors third-party source code so that compilation does not
depend on Git submodules or network downloads. The exact upstream commits are
listed in `DEPENDENCIES.lock`. Copyright notices and license texts remain with
the corresponding source trees:

- **Microsoft SEAL** (4.1.2, commit `7a931d5`): MIT license, see
  `extern/SEAL/LICENSE` and `extern/SEAL/NOTICE`.
- **ABY** (commit `d8e6941`): LGPL-3.0, see `extern/ABY/LICENSE`.
- **ENCRYPTO_utils** (commit `fd0efb2`): LGPL-3.0, see
  `extern/ABY/extern/ENCRYPTO_utils/LICENSE`.
- **OTExtension** (commit `2057fb0`): LGPL-3.0, see
  `extern/ABY/extern/OTExtension/LICENSE`.
- **RELIC** (0.5.0, as vendored by ENCRYPTO_utils): Apache-2.0 or LGPL-2.1, see
  `extern/ABY/extern/ENCRYPTO_utils/extern/relic/LICENSE` and `COPYRIGHT`.

The required ABY compatibility header
`extern/ABY/src/abycore/ot/arithmtmasking.h` carries its own
AGPL-3.0-or-later notice, which is retained verbatim.

## Local modifications

Two files of ENCRYPTO_utils are modified; `ctest` covers both changes:

- `src/ENCRYPTO_utils/crypto/crypto.cpp`: counter-prefixed hashing uses
  per-call scratch storage instead of the shared `sha_hash_buf`, because the
  two Base OT directions hash on one crypto instance concurrently and the
  shared buffer corrupted digests (test: `tests/crypto_hash_test.cpp`).
- `src/ENCRYPTO_utils/channel.cpp`: `channel::is_alive()` reads the FIN flag
  before checking the receive queue, so a channel is never reported closed
  while a payload that arrived just before FIN is still unread (test:
  `tests/channel_fin_test.cpp`, which also checks concurrent draining).
