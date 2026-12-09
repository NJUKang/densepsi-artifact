# Vendored dependencies

This directory vendors third-party source code so that compilation does not
depend on Git submodules or network downloads. Copyright notices and license
texts remain with the corresponding source trees:

- **Microsoft SEAL** (4.1.2, commit `7a931d55ba84a40b85938f6ca3ac206f18654093`
  of https://github.com/microsoft/SEAL): MIT license, see `SEAL/LICENSE` and
  `SEAL/NOTICE`.
- **ABY** (commit `d8e69414d091cafc007e65a03ef30768ebaf723d` of
  https://github.com/encryptogroup/ABY): LGPL-3.0, see `ABY/LICENSE`.
- **ENCRYPTO_utils** (commit `fd0efb26c28556ca9d6c1643bcbe2de7e070fefb`, the
  ABY submodule): LGPL-3.0, see `ABY/extern/ENCRYPTO_utils/LICENSE`.
- **OTExtension** (commit `2057fb0d4cfd39674e7813bc98d6d0a863138fc4`, the ABY
  submodule): LGPL-3.0, see `ABY/extern/OTExtension/LICENSE`.
- **RELIC** (0.5.0, as vendored by ENCRYPTO_utils): Apache-2.0 or LGPL-2.1, see
  `ABY/extern/ENCRYPTO_utils/extern/relic/LICENSE` and `COPYRIGHT`.

The required ABY compatibility header
`ABY/src/abycore/ot/arithmtmasking.h` carries its own
AGPL-3.0-or-later notice, which is retained verbatim.

## Local modifications

Two files of ENCRYPTO_utils are modified; `ctest` covers both changes:

- `ABY/extern/ENCRYPTO_utils/src/ENCRYPTO_utils/crypto/crypto.cpp`: counter-prefixed hashing uses
  per-call scratch storage instead of the shared `sha_hash_buf`, because the
  two Base OT directions hash on one crypto instance concurrently and the
  shared buffer corrupted digests (test: `tests/crypto_hash_test.cpp` in the
  repository root).
- `ABY/extern/ENCRYPTO_utils/src/ENCRYPTO_utils/channel.cpp`: `channel::is_alive()` reads the FIN flag
  before checking the receive queue, so a channel is never reported closed
  while a payload that arrived just before FIN is still unread (test:
  `tests/channel_fin_test.cpp`, which also checks concurrent draining).
