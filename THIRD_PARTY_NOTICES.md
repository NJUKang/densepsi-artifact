# Third-party source notices

The artifact vendors third-party source code so that compilation does not
depend on Git submodules or network downloads. Exact recorded upstream
revisions are listed in `DEPENDENCIES.lock`. Copyright notices and license
texts remain with the corresponding source trees:

- Microsoft SEAL: `extern/SEAL/LICENSE` and `extern/SEAL/NOTICE` (MIT)
- ABY: `extern/ABY/LICENSE` (LGPL-3.0)
- ENCRYPTO_utils: `extern/ABY/extern/ENCRYPTO_utils/LICENSE` (LGPL-3.0)
- OTExtension: `extern/ABY/extern/OTExtension/LICENSE` (LGPL-3.0)
- RELIC: `extern/ABY/extern/ENCRYPTO_utils/extern/relic/LICENSE` and
  `COPYRIGHT` (Apache-2.0 OR LGPL-2.1)

The required ABY compatibility header
`extern/ABY/src/abycore/ot/arithmtmasking.h` carries its own
AGPL-3.0-or-later notice. Its notice is retained verbatim. The license for
the artifact's own code (outside `extern/`) has not been decided yet; these
third-party licenses apply to the vendored components regardless.
