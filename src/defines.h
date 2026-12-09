#pragma once

#ifndef PSI_MODE
#define PSI_MODE 2
#endif

#define PSI_MODE_NORMAL ((PSI_MODE) == (0))
#define PSI_MODE_2PARTY ((PSI_MODE) == (1))
#define PSI_MODE_SPARSE ((PSI_MODE) == (2))

// enable optimization by default
#ifndef PSI_OPTIMIZE_ONE_HOT
#define PSI_OPTIMIZE_ONE_HOT 1
#endif

#include <cstdint>

// [Rebuttal, Nov 2026] DensePSI and DensePSI+ accept identifiers wider than 32
// bits (up to 36-bit input domains), so their elements are 64-bit. SparsePSI
// hashes 64-bit sources into a compressed 32-bit universe first.
#if PSI_MODE_SPARSE
using psi_element_t = uint32_t;
#else
using psi_element_t = uint64_t;
#endif
