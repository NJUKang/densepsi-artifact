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
