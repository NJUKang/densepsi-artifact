#pragma once

#include "defines.h"
#include "hashing.h"
#include <iostream>

#if PSI_MODE_2PARTY

std::vector<std::vector<uint16_t>>
simple_hash(const hash_state &hs, const std::span<uint64_t> &elements) {
    std::vector<std::vector<uint16_t>> table(
        hs.nbins, std::vector<uint16_t>(hs.maxbinsize, 0));

#pragma omp parallel for
    for (uint32_t i = 0; i < hs.nhashfuns; ++i) {
        uint32_t address, value;
        for (const auto &x : elements) {
            hash(hs, x, address, value, i);
            table[address][value / 16] |= (1 << (value % 16));
        }
    }

    return table;
}

#elif PSI_MODE_SPARSE

std::vector<std::vector<uint32_t>>
simple_hash(const hash_state &hs, const std::span<uint32_t> &elements,
            const std::span<uint32_t> &fingerprints) {
    std::vector<std::vector<uint32_t>> table(
        hs.nbins, std::vector<uint32_t>(hs.maxbinsize, 0));

#pragma omp parallel for
    for (uint32_t i = 0; i < hs.nhashfuns; ++i) {
        uint32_t address, value;
        for (size_t j = 0; j < elements.size(); ++j) {
            hash(hs, elements[j], address, value, i);
            table[address][value] = static_cast<uint32_t>(fingerprints[j]);
        }
    }

    return table;
}

#else

std::vector<std::vector<bool>>
simple_hash(const hash_state &hs, const std::span<uint64_t> &elements) {
    std::vector<std::vector<bool>> table(hs.nbins,
                                         std::vector<bool>(hs.maxbinsize, 0));

#pragma omp parallel for
    for (uint32_t i = 0; i < hs.nhashfuns; ++i) {
        uint32_t address, value;
        for (const auto &x : elements) {
            hash(hs, x, address, value, i);
            table[address][value] = 1;
        }
    }

    return table;
}

#endif
