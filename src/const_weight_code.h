#pragma once

#include <stdexcept>

#include <cassert>
#include <cstdint>
#include <vector>

uint32_t n_choose_k(uint32_t n, uint32_t k) {
    if (k > n) {
        return 0;
    }
    uint32_t r = 1;
    for (uint32_t d = 1; d <= k; ++d) {
        r *= n--;
        r /= d;
    }
    return r;
}

uint32_t calculate_encoding_size(uint32_t col_size,
                                 uint32_t hamming_weight = 2) {
    uint64_t encoding_size = hamming_weight;
    while (n_choose_k(encoding_size, hamming_weight) < (col_size)) {
        encoding_size++;
    }
    return encoding_size;
}

std::vector<uint32_t> get_const_weight_codeword(uint32_t encoding_size,
                                                uint32_t hamming_weight,
                                                uint32_t n) {

    std::vector<uint32_t> ans(hamming_weight, 0ULL);

    int32_t remainder = n, k_prime = hamming_weight;
    for (int32_t pointer = encoding_size - 1; pointer >= 0 && k_prime > 0;
         pointer--) {
        if (remainder >= n_choose_k(pointer, k_prime)) {
            ans.at(k_prime - 1) = pointer;
            remainder -= n_choose_k(pointer, k_prime);
            k_prime -= 1;
        }
    }
    return ans;
}

// `0 => 0000011`
// `1 => 0000101`
// `2 => 0000110`
std::vector<uint64_t>
compute_const_weight_looking_up_table(uint32_t encoding_size,
                                      uint32_t hamming_weight) {
    // [Rebuttal, Nov 2026] Validate at run time (asserts are compiled out in
    // Release builds); codes up to 62 bits support wider selector ablations.
    if (encoding_size >= 63 || hamming_weight == 0 ||
        hamming_weight > encoding_size)
        throw std::invalid_argument("unsupported 64-bit constant-weight code");

    std::vector<uint64_t> table;

    uint64_t combination = (1ULL << hamming_weight) - 1;
    uint64_t ending = (1ULL << encoding_size);

    while (combination < ending) {
        table.push_back(combination);

        // use Gosper's hack
        // @see https://zhuanlan.zhihu.com/p/360512296
        uint64_t c = combination;
        uint64_t r = c & -c;
        uint64_t next = c + r;
        combination = (((next ^ c) >> 2) / r) | next;
    }

    return table;
}
