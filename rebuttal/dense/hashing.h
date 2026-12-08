#pragma once

#include "chacha20.h"
#include "defines.h"
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <iostream>
#include <list>
#include <random>
#include <unordered_map>
#include <unordered_set>
#include <vector>

struct hash_state {
    size_t nhashfuns;
    size_t inbitlen;
    size_t addrbitlen;
    size_t outbitlen;
    size_t nbins;
    size_t maxbinsize;
    std::vector<std::vector<uint32_t>> htable;

    uint64_t xh_mask;
    uint32_t xl_mask;
};

int log2_if_power_of_two(uint64_t n) {
    if (n == 0 || (n & (n - 1)) != 0)
        std::abort();

    int x = 0;
    while ((n >>= 1)) {
        x++;
    }

    return x;
}

hash_state create_hash_state(size_t nhashfuns, size_t inbitlen,
                             size_t addrbitlen, size_t outbitlen) {
    hash_state hs;

    hs.nhashfuns = nhashfuns;
    hs.inbitlen = inbitlen;
    hs.addrbitlen = addrbitlen;
    hs.outbitlen = outbitlen;

    hs.nbins = 1 << addrbitlen;
#if PSI_MODE_2PARTY
    hs.maxbinsize = 1 << (outbitlen - 4);
#else
    hs.maxbinsize = 1 << outbitlen;
#endif
    uint32_t nhashbit = log2_if_power_of_two(nhashfuns);

    // last bit of address is hash number
    assert(inbitlen == addrbitlen + outbitlen - nhashbit);

    hs.htable = std::vector<std::vector<uint32_t>>(
        hs.nhashfuns, std::vector<uint32_t>(1 << outbitlen, 0));

    // the magic number can avoid collision
    std::mt19937 rng(19260817);
    // last bit of address is preserved
    std::uniform_int_distribution<uint16_t> dist(
        0, (1 << (addrbitlen - nhashbit)) - 1);

    // use PRF as Hash function
    for (size_t i = 0; i < nhashfuns; ++i) {
        for (size_t j = 0; j < (1 << outbitlen); ++j) {
            hs.htable[i][j] = dist(rng);
        }
    }

    if (inbitlen > 36 || outbitlen >= 31 || inbitlen != addrbitlen + outbitlen - nhashbit)
        throw std::invalid_argument("unsupported benchmark hash dimensions");
    assert(outbitlen <= inbitlen);
    const uint64_t domain_mask = (uint64_t{1} << inbitlen) - 1U;
    const uint64_t low_mask = (uint64_t{1} << outbitlen) - 1U;
    hs.xh_mask = domain_mask & ~low_mask;
    hs.xl_mask = static_cast<uint32_t>(low_mask);

    return hs;
}

void hash(const hash_state &hs, const uint64_t &element, uint32_t &address,
          uint32_t &value, const uint32_t &nhashfun) {
    // check if element overflows
    assert(static_cast<uint64_t>(element) <
           (uint64_t{1} << hs.inbitlen));

    uint32_t xh = (element & hs.xh_mask) >> hs.outbitlen;
    uint32_t xl = element & hs.xl_mask;

    address = (xh ^ hs.htable[nhashfun][xl]) * hs.nhashfuns + nhashfun;
    value = xl;
}

uint64_t hash_inverse(const hash_state &hs, const uint32_t &address,
                      const uint32_t &value) {
    uint32_t nhashfun = address % hs.nhashfuns;
    uint32_t xl = value;
    uint32_t xh = (address / hs.nhashfuns) ^ hs.htable[nhashfun][xl];
    return (uint64_t{xh} << hs.outbitlen) | xl;
}

const uint32_t K = 3;
const uint64_t KEY_HASH[] = {16994236032191730577ULL, 16994236032111730578ULL,
                             16994236023191730579ULL};
const uint64_t KEY_FP = 16994236032191730511ULL;

// 定义存储条目
struct CuckooEntry {
    uint64_t original_val;
    uint32_t fingerprint;
};

std::pair<std::vector<uint32_t>, std::vector<uint32_t>>
universe_compress(const std::vector<uint64_t> &elements, const uint32_t &mask) {
    const int MAX_ITER = 512;

    // table 存储：hash_val -> {原始值, 指纹}
    // 使用 unordered_map 模拟离散的插槽，处理大范围 mask 时的稀疏分布
    std::unordered_map<uint32_t, CuckooEntry> table;

    std::mt19937 rng(19260817);
    std::uniform_int_distribution<uint32_t> dist(0, K - 1);

    for (const uint64_t x : elements) {
        uint64_t curr_x = x;
        uint32_t curr_fp = chacha20_fingerprint(x, KEY_FP);
        bool success = false;

        for (int t = 0; t < MAX_ITER; ++t) {
            std::vector<uint32_t> hs(K);

            for (uint32_t k = 0; k < K; ++k) {
                hs[k] = chacha20_fingerprint(curr_x, KEY_HASH[k]) & mask;

                // 1. 尝试直接插入
                if (table.find(hs[k]) == table.end()) {
                    table[hs[k]] = {curr_x, curr_fp};
                    success = true;
                    break;
                }
            }

            if (success) {
                break;
            }

            // 2. Cuckoo 踢出逻辑
            uint32_t curr_h = hs[dist(rng)];
            // If collision, evict and try to re-insert
            CuckooEntry evicted = table[curr_h];
            table[curr_h] = {curr_x, curr_fp};

            curr_x = evicted.original_val;
            curr_fp = evicted.fingerprint;
        }

        if (!success) {
            std::cout << "Fatal: Cuckoo hashing insertion failed after "
                      << MAX_ITER << " iterations.\n"
                      << std::endl;
            std::abort();
        }
    }

    // 3. 整理结果：导出为 [hash, fingerprint] 对数组
    std::vector<uint32_t> hashes;
    hashes.reserve(elements.size());
    std::vector<uint32_t> fps;
    fps.reserve(elements.size());
    for (auto const &[h_val, entry] : table) {
        hashes.push_back(h_val);
        fps.push_back(entry.fingerprint);
    }

    return std::make_pair(hashes, fps);
}

struct query_t {
    uint32_t index;
    uint32_t hash;
    uint32_t fingerprint;
};

std::vector<std::vector<query_t>>
construct_queries(const std::vector<uint64_t> &elements, const uint32_t &mask,
                  const uint32_t &max_queries) {
    // perform a simple hash
    std::list<query_t> array;
    std::vector<uint32_t> hashes;
    hashes.reserve(elements.size() * K);

    for (uint32_t i = 0; i < elements.size(); ++i) {
        const uint64_t &value = elements[i];

        uint32_t fp = chacha20_fingerprint(value, KEY_FP);

        for (uint32_t k = 0; k < K; ++k) {
            uint32_t h = chacha20_fingerprint(value, KEY_HASH[k]) & mask;
            hashes.push_back(h);
            array.push_back(
                (query_t){.index = i, .hash = h, .fingerprint = fp});
        }
    }

    std::sort(hashes.begin(), hashes.end());

    // count max duplicate element times
    uint32_t max_duplicate = 0;
    for (size_t i = 0, j = 0; i < hashes.size(); i = j) {
        uint32_t current_duplicate = 0;
        while (j < hashes.size() && hashes[i] == hashes[j]) {
            current_duplicate++;
            j++;
        }
        if (current_duplicate > max_duplicate)
            max_duplicate = current_duplicate;
    }

    std::cout << "max queries = " << max_queries << std::endl;
    std::cout << "max duplicates = " << max_duplicate << std::endl;

    if (max_duplicate > max_queries) {
        std::cerr << "Fatal: max duplicate element times exceeds max queries."
                  << std::endl;
        std::abort();
    }

    // Split occurrences across fixed, balanced executions.  Each execution
    // contains a table position at most once.
    std::vector<std::vector<query_t>> queries(max_queries);
    std::vector<std::unordered_set<uint32_t>> used_hashes(max_queries);
    for (const query_t &query : array) {
        size_t selected = max_queries;
        for (size_t i = 0; i < max_queries; ++i) {
            if (!used_hashes[i].contains(query.hash) &&
                (selected == max_queries ||
                 queries[i].size() < queries[selected].size())) {
                selected = i;
            }
        }
        if (selected == max_queries) {
            std::cerr << "Fatal: unable to schedule duplicate query."
                      << std::endl;
            std::abort();
        }
        queries[selected].push_back(query);
        used_hashes[selected].insert(query.hash);
    }

    return queries;
}
