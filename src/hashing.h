#pragma once

#include "defines.h"
#if PSI_MODE_SPARSE
#include "sparse_protocol.h"
#endif
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <iostream>
#include <limits>
#include <queue>
#include <random>
#include <stdexcept>
#include <unordered_map>
#include <vector>

struct hash_state {
    size_t nhashfuns;
    size_t inbitlen;
    size_t addrbitlen;
    size_t outbitlen;
    size_t nbins;
    size_t maxbinsize;
    std::vector<std::vector<uint32_t>> htable;
#if PSI_MODE_SPARSE
    uint32_t permutation_bucket_count = 0;
    std::vector<uint16_t> downstream_permutations;
#endif

    // 64-bit so DensePSI(+) domains may exceed 32 bits.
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

    // The low address bits name the hash function, so the identifier splits
    // into addrbitlen - log2(k) bin bits and outbitlen in-bin bits.
    if (inbitlen != addrbitlen + outbitlen - nhashbit)
        throw std::invalid_argument(
            "bit lengths must satisfy inbitlen = addrbitlen + outbitlen - "
            "log2(nhashfuns), i.e. -o = -i - -a + log2(-h)");

#if !PSI_MODE_SPARSE
    hs.htable = std::vector<std::vector<uint32_t>>(
        hs.nhashfuns, std::vector<uint32_t>(1 << outbitlen, 0));
    std::mt19937 rng(UINT32_C(19260817));
    // last bit of address is preserved
    std::uniform_int_distribution<uint16_t> dist(
        0, (1 << (addrbitlen - nhashbit)) - 1);

    // use PRF as Hash function
    for (size_t i = 0; i < nhashfuns; ++i) {
        for (size_t j = 0; j < (1 << outbitlen); ++j) {
            hs.htable[i][j] = dist(rng);
        }
    }
#endif

#if PSI_MODE_SPARSE
    assert(inbitlen > 0 && inbitlen <= 32);
#else
    // Wide-identifier support: DensePSI and DensePSI+
    // accept input domains of up to 36 bits.
    if (inbitlen == 0 || inbitlen > 36 || outbitlen >= 31)
        throw std::invalid_argument("unsupported input or in-bin bit length");
#endif
    assert(outbitlen <= inbitlen);
    const uint64_t domain_mask = (uint64_t{1} << inbitlen) - 1U;
    const uint64_t low_mask = (uint64_t{1} << outbitlen) - 1U;
    hs.xh_mask = domain_mask & ~low_mask;
    hs.xl_mask = static_cast<uint32_t>(low_mask);

    return hs;
}

#if PSI_MODE_SPARSE
void install_sparse_downstream_permutations(
    hash_state &hs, sparse_downstream_permutations permutations) {
    validate_sparse_downstream_permutations(permutations);
    const size_t expected_length = size_t{1} << hs.outbitlen;
    const size_t expected_bucket_count = hs.nbins / hs.nhashfuns;
    if (hs.nhashfuns != kSparseDownstreamChoices ||
        permutations.table_length != expected_length ||
        permutations.bucket_count != expected_bucket_count) {
        throw std::invalid_argument(
            "sparse public permutations do not match hash geometry");
    }
    hs.permutation_bucket_count = permutations.bucket_count;
    hs.downstream_permutations = std::move(permutations.forward);
}
#endif

// psi_element_t is 64-bit for DensePSI(+), so identifiers
// wider than 32 bits are hashed without truncation (see defines.h).
void hash(const hash_state &hs, const psi_element_t &element, uint32_t &address,
          uint32_t &value, const uint32_t &nhashfun) {
    // check if element overflows
    assert(static_cast<uint64_t>(element) <
           (uint64_t{1} << hs.inbitlen));

    uint32_t xh = (element & hs.xh_mask) >> hs.outbitlen;
    uint32_t xl = element & hs.xl_mask;

#if PSI_MODE_SPARSE
    if (nhashfun >= kSparseDownstreamChoices ||
        hs.permutation_bucket_count == 0) {
        throw std::logic_error("sparse downstream permutations not installed");
    }
    const size_t table_length = size_t{1} << hs.outbitlen;
    const size_t offset =
        (static_cast<size_t>(nhashfun) * table_length + xl) *
        hs.permutation_bucket_count;
    address =
        hs.downstream_permutations.at(offset + xh) * hs.nhashfuns + nhashfun;
#else
    address = (xh ^ hs.htable[nhashfun][xl]) * hs.nhashfuns + nhashfun;
#endif
    value = xl;
}

psi_element_t hash_inverse(const hash_state &hs, const uint32_t &address,
                      const uint32_t &value) {
    uint32_t nhashfun = address % hs.nhashfuns;
    uint32_t xl = value;
#if PSI_MODE_SPARSE
    if (nhashfun >= kSparseDownstreamChoices ||
        hs.permutation_bucket_count == 0) {
        throw std::logic_error("sparse downstream permutations not installed");
    }
    const uint32_t image = address / hs.nhashfuns;
    const size_t table_length = size_t{1} << hs.outbitlen;
    const size_t offset =
        (static_cast<size_t>(nhashfun) * table_length + xl) *
        hs.permutation_bucket_count;
    uint32_t xh = 0;
    while (xh < hs.permutation_bucket_count &&
           hs.downstream_permutations.at(offset + xh) != image) {
        ++xh;
    }
    if (xh == hs.permutation_bucket_count)
        throw std::logic_error("invalid sparse permutation image");
#else
    uint32_t xh = (address / hs.nhashfuns) ^ hs.htable[nhashfun][xl];
#endif
    return (static_cast<psi_element_t>(xh) << hs.outbitlen) | xl;
}

#if PSI_MODE_SPARSE

struct universe_compression_result {
    std::vector<uint32_t> hashes;
    std::vector<uint64_t> fingerprints;
    size_t max_augmenting_search;
};

universe_compression_result universe_compress(
    const std::vector<uint64_t> &elements, const uint32_t &mask,
    const sparse_public_seed &public_seed) {
    std::vector<std::array<uint32_t, kSparseCompressionChoices>> locations(
        elements.size());
#pragma omp parallel for schedule(static)
    for (size_t item = 0; item < elements.size(); ++item) {
        locations[item] =
            sparse_location_hashes(elements[item],
                                   public_seed.location_hash_seed);
        for (uint32_t &location : locations[item])
            location &= mask;
    }

    const uint64_t unassigned = std::numeric_limits<uint64_t>::max();
    std::unordered_map<uint32_t, size_t> occupant;
    occupant.reserve(elements.size());
    std::vector<uint64_t> assignment(elements.size(), unassigned);
    std::vector<uint32_t> seen_item(elements.size(), 0);
    uint32_t search_id = 0;
    size_t max_augmenting_search = 0;

    for (size_t new_item = 0; new_item < elements.size(); ++new_item) {
        bool directly_assigned = false;
        for (size_t k = 0; k < kSparseCompressionChoices; ++k) {
            const uint32_t position = locations[new_item][k];
            if (!occupant.contains(position)) {
                occupant[position] = new_item;
                assignment[new_item] = position;
                directly_assigned = true;
                break;
            }
        }
        if (directly_assigned) {
            max_augmenting_search =
                std::max(max_augmenting_search, size_t{1});
            continue;
        }

        if (++search_id == 0) {
            std::fill(seen_item.begin(), seen_item.end(), 0);
            search_id = 1;
        }

        std::queue<size_t> frontier;
        frontier.push(new_item);
        seen_item[new_item] = search_id;
        std::unordered_map<uint32_t, size_t> parent_item_for_position;
        parent_item_for_position.reserve(16);
        uint64_t free_position = unassigned;
        size_t searched_items = 0;

        while (!frontier.empty() && free_position == unassigned) {
            const size_t item = frontier.front();
            frontier.pop();
            ++searched_items;
            for (size_t k = 0; k < kSparseCompressionChoices; ++k) {
                const uint32_t position = locations[item][k];
                if (!parent_item_for_position.emplace(position, item).second)
                    continue;
                const auto existing = occupant.find(position);
                if (existing == occupant.end()) {
                    free_position = position;
                    break;
                }
                if (seen_item[existing->second] != search_id) {
                    seen_item[existing->second] = search_id;
                    frontier.push(existing->second);
                }
            }
        }

        max_augmenting_search =
            std::max(max_augmenting_search, searched_items);
        if (free_position == unassigned)
            throw std::runtime_error(
                "exact sparse universe compression has no feasible mapping");

        uint32_t position = static_cast<uint32_t>(free_position);
        while (true) {
            const size_t item = parent_item_for_position.at(position);
            const uint64_t old_position = assignment[item];
            if (old_position != unassigned)
                occupant.erase(static_cast<uint32_t>(old_position));
            occupant[position] = item;
            assignment[item] = position;
            if (old_position == unassigned)
                break;
            position = static_cast<uint32_t>(old_position);
        }
    }

    universe_compression_result result;
    result.hashes.resize(elements.size());
    result.fingerprints.resize(elements.size());
    // Preserve source order so each output position remains visibly paired
    // with the fingerprint of the same server item.
    for (size_t item = 0; item < elements.size(); ++item) {
        if (assignment[item] == unassigned)
            throw std::logic_error(
                "exact sparse universe compression lost an item");
        result.hashes[item] = static_cast<uint32_t>(assignment[item]);
        result.fingerprints[item] =
            sparse_fingerprint(elements[item], public_seed);
    }
    result.max_augmenting_search = max_augmenting_search;
    return result;
}

struct query_t {
    uint32_t index;
    uint32_t hash;
    uint64_t fingerprint;
};

std::vector<query_t>
construct_query_candidates(const std::vector<uint64_t> &elements,
                           const uint32_t &mask,
                           const sparse_public_seed &public_seed) {
    std::vector<query_t> candidates;
    candidates.reserve(elements.size() * kSparseCompressionChoices);

    for (uint32_t i = 0; i < elements.size(); ++i) {
        const uint64_t &value = elements[i];

        uint64_t fp = sparse_fingerprint(value, public_seed);
        std::array<uint32_t, kSparseCompressionChoices> locations =
            sparse_location_hashes(value, public_seed.location_hash_seed);

        for (uint32_t k = 0; k < kSparseCompressionChoices; ++k) {
            const uint32_t h = locations[k] & mask;
            candidates.push_back(
                (query_t){.index = i, .hash = h, .fingerprint = fp});
        }
    }
    return candidates;
}

#endif
