#include <array>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "cuckoo_hashing.h"
#include "sparse_protocol.h"

namespace {

void check(bool condition, const std::string &message) {
    if (!condition)
        throw std::runtime_error(message);
}

template <typename Callable>
void check_throws(Callable &&callable, const std::string &message) {
    try {
        callable();
    } catch (const std::exception &) {
        return;
    }
    throw std::runtime_error(message);
}

sparse_public_seed test_seed() {
    sparse_public_seed seed{
        .coefficient_low = UINT64_C(123456789),
        .coefficient_high = UINT64_C(987654321),
        .offset = UINT64_C(42424242),
    };
    for (size_t i = 0; i < seed.location_hash_seed.size(); ++i) {
        seed.location_hash_seed[i] = static_cast<uint8_t>(0xffU - i);
        seed.downstream_permutation_seed[i] = static_cast<uint8_t>(i);
    }
    return seed;
}

void test_seed_and_fingerprints() {
    const sparse_public_seed seed = test_seed();
    const auto wire = serialize_sparse_public_seed(seed);
    check(deserialize_sparse_public_seed(wire) == seed,
          "public-seed wire round trip failed");

    const auto locations =
        sparse_location_hashes(UINT64_C(0x0123456789abcdef),
                               seed.location_hash_seed);
    check(locations ==
              sparse_location_hashes(UINT64_C(0x0123456789abcdef),
                                     seed.location_hash_seed),
          "location random-oracle replay is not deterministic");
    check(locations !=
              sparse_location_hashes(UINT64_C(0x0123456789abcdee),
                                     seed.location_hash_seed),
          "location random-oracle did not separate inputs");

    std::vector<uint64_t> tags;
    for (uint64_t input = 0; input < 10000; ++input) {
        const uint64_t tag = sparse_fingerprint(input, seed);
        check(tag >= 1 && tag <= kSparseFingerprintPrime,
              "fingerprint is outside the nonzero field encoding");
        tags.push_back(tag);
    }
    std::sort(tags.begin(), tags.end());
    check(std::adjacent_find(tags.begin(), tags.end()) == tags.end(),
          "unexpected collision in deterministic fingerprint test vector");

    auto invalid_wire = wire;
    invalid_wire[3] = 1;
    check_throws([&]() { deserialize_sparse_public_seed(invalid_wire); },
                 "wire-version validation did not reject bad input");
}

void test_rejection_sampling_and_masks() {
    const std::array<uint64_t, 2> words{15, 7};
    size_t next = 0;
    const uint64_t sampled = rejection_sample_below(
        10, [&]() { return words.at(next++); });
    check(sampled == 7 && next == 2,
          "rejection sampler did not reject an out-of-range word");

    sparse_csprng rng;
    const std::vector<uint64_t> masks =
        generate_nonzero_sparse_masks(4096, 257, rng);
    for (const uint64_t mask : masks)
        check(mask > 0 && mask < 257,
              "CSPRNG mask is zero or outside the modulus");
}

hash_state test_hash_state() {
    hash_state state = create_hash_state(2, 8, 5, 4);
    install_sparse_downstream_permutations(
        state, generate_sparse_downstream_permutations(
                   16, 16, test_seed().downstream_permutation_seed));
    return state;
}

void test_public_permutations_and_hash_inverse() {
    const sparse_public_seed seed = test_seed();
    const sparse_downstream_permutations first =
        generate_sparse_downstream_permutations(
            16, 16, seed.downstream_permutation_seed);
    const sparse_downstream_permutations replay =
        generate_sparse_downstream_permutations(
            16, 16, seed.downstream_permutation_seed);
    check(first.forward == replay.forward,
          "public-seed permutation replay is not deterministic");
    check(first.forward.size() == 2U * 16U * 16U,
          "public permutation table has the wrong size");
    validate_sparse_downstream_permutations(first);

    const size_t choice_zero = first.slice_offset(0, 0);
    const size_t choice_one = first.slice_offset(1, 0);
    check(!std::equal(first.forward.begin() + choice_zero,
                      first.forward.begin() + choice_zero + 16,
                      first.forward.begin() + choice_one),
          "domain separation reused a permutation across choices");

    sparse_downstream_permutations invalid = first;
    invalid.forward[1] = invalid.forward[0];
    check_throws(
        [&]() { validate_sparse_downstream_permutations(invalid); },
        "permutation validation did not reject a duplicate image");

    const hash_state state = test_hash_state();
    for (uint32_t element = 0; element < 256; ++element) {
        for (uint32_t choice = 0; choice < 2; ++choice) {
            uint32_t address = 0;
            uint32_t value = 0;
            hash(state, element, address, value, choice);
            check(hash_inverse(state, address, value) == element,
                  "permutation hash/inverse round trip failed");
        }
    }
}

void test_exact_two_choice_routing() {
    const std::vector<std::array<uint32_t, 2>> augmenting_case{
        {0, 1}, {0, 2}, {0, 2}};
    const auto assignment =
        orient_two_choice_items(augmenting_case, 3, 1);
    check(assignment.size() == augmenting_case.size(),
          "augmenting-path routing lost an item");
    std::array<size_t, 3> loads{};
    for (size_t item = 0; item < assignment.size(); ++item) {
        check(assignment[item] == augmenting_case[item][0] ||
                  assignment[item] == augmenting_case[item][1],
              "item was assigned outside its endpoints");
        ++loads[assignment[item]];
    }
    check(loads == std::array<size_t, 3>{1, 1, 1},
          "augmenting path did not find the feasible perfect orientation");

    const std::vector<std::array<uint32_t, 2>> six_identical(
        6, std::array<uint32_t, 2>{0, 1});
    const auto six_assignment =
        orient_two_choice_items(six_identical, 2, 3);
    std::array<size_t, 2> six_loads{};
    for (const size_t bucket : six_assignment)
        ++six_loads[bucket];
    check(six_loads == std::array<size_t, 2>{3, 3},
          "six identical candidates must fill both beta=3 buckets");

    const std::vector<std::array<uint32_t, 2>> seven_identical(
        7, std::array<uint32_t, 2>{0, 1});
    check_throws(
        [&]() { orient_two_choice_items(seven_identical, 2, 3); },
        "seven identical candidates must exceed two beta=3 buckets");
}

void test_preassigned_execution_tables() {
    const hash_state state = test_hash_state();
    const query_t candidate{.index = 9, .hash = 37, .fingerprint = 99};
    const std::vector<query_t> six(6, candidate);
    const sparse_query_routing routing =
        route_sparse_query_candidates(state, six, 3);
    check(routing.max_compressed_multiplicity == 6,
          "routing did not report compressed multiplicity six");
    check(routing.execution_tables.size() == 3,
          "routing did not produce beta=3 tables");
    size_t occupied = 0;
    for (const auto &table : routing.execution_tables) {
        size_t execution_occupied = 0;
        for (const auto &entry : table) {
            if (entry.value != DUMMY) {
                ++occupied;
                ++execution_occupied;
                check(entry.data.index == candidate.index &&
                          entry.data.fingerprint == candidate.fingerprint,
                      "preassigned entry lost its query payload");
            }
        }
        check(execution_occupied == 2,
              "six identical candidates should balance 2/2/2");
    }
    check(occupied == 6, "preassigned tables lost candidate occurrences");

    const std::vector<query_t> seven(7, candidate);
    check_throws(
        [&]() { route_sparse_query_candidates(state, seven, 3); },
        "multiplicity seven must be rejected before routing");
}

void test_exact_universe_mapping() {
    const sparse_public_seed seed = test_seed();
    std::vector<uint64_t> elements;
    for (uint64_t i = 0; i < 20; ++i)
        elements.push_back(UINT64_C(0x9e3779b97f4a7c15) * (i + 1));
    const universe_compression_result compression =
        universe_compress(elements, 63, seed);
    check(compression.hashes.size() == elements.size(),
          "exact universe mapping lost server elements");
    std::vector<uint32_t> positions = compression.hashes;
    std::sort(positions.begin(), positions.end());
    check(std::adjacent_find(positions.begin(), positions.end()) ==
              positions.end(),
          "exact universe mapping reused a capacity-one position");
    for (size_t i = 0; i < compression.hashes.size(); ++i) {
        bool is_candidate = false;
        const auto locations =
            sparse_location_hashes(elements[i], seed.location_hash_seed);
        for (size_t choice = 0; choice < kSparseCompressionChoices;
             ++choice) {
            const uint32_t candidate = locations[choice] & 63U;
            is_candidate |= compression.hashes[i] == candidate;
        }
        check(is_candidate,
              "universe mapping assigned an item outside its candidates");
        check(compression.fingerprints[i] ==
                  sparse_fingerprint(elements[i], seed),
              "universe mapping fingerprint lost its item association");
    }
}

} // namespace

int main() {
    try {
        test_seed_and_fingerprints();
        test_rejection_sampling_and_masks();
        test_public_permutations_and_hash_inverse();
        test_exact_two_choice_routing();
        test_preassigned_execution_tables();
        test_exact_universe_mapping();
        std::cout << "[ok] sparse protocol unit tests" << std::endl;
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "[error] " << error.what() << std::endl;
        return 1;
    }
}
