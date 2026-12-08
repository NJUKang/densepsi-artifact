#include "chacha20.h"
#include <algorithm>
#include <cassert>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <omp.h>
#include <random>
#include <unordered_map>
#include <utility>
#include <vector>

// ==========================================
// Configuration & Constants
// ==========================================
#define MAX_ATTEMPTION 500

// ==========================================
// Hashing Utilities
// ==========================================

struct hash_state {
    size_t nhashfuns;
    size_t inbitlen;
    size_t addrbitlen;
    size_t outbitlen;
    size_t nbins;
    size_t maxbinsize;
    std::vector<std::vector<uint32_t>> htable;

    uint32_t xh_mask;
    uint32_t xl_mask;
};

// Helper: Calculate log2 integer
int log2_if_power_of_two(uint64_t n) {
    if (n == 0 || (n & (n - 1)) != 0)
        std::abort();
    int x = 0;
    while ((n >>= 1))
        x++;
    return x;
}

// Create Hash State (mimicking the provided hashing.h)
hash_state create_hash_state(size_t nhashfuns, size_t inbitlen,
                             size_t addrbitlen, size_t outbitlen) {
    hash_state hs;
    hs.nhashfuns = nhashfuns;
    hs.inbitlen = inbitlen;
    hs.addrbitlen = addrbitlen;
    hs.outbitlen = outbitlen;

    hs.nbins = 1ULL << addrbitlen;
    hs.maxbinsize = 1ULL << outbitlen;

    uint32_t nhashbit = log2_if_power_of_two(nhashfuns);

    // Validation based on the formula in original code
    // inbitlen (32) == addrbitlen (14) + outbitlen (19) - nhashbit (1) -> 32
    // == 32. OK.
    assert(inbitlen == addrbitlen + outbitlen - nhashbit);

    hs.htable = std::vector<std::vector<uint32_t>>(
        hs.nhashfuns, std::vector<uint32_t>(1ULL << outbitlen, 0));

    // Seed matches the original code to ensure same distribution logic
    std::mt19937 rng(19260817);
    std::uniform_int_distribution<uint16_t> dist(
        0, (1 << (addrbitlen - nhashbit)) - 1);

    for (size_t i = 0; i < nhashfuns; ++i) {
        for (size_t j = 0; j < (1ULL << outbitlen); ++j) {
            hs.htable[i][j] = dist(rng);
        }
    }

    hs.xh_mask =
        (1ULL << (addrbitlen + outbitlen - nhashbit)) - (1ULL << outbitlen);
    hs.xl_mask = (1ULL << outbitlen) - 1;

    return hs;
}

// Core Hash Function
void hash_func(const hash_state &hs, const uint32_t &element, uint32_t &address,
               uint32_t &value, const uint32_t &nhashfun) {
    // element is 32-bit, fits in inbitlen
    uint32_t xh = (element & hs.xh_mask) >> hs.outbitlen;
    uint32_t xl = element & hs.xl_mask;

    address = (xh ^ hs.htable[nhashfun][xl]) * hs.nhashfuns + nhashfun;
    value = xl;
}

// Hash Inverse
uint32_t hash_inverse(const hash_state &hs, const uint32_t &address,
                      const uint32_t &value) {
    uint32_t nhashfun = address % hs.nhashfuns;
    uint32_t xl = value;
    uint32_t xh = (address / hs.nhashfuns) ^ hs.htable[nhashfun][xl];
    return (xh << hs.outbitlen) | xl;
}

// ==========================================
// Simulation Data Structures
// ==========================================

// Holds the compressed data for an element
struct CompressedElement {
    uint32_t hash_val; // 32-bit compressed hash
    uint32_t fp_val;   // fingerprint
    uint64_t
        actual_val; // Original 64-bit value (for ground truth verification)
};

// Entry in the Server's Simple Hash Table
struct ServerEntry {
    uint32_t fingerprint;
    uint64_t actual;
};

// Entry in the Client's Cuckoo Hash Table
struct CuckooSlot {
    uint32_t value;       // The 'value' (xl) stored in the table
    uint32_t fingerprint; // The payload
    uint64_t actual;      // For ground truth verification
    bool occupied;
};

// ==========================================
// Cuckoo Logic (Client Side)
// ==========================================

bool cuckoo_insert_element(const hash_state &hs, const CompressedElement &input,
                           std::vector<CuckooSlot> &table) {

    // We maintain the state of the element being inserted/bounced
    CompressedElement current = input;

    uint32_t nhashfun = 0;
    uint32_t address, value;

    for (size_t i = 0; i < MAX_ATTEMPTION; ++i) {
        // Calculate position for current element
        hash_func(hs, current.hash_val, address, value, nhashfun);

        if (!table[address].occupied) {
            // Found empty spot
            table[address] = {value, current.fp_val, current.actual_val, true};
            return true;
        }

        // Collision: Evict existing element
        CuckooSlot evicted = table[address];

        // Place current element
        table[address] = {value, current.fp_val, current.actual_val, true};

        // Reconstruct the hash_val of the evicted element using hash_inverse
        // old_element = hash_inverse(address, table[address].first)
        uint32_t evicted_hash_val = hash_inverse(hs, address, evicted.value);

        // Update current to be the evicted element
        current.hash_val = evicted_hash_val;
        current.fp_val = evicted.fingerprint;
        current.actual_val = evicted.actual;

        // Rotate hash function index
        nhashfun = (nhashfun + 1) % hs.nhashfuns;
    }

    // Failed to insert after MAX_ATTEMPTION
    return false;
}

// ==========================================
// Main Simulation
// ==========================================

int main() {
    int threads = 12;
    omp_set_num_threads(threads);

    // 1. Parameters
    size_t nhashfuns = 2;
    size_t inbitlen = 32;
    size_t addrbitlen = 14;
    size_t outbitlen = 19;

    uint64_t N_X = 1ULL << 24; // Server elements (approx 16.7 million)
    int T = 1000000;           // Loop count
    int N_Y = 8192;            // Client elements per loop

    std::cout << "=== PSI False Positive Rate Simulation ===" << std::endl;
    std::cout << "Server Elements (N_X): " << N_X << std::endl;
    std::cout << "Client Elements (N_Y): " << N_Y << " per loop" << std::endl;
    std::cout << "Iterations (T): " << T << std::endl;

    // 2. Initialize Hash State
    hash_state hs =
        create_hash_state(nhashfuns, inbitlen, addrbitlen, outbitlen);

    // 3. Generate Server Data & Populate Simple Hash Table
    std::cout
        << "[Step 1] Generating Server Data and populating Simple Hash Table..."
        << std::endl;

    // NOTE: A dense 2D vector would be [16384][524288], which consumes ~32GB+
    // RAM. We use a vector of unordered_maps to represent the sparse table
    // efficiently. Outer vector index = address (0..16383) Map key = value
    // (0..524287), Map value = ServerEntry
    std::vector<std::unordered_map<uint32_t, ServerEntry>> server_table(
        hs.nbins);

    std::mt19937_64 rng(42); // Seed for reproducibility
    std::uniform_int_distribution<uint64_t> dist_elem; // 0 to 2^64-1

    uint64_t key_hash = 16994236032191730577ULL;
    uint64_t key_fp = 16994236032191730511ULL;

    for (uint64_t i = 0; i < N_X; ++i) {
        uint64_t elem = dist_elem(rng);
        uint32_t h = chacha20_fingerprint(elem, key_hash);
        uint32_t f = chacha20_fingerprint(elem, key_fp);

        // Simple Hash Insertion (PSI_MODE_SPARSE logic)
        // Insert into ALL hash locations derived from the hash functions
        for (uint32_t k = 0; k < hs.nhashfuns; ++k) {
            uint32_t addr, val;
            hash_func(hs, h, addr, val, k);

            // NOTE: Simple hashing overwrites if collision occurs at
            // [addr][val]
            server_table[addr][val] = {f, elem};
        }

        if (i % (N_X / 10) == 0 && i > 0)
            std::cout << "  Progress: " << (i * 100 / N_X) << "%" << "\r"
                      << std::flush;
    }
    std::cout << "  Server Table Ready.                  " << std::endl;

    // 4. Simulation Loop
    std::cout << "[Step 2] Running Client Simulation (" << T << " loops)..."
              << std::endl;

    long long total_queries = 0;
    long long total_matches_protocol = 0; // Protocol said "Yes"
    long long total_matches_actual = 0;   // Ground truth was "Yes"
    long long total_false_positives = 0; // Protocol "Yes" but Ground Truth "No"

#pragma omp parallel for reduction(+ : total_queries, total_matches_protocol,  \
                                       total_matches_actual,                   \
                                       total_false_positives)
    for (int t = 0; t < T; ++t) {
        // Generate Client Data for this round
        std::vector<CompressedElement> client_elements;
        client_elements.reserve(N_Y);
        // Seed for reproducibility
        std::mt19937_64 rng(998244353 + t);
        for (int i = 0; i < N_Y; ++i) {
            uint64_t elem = dist_elem(rng);
            client_elements.push_back({chacha20_fingerprint(elem, key_hash),
                                       chacha20_fingerprint(elem, key_fp),
                                       elem});
        }

        // Insert into Client Cuckoo Table
        std::vector<CuckooSlot> cuckoo_table(hs.nbins, {0, 0, 0, false});
        for (const auto &item : client_elements) {
            // If insert fails (stash needed), we ignore it for FPR stats
            // as it wouldn't be sent in the table structure.
            cuckoo_insert_element(hs, item, cuckoo_table);
        }

        // Perform Intersection Check (Server side logic)
        // Server iterates over the received Cuckoo Table buckets
        for (size_t addr = 0; addr < cuckoo_table.size(); ++addr) {
            if (cuckoo_table[addr].occupied) {
                total_queries++; // One query per occupied bucket

                uint32_t client_val = cuckoo_table[addr].value;
                uint32_t client_fp = cuckoo_table[addr].fingerprint;
                uint64_t client_actual = cuckoo_table[addr].actual;

                // Check 1: Does the address/value exist in Server Table?
                auto it = server_table[addr].find(client_val);
                if (it != server_table[addr].end()) {
                    // Check 2: Do fingerprints match?
                    uint32_t server_fp = it->second.fingerprint;

                    if (server_fp == client_fp) {
                        total_matches_protocol++;

                        // Check 3: Is it a True Positive? (Ground Truth)
                        uint64_t server_actual = it->second.actual;
                        if (server_actual == client_actual) {
                            total_matches_actual++;
                        } else {
                            total_false_positives++;
                        }
                    }
                } else {
                    if (client_fp == 0) {
                        total_matches_protocol++;
                        total_false_positives++;
                    }
                }
            }
        }

        // if (t % 1000 == 0 && t > 0) {
        //     std::cout << "  Round " << t << " completed..." << "\r"
        //               << std::flush;
        // }
    }
    std::cout << "  Simulation Finished.                  " << std::endl;

    // 5. Results
    std::cout << "\n=== Results ===" << std::endl;
    std::cout << "Total Queries (Client Elements Sent): " << total_queries
              << std::endl;
    std::cout << "Protocol Matches (Fingerprints matched): "
              << total_matches_protocol << std::endl;
    std::cout << "Actual Matches (True Positives): " << total_matches_actual
              << std::endl;
    std::cout << "False Positives: " << total_false_positives << std::endl;

    double fpr_prob = 0.0;
    if (total_queries > 0) {
        fpr_prob = (double)total_false_positives / (double)total_queries;
    }

    std::cout << std::scientific << std::setprecision(5);
    std::cout << "False Positive Probability (FP / Total Queries): " << fpr_prob
              << std::endl;

    if (total_matches_protocol > 0) {
        double precision =
            (double)total_matches_actual / (double)total_matches_protocol;
        std::cout << "Protocol Precision (TP / Protocol Matches): " << precision
                  << std::endl;
    }

    return 0;
}
