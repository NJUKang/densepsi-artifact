#pragma once

#include <cstdlib>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

#include <seal/seal.h>

#include "const_weight_code.h"
#include "defines.h"
#include "hashing.h"

struct psi_params {
    size_t inbitlen;
    size_t addrbitlen;
    size_t outbitlen;
    size_t nhashfuns;

    size_t nbins;
    size_t maxbinsize;

    size_t server_neles;
    size_t client_neles;
    double epsilon;

    size_t weight;
    size_t encoding_size;

    size_t row_size;
    size_t col_size;

    size_t poly_modulus_degree;
    std::vector<int> ciphertext_modulus;

    hash_state hs;
    seal::SEALContext context;
};

struct create_psi_params_arg {
    size_t inbitlen;
    size_t addrbitlen;
    size_t outbitlen;
    size_t nhashfuns;

    size_t server_neles;
    size_t client_neles;
    double epsilon;

    size_t hamming_weight;

    size_t poly_modulus_degree;

    // Optional explicit coefficient-modulus bit sizes. Empty selects the
    // default chain for the Hamming weight. SEAL still enforces 128-bit
    // security for the given polynomial degree.
    std::vector<int> coeff_modulus_bits = {};
};

#define ROLE_CLIENT 1
#define ROLE_SERVER 2

std::vector<int> choose_ciphertext_modulus(uint32_t hamming_weight,
                                           uint32_t poly_modulus_degree) {
    // PSI_COEFF_MODULUS="b1,b2,..." sets the prime bit sizes explicitly.
    if (const char *text = std::getenv("PSI_COEFF_MODULUS")) {
        std::vector<int> bits;
        std::stringstream input(text);
        std::string field;
        while (std::getline(input, field, ','))
            bits.push_back(std::stoi(field));
        if (bits.empty())
            throw std::runtime_error("empty modulus chain");
        return bits;
    }
    if (poly_modulus_degree <= 8192) {
        if (hamming_weight <= 1) {
            return {58, 36, 48};
        } else if (hamming_weight <= 2) {
            return {58, 36, 36, 48};
        } else if (hamming_weight <= 4) {
            return {58, 30, 30, 30, 30, 40};
            // return {58, 36, 36, 36, 48};
        } else if (hamming_weight <= 8) {
            return {58, 36, 36, 36, 36, 48};
        } else if (hamming_weight <= 16) {
            return {58, 36, 36, 36, 36, 36, 48};
        }
    } else {
#if PSI_MODE_SPARSE
        // Degree-32768 chains for the noise audit, and
        // the rebalanced degree-16384 chain (PS_REBALANCED=1) used by the
        // flooded SparsePSI + PermuteShare experiments.
        if (poly_modulus_degree == 32768) {
            if (std::getenv("AUDIT_SAME_CHAIN"))
                return {60, 53, 53, 53, 53, 53, 53, 60};
            return {60, 60, 53, 53, 53, 53, 53, 53, 60};
        }
        if (poly_modulus_degree == 16384) {
            if (std::getenv("PS_REBALANCED"))
                return {60, 46, 53, 53, 53, 53, 60, 60};
            // 438 bits is SEAL's 128-bit-security limit at degree 16384.
            // SparsePSI needs the full budget after moving its batching
            // plaintext from 32 to 57 bits.
            return {60, 53, 53, 53, 53, 53, 53, 60};
        }
#endif
        // very brute force
        return {
            60,     // head
            50, 50, // extra buffer (noise padding)
            45, 45, // 2 multiplication levels
            50, 50, // extra buffer
            60      // tail
        };
    }
    std::cerr << "unsupported hamming weight" << std::endl;
    std::abort();
}

inline size_t compute_row_size(size_t maxbinsize) {
    double root = sqrt(static_cast<double>(maxbinsize));
    return static_cast<size_t>(ceil(root));
}

psi_params create_psi_params(create_psi_params_arg arg) {
    size_t nbins = 1 << arg.addrbitlen;
#if PSI_MODE_2PARTY
    size_t maxbinsize = 1 << (arg.outbitlen - 4);
#else
    size_t maxbinsize = 1 << arg.outbitlen;
#endif
    size_t row_size = compute_row_size(maxbinsize);
    size_t col_size = compute_row_size(maxbinsize);
    // Hamming weight 1 (selector ablation) uses one
    // ciphertext per row/column.
    size_t encoding_size =
        arg.hamming_weight == 1
            ? row_size
            : calculate_encoding_size(row_size, arg.hamming_weight);

    std::vector<int> ciphertext_modulus =
        arg.coeff_modulus_bits.empty()
            ? choose_ciphertext_modulus(arg.hamming_weight,
                                        arg.poly_modulus_degree)
            : arg.coeff_modulus_bits;
    seal::EncryptionParameters params(seal::scheme_type::bgv);
    params.set_poly_modulus_degree(arg.poly_modulus_degree);
    params.set_coeff_modulus(seal::CoeffModulus::Create(arg.poly_modulus_degree,
                                                        ciphertext_modulus));
#if PSI_MODE_SPARSE
    seal::Modulus plain_modulus = seal::PlainModulus::Batching(
        arg.poly_modulus_degree, kSparsePlainModulusBits);
    if (plain_modulus.value() <= kSparseFingerprintPrime) {
        throw std::runtime_error(
            "57-bit batching modulus does not contain fingerprint range");
    }
    params.set_plain_modulus(plain_modulus);
#else
    params.set_plain_modulus((1 << 16) + 1);
#endif

    hash_state hs = create_hash_state(arg.nhashfuns, arg.inbitlen,
                                      arg.addrbitlen, arg.outbitlen);

    return {.inbitlen = arg.inbitlen,
            .addrbitlen = arg.addrbitlen,
            .outbitlen = arg.outbitlen,
            .nhashfuns = arg.nhashfuns,
            .nbins = nbins,
            .maxbinsize = maxbinsize,
            .server_neles = arg.server_neles,
            .client_neles = arg.client_neles,
            .epsilon = arg.epsilon,
            .weight = arg.hamming_weight,
            .encoding_size = encoding_size,
            .row_size = row_size,
            .col_size = col_size,
            .poly_modulus_degree = arg.poly_modulus_degree,
            .ciphertext_modulus = ciphertext_modulus,
            .hs = hs,
            // Request 128-bit classical security
            // explicitly (SEAL's default, made visible for the audit).
            .context = seal::SEALContext(params, true,
                                         seal::sec_level_type::tc128)};
}

void print_psi_params(const psi_params params) {
    // Reject invalid HE parameters before running and
    // report the security level that SEAL enforced.
    if (!params.context.parameters_set())
        throw std::runtime_error(params.context.parameter_error_message());
    std::cout << "AUDIT security=SEAL_tc128 bins=" << params.nbins
              << " degree=" << params.poly_modulus_degree << "\n";
    std::cout << "----------------- Configuration -----------------"
              << std::endl;
    std::cout << "inbitlen:       " << params.inbitlen << std::endl;
    std::cout << "addrbitlen:     " << params.addrbitlen << std::endl;
    std::cout << "outbitlen:      " << params.outbitlen << std::endl;
    std::cout << "nhashfuns:      " << params.nhashfuns << std::endl;
    std::cout << "server_neles:   " << params.server_neles << std::endl;
    std::cout << "client_neles:   " << params.client_neles << std::endl;
#if PSI_MODE_SPARSE
    std::cout << "epsilon:        " << params.epsilon << std::endl;
    const uint64_t plain_modulus = params.context.first_context_data()
                                       ->parms()
                                       .plain_modulus()
                                       .value();
    std::cout << "plain modulus:  " << plain_modulus << " ("
              << std::bit_width(plain_modulus) << " bits)" << std::endl;
#endif
    std::cout << "row/col size:   " << params.row_size << " x "
              << params.col_size << std::endl;
    std::cout << "hamming weight: " << params.weight << std::endl;
    std::cout << "encoding size:  " << params.encoding_size << std::endl;
    std::cout << "poly degree:    " << params.poly_modulus_degree << std::endl;
    std::cout << "cipher modulus: ";

    int count = 0;
    for (size_t i = 0; i < params.ciphertext_modulus.size(); ++i) {
        count += params.ciphertext_modulus[i];
        if (i > 0)
            std::cout << " + ";
        std::cout << params.ciphertext_modulus[i];
    }
    std::cout << " = " << count << std::endl;
}

struct psi_request_ctx {
    std::stringstream stream;
};

struct psi_response_ctx {
    std::stringstream stream;
};

struct psi_analysis {
    size_t req_relin_size;
    size_t req_cts_size;
    size_t res_ct_size;
    size_t public_seed_size;
    size_t wire_request_size;
    size_t wire_response_size;
    uint64_t server_setup_sent;
    uint64_t server_online_sent;
    uint64_t server_setup_time;
    uint64_t server_online_time;
    uint64_t client_setup_sent;
    uint64_t client_online_sent;
    uint64_t client_setup_time;
    uint64_t client_online_time;
#if !PSI_MODE_2PARTY
    // End-to-end online time for the E2E_METRICS line of
    // DensePSI (DensePSI+ already reports it below).
    double online_total_time;
#endif

#if PSI_MODE_2PARTY
    // Setup is outside online_total_time. The arithmetic MUL and MSB phases
    // overlap HE, so their individual wall times must not be added to it.
    double mpc_setup_wall_ms;
    double mpc_network_ms;
    double mpc_base_ot_ms;
    double online_total_time;
    double mpc_mul_wall_ms;
    double mpc_mul_exposed_wait_ms;
    double mpc_local_share_combine_ms;
    double mpc_msb_wall_ms;
    double mpc_mul_setup_ms;
    double mpc_mul_online_ms;
    double mpc_msb_setup_ms;
    double mpc_msb_online_ms;
    double mpc_msb_online_raw_ms;
    double mpc_msb_input_wait_ms;
    double mpc_msb_setup_ready_ms;
    double mpc_msb_prestarted_wall_ms;
    uint64_t mpc_base_ot_sent;
    uint64_t mpc_mul_setup_sent;
    uint64_t mpc_mul_online_sent;
    uint64_t mpc_msb_setup_sent;
    uint64_t mpc_msb_online_sent;
#endif
};

std::vector<uint32_t> pow3(65537), log3(65537);

void initialize_log_table() {
    pow3[0] = 1;
    log3[1] = 0;
    for (uint32_t i = 1; i < (1 << 16); ++i) {
        pow3[i] = pow3[i - 1] * 3 % 65537;
        log3[pow3[i]] = i;
    }
    pow3[1 << 16] = 1;
}

// generate pseudo-random numbers that not conflicts
std::vector<uint32_t> generate_random_numbers(uint32_t inbitlen, uint32_t start,
                                              uint32_t end) {
    uint32_t factor = 10007;
    uint32_t mod;

    if (inbitlen == 24)
        mod = 16777213;
    else if (inbitlen == 26)
        mod = 67108271;
    else if (inbitlen == 28)
        mod = 268435399;
    else if (inbitlen == 30)
        mod = 1073741789;
    else if (inbitlen == 32)
        mod = 2147483587;
    else {
        // Other widths: an odd multiplier is a permutation modulo
        // 2^inbitlen, so the identifiers stay distinct inside the universe.
        if (inbitlen == 0 || inbitlen > 32 ||
            uint64_t(end) > (uint64_t(1) << inbitlen)) {
            std::cerr << "input bit length " << inbitlen
                      << " cannot hold the requested synthetic set"
                      << std::endl;
            std::abort();
        }
        const uint64_t mask = (uint64_t(1) << inbitlen) - 1;
        std::vector<uint32_t> elements(end - start);
        for (uint32_t i = start; i < end; ++i)
            elements[i - start] = static_cast<uint32_t>(
                (static_cast<uint64_t>(factor) * (i + 1)) & mask);
        return elements;
    }

    std::vector<uint32_t> elements(end - start);
    for (uint32_t i = start; i < end; ++i) {
        elements[i - start] = static_cast<uint32_t>(
            (static_cast<uint64_t>(factor) * (i + 1)) % mod);
    }

    return elements;
}

std::vector<uint64_t> generate_random_longlong(uint32_t start, uint32_t end,
                                               uint32_t source_bitlen = 64) {
    if (source_bitlen == 0 || source_bitlen > 64) {
        std::cerr << "source bit length must be in [1,64]" << std::endl;
        std::abort();
    }

    std::vector<uint64_t> elements(end - start);
    // An odd affine map is a permutation modulo 2^source_bitlen, so the
    // generated identifiers are distinct while spanning the selected domain.
    constexpr uint64_t factor = 0x9E3779B97F4A7C15ULL;
    constexpr uint64_t offset = 0xD1B54A32D192ED03ULL;
    const uint64_t mask = source_bitlen == 64
                              ? std::numeric_limits<uint64_t>::max()
                              : (uint64_t{1} << source_bitlen) - 1;
    for (uint32_t i = start; i < end; ++i) {
        elements[i - start] = (factor * (uint64_t{i} + 1) + offset) & mask;
    }
    return elements;
}

uint64_t lower_n_one_bits(uint64_t x, uint32_t n) {
    uint64_t ans = 0;
    while (n--) {
        uint64_t lowbits = (x & -x);
        ans += lowbits;
        x -= lowbits;
    }
    return ans;
}

std::unordered_map<uint64_t, size_t>
compute_reverse_index_map(const std::vector<uint64_t> &vec) {
    std::unordered_map<uint64_t, size_t> map;
    for (size_t i = 0; i < vec.size(); ++i)
        map[vec[i]] = i;
    return map;
}
