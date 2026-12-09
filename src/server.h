#pragma once

#include <iostream>
#include <limits>
#include <seal/seal.h>
#include <span>
#include <stdexcept>
#include <vector>

#include <ENCRYPTO_utils/crypto/crypto.h>

#include "const_weight_code.h"
#include "defines.h"
#include "simple_hashing.h"
#include "utils.h"
// [Rebuttal, Nov 2026] Public-bound response flooding (REBUTTAL_CP=1).
#include "circuit_privacy.h"

#if PSI_MODE_2PARTY
#include "mul_msb.h"
#endif

struct server_ctx {
#if PSI_MODE_2PARTY
    std::vector<std::vector<uint16_t>> table;
#elif PSI_MODE_SPARSE
    std::vector<std::vector<uint64_t>> table;
#else
    std::vector<std::vector<bool>> table;
#endif
    seal::RelinKeys relin_keys;
    bool has_relin_keys = false;
};

#if PSI_MODE_SPARSE
server_ctx prepare_server(const psi_params &params,
                          const std::span<uint32_t> &elements,
                          const std::span<uint64_t> &fingerprints) {
    auto simple_hash_table = simple_hash(params.hs, elements, fingerprints);

    return {.table = simple_hash_table};
}
#else
server_ctx prepare_server(const psi_params &params,
                          const std::span<psi_element_t> &elements) {
    auto simple_hash_table = simple_hash(params.hs, elements);

    return {.table = simple_hash_table};
}
#endif
#if PSI_MODE_2PARTY
std::vector<uint16_t> generate_server_mask_share_a(size_t lanes) {
    if (lanes > std::numeric_limits<uint32_t>::max() / sizeof(uint16_t))
        throw std::length_error("SERVER mask share a is too large");
    const size_t byte_count = lanes * sizeof(uint16_t);

    std::vector<uint16_t> server_mask_share_a(lanes);
    crypto crypt(128);
    crypt.gen_rnd(reinterpret_cast<uint8_t *>(server_mask_share_a.data()),
                  static_cast<uint32_t>(byte_count));
    return server_mask_share_a;
}
#endif


psi_response_ctx server_compute_psi(server_ctx &server,
                                    const psi_params &params,
                                    std::stringstream &stream,
                                    psi_analysis &analysis
#if PSI_MODE_2PARTY
                                    , const std::vector<uint16_t> &server_mask_share_a
#endif
                                    , bool receive_relin_keys = true
                                    // [Rebuttal, Nov 2026] PermuteShare: when
                                    // set, the lookup difference is masked
                                    // additively with these values instead of
                                    // multiplied by fresh random masks.
                                    , const std::vector<uint64_t>* additive_mask = nullptr
                                    ) {
#if PSI_MODE_2PARTY
    if (server_mask_share_a.size() != params.nbins)
        throw std::invalid_argument("SERVER mask lane count mismatch");
#endif
    seal::Evaluator evaluator(params.context);
    seal::BatchEncoder encoder(params.context);
    // [Rebuttal, Nov 2026] Circuit-privacy experiment: the client's public key
    // precedes the relinearization keys when REBUTTAL_CP is set.
    seal::PublicKey public_key;
    if (std::getenv("REBUTTAL_CP"))
        public_key.load(params.context, stream);
    if (receive_relin_keys) {
        server.relin_keys.load(params.context, stream);
        server.has_relin_keys = true;
    } else if (!server.has_relin_keys) {
        throw std::runtime_error(
            "sparse session did not cache relinearization keys");
    }
    const seal::RelinKeys &relin_keys = server.relin_keys;

    // compute ct_1 and ct_2
    std::vector<seal::Ciphertext> one_hot_cipher1(params.row_size);
    std::vector<seal::Ciphertext> one_hot_cipher2(params.col_size);

#if PSI_METRIC_ONEHOT
    auto start = std::chrono::high_resolution_clock::now();
#endif

#if PSI_MODE_SPARSE
    seal::Ciphertext fp;
#endif

#if PSI_OPTIMIZE_ONE_HOT
    if (params.weight == 1) {
        // [Rebuttal, Nov 2026] Selector ablation, hamming weight 1: the query
        // ciphertexts already are the one-hot selectors (no ct-ct products).
        for (size_t i = 0; i < params.encoding_size; ++i)
            one_hot_cipher1[i].load(params.context, stream);
        for (size_t i = 0; i < params.encoding_size; ++i)
            one_hot_cipher2[i].load(params.context, stream);
#if PSI_MODE_SPARSE
        fp.load(params.context, stream);
#endif
        std::cout << "SELECTOR_METRICS recovery_ms=0 ctct=0 query_ciphertexts="
                  << 2 * params.encoding_size << std::endl;
    } else if (std::getenv("REBUTTAL_NO_REUSE")) {
        // [Rebuttal, Nov 2026] Selector ablation (REBUTTAL_NO_REUSE=1): recover
        // every selector with its own product tree, without sharing partial
        // products between code words, to measure the benefit of reuse.
        std::vector<seal::Ciphertext> row_query(params.encoding_size);
        std::vector<seal::Ciphertext> col_query(params.encoding_size);
        for (auto &ct : row_query)
            ct.load(params.context, stream);
        for (auto &ct : col_query)
            ct.load(params.context, stream);
#if PSI_MODE_SPARSE
        fp.load(params.context, stream);
#endif
        const auto codes = compute_const_weight_looking_up_table(
            params.encoding_size, params.weight);
        const auto recovery_start = ps::Clock::now();
#pragma omp parallel for
        for (size_t i = 0; i < params.row_size; ++i) {
            auto recover = [&](const std::vector<seal::Ciphertext> &query) {
                std::vector<seal::Ciphertext> level;
                for (size_t j = 0; j < params.encoding_size; ++j)
                    if ((codes[i] >> j) & 1)
                        level.push_back(query[j]);
                while (level.size() > 1) {
                    std::vector<seal::Ciphertext> next(level.size() / 2);
                    for (size_t j = 0; j < next.size(); ++j) {
                        evaluator.multiply(level[2 * j], level[2 * j + 1],
                                           next[j]);
                        evaluator.relinearize_inplace(next[j], relin_keys);
                        evaluator.mod_switch_to_next_inplace(next[j]);
                    }
                    level = std::move(next);
                }
                return std::move(level[0]);
            };
            one_hot_cipher1[i] = recover(row_query);
            one_hot_cipher2[i] = recover(col_query);
        }
        std::cout << "SELECTOR_METRICS recovery_ms=" << ps::ms(recovery_start)
                  << " ctct=" << 2 * params.row_size * (params.weight - 1)
                  << " query_ciphertexts=" << 2 * params.encoding_size
                  << std::endl;
    } else {
    std::cout << "computing ct_1 and ct_2 (optimized)..." << std::endl;
    std::vector<seal::Ciphertext> row_prev(params.encoding_size);
    std::vector<seal::Ciphertext> col_prev(params.encoding_size);
    std::vector<seal::Ciphertext> row_ct, col_ct;

    // unpack
    for (size_t i = 0; i < params.encoding_size; ++i)
        row_prev[i].load(params.context, stream);
    for (size_t i = 0; i < params.encoding_size; ++i)
        col_prev[i].load(params.context, stream);
#if PSI_MODE_SPARSE
    fp.load(params.context, stream);
#endif
    // [Rebuttal, Nov 2026] Selector-recovery timing and ct-ct product count.
    const auto recovery_start = ps::Clock::now();
    size_t recovery_ctct = 0;

    auto index = compute_reverse_index_map(
        compute_const_weight_looking_up_table(params.encoding_size, 1));
    uint32_t w;
    // compute one-hot
    for (w = 2; w < params.weight; w <<= 1) {
        auto cwcode =
            compute_const_weight_looking_up_table(params.encoding_size, w);

        row_ct.resize(cwcode.size());
        col_ct.resize(cwcode.size());
        recovery_ctct += 2 * cwcode.size();

#pragma omp parallel for
        for (size_t i = 0; i < cwcode.size(); ++i) {
            uint64_t lower_bits = lower_n_one_bits(cwcode[i], w / 2);
            uint64_t higher_bits = cwcode[i] ^ lower_bits;

            evaluator.multiply(row_prev[index[lower_bits]],
                               row_prev[index[higher_bits]], row_ct[i]);
            evaluator.multiply(col_prev[index[lower_bits]],
                               col_prev[index[higher_bits]], col_ct[i]);
            evaluator.relinearize_inplace(row_ct[i], relin_keys);
            evaluator.relinearize_inplace(col_ct[i], relin_keys);
            evaluator.mod_switch_to_next_inplace(row_ct[i]);
            evaluator.mod_switch_to_next_inplace(col_ct[i]);
        }
        index = compute_reverse_index_map(cwcode);
        row_prev = std::move(row_ct);
        col_prev = std::move(col_ct);
    }

    auto cwcode = compute_const_weight_looking_up_table(params.encoding_size,
                                                        params.weight);
    recovery_ctct += 2 * params.row_size;

#pragma omp parallel for
    for (size_t i = 0; i < params.row_size; ++i) {
        uint64_t lower_bits = lower_n_one_bits(cwcode[i], w / 2);
        uint64_t higher_bits =
            cwcode[i] ^ lower_n_one_bits(cwcode[i], params.weight - w / 2);

        evaluator.multiply(row_prev[index[lower_bits]],
                           row_prev[index[higher_bits]], one_hot_cipher1[i]);
        evaluator.multiply(col_prev[index[lower_bits]],
                           col_prev[index[higher_bits]], one_hot_cipher2[i]);
        evaluator.relinearize_inplace(one_hot_cipher1[i], relin_keys);
        evaluator.relinearize_inplace(one_hot_cipher2[i], relin_keys);
        evaluator.mod_switch_to_next_inplace(one_hot_cipher1[i]);
        evaluator.mod_switch_to_next_inplace(one_hot_cipher2[i]);
    }
    std::cout << "SELECTOR_METRICS recovery_ms=" << ps::ms(recovery_start)
              << " ctct=" << recovery_ctct
              << " query_ciphertexts=" << 2 * params.encoding_size
              << std::endl;
    }
#else
    std::cout << "computing ct_1 and ct_2..." << std::endl;
    std::vector<seal::Ciphertext> row_ct(params.encoding_size);
    std::vector<seal::Ciphertext> col_ct(params.encoding_size);

    // unpack
    for (size_t i = 0; i < params.encoding_size; ++i)
        row_ct[i].load(params.context, stream);
    for (size_t i = 0; i < params.encoding_size; ++i)
        col_ct[i].load(params.context, stream);
#if PSI_MODE_SPARSE
    fp.load(params.context, stream);
#endif

    auto cwcode = compute_const_weight_looking_up_table(params.encoding_size,
                                                        params.weight);

#pragma omp parallel for
    for (size_t i = 0; i < params.row_size; ++i) {
        std::vector<seal::Ciphertext> row_code;
        std::vector<seal::Ciphertext> col_code;
        for (size_t j = 0; j < params.encoding_size; ++j) {
            if ((cwcode[i] >> j) & 1) {
                row_code.push_back(row_ct[j]);
                col_code.push_back(col_ct[j]);
            }
        }
        assert(row_code.size() == params.weight);
        assert(col_code.size() == params.weight);
        evaluator.multiply_many(row_code, relin_keys, one_hot_cipher1[i]);
        evaluator.multiply_many(col_code, relin_keys, one_hot_cipher2[i]);
        for (size_t w = 1; w < params.weight; w <<= 1) {
            evaluator.mod_switch_to_next_inplace(one_hot_cipher1[i]);
            evaluator.mod_switch_to_next_inplace(one_hot_cipher2[i]);
        }
    }
#endif

#if PSI_METRIC_ONEHOT
    auto end = std::chrono::high_resolution_clock::now();
    std::cout << "ciphertext compute: " << (end - start).count() / 1000000
              << " ms" << std::endl;
    std::exit(0);
#endif

    // merge up
    // res = \sum ct_1 \sum ct_2 * pt
    std::cout << "merging up..." << std::endl;
    std::vector<seal::Ciphertext> result_vec(params.row_size);
#pragma omp parallel for
    for (size_t i = 0; i < params.row_size; i++) {
        seal::Plaintext pt;
        std::vector<uint64_t> pt_vec(params.nbins);
        std::vector<seal::Ciphertext> temp_vec(params.col_size);
        seal::Ciphertext temp_ct;
        for (size_t j = 0; j < params.col_size; j++) {
            // prepare plaintext
            size_t id = i * params.col_size + j;
            for (size_t k = 0; k < params.nbins; ++k) {
                if (id < params.maxbinsize) {
#if PSI_MODE_2PARTY
                    pt_vec[k] = pow3[server.table[k][id]];
#else
                    pt_vec[k] = server.table[k][id];
#endif
                } else {
                    // in some cases row * col > maxbinsize
                    // we fill zeros here.
#if PSI_MODE_2PARTY
                    // [Rebuttal, Nov 2026] In DensePSI+ an absent packed word
                    // is the exponent-zero encoding pow3[0], consistent with
                    // empty words inside the table.
                    pt_vec[k] = pow3[0];
#else
                    pt_vec[k] = 0;
#endif
                }
            }
            encoder.encode(pt_vec, pt);
            // ct_2 * pt
            evaluator.multiply_plain(one_hot_cipher2[j], pt, temp_vec[j]);
        }
        // \sum ct_2 * pt
        evaluator.add_many(temp_vec, temp_ct);
        // ct_1 * \sum ct_2 * pt
        evaluator.multiply(temp_ct, one_hot_cipher1[i], result_vec[i]);
        evaluator.relinearize_inplace(result_vec[i], relin_keys);
        evaluator.mod_switch_to_next_inplace(result_vec[i]);
    }

    // \sum ct_1 * \sum ct_2 * pt
    seal::Ciphertext result_ct;
    evaluator.add_many(result_vec, result_ct);

#if PSI_MODE_2PARTY
    std::vector<uint64_t> server_inverse(params.nbins);
    for (size_t i = 0; i < params.nbins; ++i)
        server_inverse[i] = pow3[(1 << 16) - server_mask_share_a[i]];

    seal::Plaintext random_pt;
    encoder.encode(server_inverse, random_pt);
    evaluator.multiply_plain_inplace(result_ct, random_pt);

#endif

#if PSI_MODE_SPARSE
    // result_ct = (fp - x) * r
    const uint64_t plain_modulus = params.context.first_context_data()
                                       ->parms()
                                       .plain_modulus()
                                       .value();
    sparse_csprng rng;
    std::vector<uint64_t> random_vec =
        generate_nonzero_sparse_masks(params.nbins, plain_modulus, rng);
    seal::Plaintext random_pt;
    encoder.encode(random_vec, random_pt);
    evaluator.mod_switch_to_inplace(fp, result_ct.parms_id());
    // [Rebuttal, Nov 2026] PermuteShare requires matching correction factors
    // so that the additive mask below stays exact.
    if (additive_mask &&
        fp.correction_factor() != result_ct.correction_factor())
        throw std::runtime_error(
            "PS fingerprint correction factors are not aligned");
    evaluator.sub_inplace(result_ct, fp);
    // [Rebuttal, Nov 2026] Debug-only noise audit: save the unmasked lookup
    // difference when AUDIT_DIR is set (see audit_noise.h).
    if (const char *dir = std::getenv("AUDIT_DIR")) {
        static unsigned seq = 0;
        std::ofstream snapshot(std::string(dir) + "/pre-" +
                                   std::to_string(seq++) + ".ct",
                               std::ios::binary);
        result_ct.save(snapshot, seal::compr_mode_type::none);
    }
    if (additive_mask) {
        // [Rebuttal, Nov 2026] PermuteShare: additive masking of the lookup
        // difference; the output phase recovers membership obliviously.
        if (additive_mask->size() != params.nbins)
            throw std::runtime_error("PS mask length");
        encoder.encode(*additive_mask, random_pt);
        evaluator.add_plain_inplace(result_ct, random_pt);
    } else {
        evaluator.multiply_plain_inplace(result_ct, random_pt);
    }
#endif

    // [Rebuttal, Nov 2026] Circuit-privacy experiment (REBUTTAL_CP=1): flood
    // the response with noise sized from a public worst-case bound.
    if (std::getenv("REBUTTAL_CP")) {
        cp::Plan plan(params.context, params.row_size, params.col_size,
                      params.weight, PSI_MODE_2PARTY);
        const auto elapsed =
            cp::flood(result_ct, params.context, public_key, plan);
        std::cout << "CP_FLOOD ms=" << elapsed << " width=" << plan.width
                  << std::endl;
    }

    std::stringstream ss;
    size_t ct_size = 0;
    ct_size += result_ct.save(ss);

    analysis.res_ct_size += ct_size;

    return {.stream = std::move(ss)};
}

#if PSI_MODE_2PARTY
void server_finish_mul_msb_extraction(const psi_params &params, psi_analysis &analysis,
                           MulMsbBitExtraction &bit_extractor,
                           MulProductShares product_shares) {
    if (product_shares.local_product_share_p.size() != params.nbins)
        throw std::runtime_error("missing SERVER MUL product share");
    MulMsbResult result = bit_extractor.FinishServer(std::move(product_shares));

    analysis.server_setup_sent =
        result.mul.setup_sent + result.msb.setup_sent;
    analysis.server_online_sent =
        result.mul.online_sent + result.msb.online_sent;
    analysis.server_setup_time = static_cast<uint64_t>(
        result.mul.setup_ms + result.msb.setup_ms);
    analysis.server_online_time = static_cast<uint64_t>(
        result.mul.online_ms + result.msb.online_active_ms);
    analysis.mpc_local_share_combine_ms = result.local_share_combine_ms;
    analysis.mpc_mul_wall_ms = result.mul.wall_ms;
    analysis.mpc_msb_wall_ms = result.msb.wall_ms;
    analysis.mpc_mul_setup_ms = result.mul.setup_ms;
    analysis.mpc_mul_online_ms = result.mul.online_ms;
    analysis.mpc_msb_setup_ms = result.msb.setup_ms;
    analysis.mpc_msb_online_ms = result.msb.online_active_ms;
    analysis.mpc_msb_online_raw_ms = result.msb.online_ms;
    analysis.mpc_msb_input_wait_ms = result.msb.online_input_wait_ms;
    analysis.mpc_msb_setup_ready_ms = result.msb.setup_ready_wall_ms;
    analysis.mpc_msb_prestarted_wall_ms = result.msb.prestarted_wall_ms;
    analysis.mpc_mul_setup_sent = result.mul.setup_sent;
    analysis.mpc_mul_online_sent = result.mul.online_sent;
    analysis.mpc_msb_setup_sent = result.msb.setup_sent;
    analysis.mpc_msb_online_sent = result.msb.online_sent;
}
#endif
