#pragma once

#include <functional>
#include <future>
#include <seal/seal.h>
#include <vector>

#include "const_weight_code.h"
#include "cuckoo_hashing.h"
#include "defines.h"
#include "utils.h"
#include "audit_noise.h"
#include "../flood.h"

#if PSI_MODE_2PARTY
#include "mul_msb.h"
#endif

struct client_ctx {
    seal::SecretKey secret_key;
    seal::PublicKey public_key;
    seal::Serializable<seal::RelinKeys> relin_keys;
#if PSI_MODE_2PARTY
    std::vector<uint16_t> client_multiplier_m;
    std::vector<uint16_t> client_bit;
#endif
    std::vector<uint32_t> indexes_table;
};

client_ctx prepare_client(psi_params &params) {
    // initialize seal
    seal::KeyGenerator keygen(params.context);
    seal::SecretKey secret_key = keygen.secret_key();
    seal::PublicKey public_key;
    keygen.create_public_key(public_key);
    seal::Serializable<seal::RelinKeys> relin_keys = keygen.create_relin_keys();

    return {
        .secret_key = secret_key,
        .public_key = public_key,
        .relin_keys = relin_keys,
    };
}

psi_request_ctx
client_make_request(client_ctx &client, const psi_params &params,
                    psi_analysis &analysis, const std::span<uint32_t> &elements,
                    const std::span<additional_data> &datas = {}
#if PSI_MODE_SPARSE
                    , const std::span<const cuckoo_hash_entry>
                          &preassigned_hashes = {}
#endif
#if PSI_MODE_2PARTY
                    , const std::function<void(
                          const std::vector<uint16_t> &)> &on_multiplier_m_ready =
                          {}
#endif
                    , bool include_relin_keys = true
                    , uint64_t fingerprint_correction = 1
                    ) {
    // SEAL
    seal::Encryptor encryptor(params.context, client.secret_key);
    seal::Decryptor decryptor(params.context, client.secret_key);
    seal::Evaluator evaluator(params.context);
    seal::BatchEncoder encoder(params.context);

// Encoding data
#if PSI_MODE_SPARSE
    std::vector<cuckoo_hash_entry> hashes;
    if (preassigned_hashes.empty()) {
        hashes = cuckoo_hash(params.hs, elements, datas);
    } else {
        if (preassigned_hashes.size() != params.nbins)
            throw std::invalid_argument(
                "preassigned sparse query table has wrong bin count");
        hashes.assign(preassigned_hashes.begin(), preassigned_hashes.end());
    }
    std::vector<uint32_t> cuckoo_hash_table(hashes.size());
    std::vector<uint64_t> fingerprint_table(hashes.size());
    std::vector<uint32_t> indexes_table(hashes.size(), DUMMY);
    for (size_t i = 0; i < hashes.size(); ++i) {
        cuckoo_hash_table[i] = hashes[i].value;
        fingerprint_table[i] = hashes[i].data.fingerprint;
        indexes_table[i] = hashes[i].data.index;
    }
    client.indexes_table = indexes_table;
#else
    std::vector<cuckoo_hash_entry> hashes = cuckoo_hash(params.hs, elements);
    std::vector<uint32_t> cuckoo_hash_table(hashes.size());
    for (size_t i = 0; i < hashes.size(); ++i) {
        cuckoo_hash_table[i] = hashes[i].value;
    }
#endif

    std::vector<std::vector<uint64_t>> client_data(
        2 * params.encoding_size, std::vector<uint64_t>(params.nbins, 0));
    std::vector<uint64_t> cwcode_table = compute_const_weight_looking_up_table(
        params.encoding_size, params.weight);

#if PSI_MODE_2PARTY
    std::vector<uint16_t> client_multiplier_m(
        params.nbins, MulMsbBitExtraction::DummyMultiplier());
    std::vector<uint16_t> client_bit(params.nbins);
#endif

    for (int i = 0; i < params.nbins; i++) {
        // no data slot
        if (cuckoo_hash_table[i] == DUMMY)
            continue;

#if PSI_MODE_2PARTY
        uint32_t index = cuckoo_hash_table[i] / 16;
        uint16_t position = cuckoo_hash_table[i] % 16;

        client_multiplier_m[i] =
            MulMsbBitExtraction::MultiplierForBit(position);
        client_bit[i] = 1 << position;

        uint64_t row = cwcode_table[index / params.col_size];
        uint64_t col = cwcode_table[index % params.col_size];
#else
        uint64_t row = cwcode_table[cuckoo_hash_table[i] / params.col_size];
        uint64_t col = cwcode_table[cuckoo_hash_table[i] % params.col_size];
#endif

        for (int j = 0; j < params.encoding_size; j++) {
            client_data[j][i] = (row >> j) & 1;
            client_data[params.encoding_size + j][i] = (col >> j) & 1;
        }
    }

#if PSI_MODE_2PARTY
    client.client_multiplier_m = std::move(client_multiplier_m);
    client.client_bit = std::move(client_bit);
    // The multiplier is independent of the HE ciphertexts. Let the caller
    // start ABY MUL before the comparatively expensive encryption loop.
    if (on_multiplier_m_ready)
        on_multiplier_m_ready(client.client_multiplier_m);
#endif

    // Encryptions
    seal::Plaintext pt;
    std::stringstream stream;
    size_t relin_size = 0;
    size_t cts_size = 0;

    if (include_relin_keys)
        relin_size += client.relin_keys.save(stream);
    for (int i = 0; i < 2 * params.encoding_size; i++) {
        encoder.encode(client_data[i], pt);
        cts_size += encryptor.encrypt_symmetric(pt).save(stream);
    }

#if PSI_MODE_SPARSE
    seal::Plaintext fp;
    encoder.encode(fingerprint_table, fp);
    if (fingerprint_correction == 1)
        cts_size += encryptor.encrypt_symmetric(fp).save(stream);
    else {
        auto adjusted = ps::encrypt_scaled_seeded(fp, fingerprint_correction,
                                                 params.context, client.secret_key);
        cts_size += adjusted.save(stream, seal::compr_mode_type::none);
    }
#endif

    analysis.req_relin_size += relin_size;
    analysis.req_cts_size += cts_size;

    return {.stream = std::move(stream)};
}

std::vector<uint64_t> client_analyze_response_noaby(const client_ctx &client,
                                                    const psi_params &params,
                                                    std::stringstream &stream,
                                                    psi_analysis &analysis) {
    seal::Decryptor decryptor(params.context, client.secret_key);
    seal::BatchEncoder encoder(params.context);

    seal::Ciphertext ct;
    seal::Plaintext pt;
    std::vector<uint64_t> decrypted(params.nbins);

    // unpack
    ct.load(params.context, stream);
    audit_lookup_stages(ct,params.context,client.secret_key,client.public_key);

    // check if noise overflows
    auto noise_budget = decryptor.invariant_noise_budget(ct);
    std::cout << "final noise budget = " << noise_budget << std::endl;
    if (noise_budget == 0) {
        std::cerr << "[error] noise overflows" << std::endl;
        std::abort();
    }

    // decrypt
    decryptor.decrypt(ct, pt);
    encoder.decode(pt, decrypted);

    return decrypted;
}

#if PSI_MODE_2PARTY
size_t client_analyze_response_mul_msb(
    const client_ctx &client, const psi_params &params,
    std::stringstream &stream, psi_analysis &analysis,
    MulMsbBitExtraction &bit_extractor,
    std::future<MulProductShares> &mul_future) {
    seal::Decryptor decryptor(params.context, client.secret_key);
    seal::BatchEncoder encoder(params.context);
    seal::Ciphertext ct;
    seal::Plaintext pt;
    std::vector<uint64_t> decrypted(params.nbins);

    ct.load(params.context, stream);
    const auto noise_budget = decryptor.invariant_noise_budget(ct);
    std::cout << "final noise budget = " << noise_budget << std::endl;
    if (noise_budget == 0) {
        std::cerr << "[error] noise overflows" << std::endl;
        std::abort();
    }
    decryptor.decrypt(ct, pt);
    encoder.decode(pt, decrypted);

    // HE returns b=x-a in exponent form. log3 recovers the 16-bit share.
    std::vector<uint16_t> client_he_share_b(params.nbins);
    for (size_t i = 0; i < params.nbins; ++i)
        client_he_share_b[i] = log3[decrypted[i]];

    if (!mul_future.valid())
        throw std::runtime_error("missing CLIENT MUL product-share future");
    const auto wait_start = std::chrono::steady_clock::now();
    MulProductShares product_shares = mul_future.get();
    analysis.mpc_mul_exposed_wait_ms =
        std::chrono::duration<double, std::milli>(
            std::chrono::steady_clock::now() - wait_start)
            .count();

    MulMsbResult result = bit_extractor.FinishClient(
        std::move(product_shares), client_he_share_b, client.client_multiplier_m);

    analysis.client_setup_sent =
        result.mul.setup_sent + result.msb.setup_sent;
    analysis.client_online_sent =
        result.mul.online_sent + result.msb.online_sent;
    analysis.client_setup_time = static_cast<uint64_t>(
        result.mul.setup_ms + result.msb.setup_ms);
    analysis.client_online_time = static_cast<uint64_t>(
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

    size_t count = 0;
    for (const uint8_t bit : result.result_bits) {
        if (bit)
            ++count;
    }
    return count;
}
#endif
