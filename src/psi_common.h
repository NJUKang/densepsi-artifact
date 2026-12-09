#pragma once
// Shared code of the DensePSI/DensePSI+ driver (dense_psi.cpp) and the
// SparsePSI driver (sparse_psi.cpp): includes, bit-extraction helpers, and
// the SparsePSI public-seed functions.
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <future>
#include <filesystem>
#include <fstream>
#include <getopt.h>
#include <iomanip>
#include <limits>
#include <memory>
#include <omp.h>
#include <optional>
#include <ostream>
#include <seal/seal.h>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "const_weight_code.h"
#include "cuckoo_hashing.h"
#include "seal/ciphertext.h"

#include <chrono>
#include <unordered_map>

#include "client.h"
#include "server.h"
#include "socket.h"
#include "utils.h"

#if PSI_MODE_2PARTY
#include "a2b_and.h"
#include "mul_msb.h"

namespace {

enum class BitExtractionMethod { MulMsb, A2BAnd };

const char *bit_extraction_metric_name(BitExtractionMethod method) {
    return method == BitExtractionMethod::MulMsb ? "mul_msb" : "a2b_and";
}

void record_mpc_setup(psi_analysis &analysis,
                      const MulMsbPhaseStats &setup) {
    analysis.mpc_setup_wall_ms = setup.wall_ms;
    analysis.mpc_network_ms = setup.network_ms;
    analysis.mpc_base_ot_ms = setup.base_ot_ms;
    analysis.mpc_base_ot_sent = setup.base_ot_sent;
}

void print_mpc_analysis(const psi_analysis &analysis) {
    std::cout << "  online_total_time       = " << analysis.online_total_time
              << " ms\n"
              << "  mpc_setup_wall_time     = " << analysis.mpc_setup_wall_ms
              << " ms\n"
              << "  mpc_network_time        = " << analysis.mpc_network_ms
              << " ms\n"
              << "  mpc_base_ot_time        = " << analysis.mpc_base_ot_ms
              << " ms\n"
              << "  mpc_mul_exposed_wait    = "
              << analysis.mpc_mul_exposed_wait_ms
              << " ms\n"
              << "  mpc_mul_wall_time       = " << analysis.mpc_mul_wall_ms
              << " ms\n"
              << "  mpc_local_share_combine = "
              << analysis.mpc_local_share_combine_ms
              << " ms\n"
              << "  mpc_msb_wall_time       = " << analysis.mpc_msb_wall_ms
              << " ms" << std::endl;
}

void record_a2b_and_result(psi_analysis &analysis, e_role role,
                           const A2BAndResult &result) {
    if (role == SERVER) {
        analysis.server_setup_sent = result.stats.setup_sent;
        analysis.server_online_sent = result.stats.online_sent;
        analysis.server_setup_time =
            static_cast<uint64_t>(result.stats.setup_ms);
        analysis.server_online_time =
            static_cast<uint64_t>(result.stats.online_ms);
    } else {
        analysis.client_setup_sent = result.stats.setup_sent;
        analysis.client_online_sent = result.stats.online_sent;
        analysis.client_setup_time =
            static_cast<uint64_t>(result.stats.setup_ms);
        analysis.client_online_time =
            static_cast<uint64_t>(result.stats.online_ms);
    }
    analysis.mpc_mul_wall_ms = 0;
    analysis.mpc_mul_exposed_wait_ms = 0;
    analysis.mpc_local_share_combine_ms = 0;
    analysis.mpc_msb_wall_ms = result.stats.wall_ms;
    analysis.mpc_mul_setup_ms = 0;
    analysis.mpc_mul_online_ms = 0;
    analysis.mpc_msb_setup_ms = result.stats.setup_ms;
    analysis.mpc_msb_online_ms = result.stats.online_ms;
    analysis.mpc_msb_online_raw_ms = result.stats.online_ms;
    analysis.mpc_msb_input_wait_ms = 0;
    analysis.mpc_msb_setup_ready_ms = 0;
    analysis.mpc_msb_prestarted_wall_ms = result.stats.wall_ms;
    analysis.mpc_mul_setup_sent = 0;
    analysis.mpc_mul_online_sent = 0;
    analysis.mpc_msb_setup_sent = result.stats.setup_sent;
    analysis.mpc_msb_online_sent = result.stats.online_sent;
}

size_t client_finish_a2b_and(const client_ctx &client,
                             const psi_params &params,
                             std::stringstream &stream,
                             psi_analysis &analysis, A2BAnd &extractor) {
    seal::Decryptor decryptor(params.context, client.secret_key);
    seal::BatchEncoder encoder(params.context);
    seal::Ciphertext ciphertext;
    seal::Plaintext plaintext;
    std::vector<uint64_t> decrypted(params.nbins);
    ciphertext.load(params.context, stream);
    const int noise_budget = decryptor.invariant_noise_budget(ciphertext);
    std::cout << "final noise budget = " << noise_budget << std::endl;
    if (noise_budget == 0) {
        std::cerr << "[error] noise overflows" << std::endl;
        std::abort();
    }
    decryptor.decrypt(ciphertext, plaintext);
    encoder.decode(plaintext, decrypted);
    std::vector<uint16_t> local_share(params.nbins);
    for (size_t lane = 0; lane < params.nbins; ++lane)
        local_share[lane] = static_cast<uint16_t>(log3[decrypted[lane]]);
    A2BAndResult result = extractor.Run(local_share, client.client_bit);
    record_a2b_and_result(analysis, CLIENT, result);
    if (result.selected_bits.size() != params.nbins)
        throw std::runtime_error("unexpected A2B+AND result size");
    size_t count = 0;
    for (const uint8_t selected : result.selected_bits)
        count += selected != 0;
    return count;
}

void server_finish_a2b_and(const psi_params &params, psi_analysis &analysis,
                           A2BAnd &extractor,
                           const std::vector<uint16_t> &mask_share_a) {
    const std::vector<uint16_t> dummy_selector(params.nbins, 0);
    A2BAndResult result = extractor.Run(mask_share_a, dummy_selector);
    if (!result.selected_bits.empty())
        throw std::runtime_error("SERVER received A2B+AND clear output");
    record_a2b_and_result(analysis, SERVER, result);
}

void print_e2e_metrics(const psi_analysis &analysis, e_role role,
                       uint64_t prepare_ms, int he_threads,
                       BitExtractionMethod bit_extraction, uint16_t he_port,
                       double he_window_ms, double server_compute_ms) {
    const bool is_server = role == SERVER;
    const uint64_t mpc_setup_sent =
        is_server ? analysis.server_setup_sent : analysis.client_setup_sent;
    const uint64_t mpc_online_sent =
        is_server ? analysis.server_online_sent : analysis.client_online_sent;
    const uint64_t he_sent = is_server
                                 ? analysis.res_ct_size
                                 : analysis.req_relin_size + analysis.req_cts_size;
    // Metric schema 2: *_time values are milliseconds; *_comm values are
    // bytes sent by this role.
    std::cout << "E2E_METRICS"
              << " metric_schema=2"
              << " role=" << (is_server ? "server" : "client")
              << " arm=" << bit_extraction_metric_name(bit_extraction)
              << " he_threads=" << he_threads
              << " aby_ot_threads=" << kAbyOtThreads
              << " he_port=" << he_port
              << " aby_port=" << (he_port + 1U)
              << " prepare_time=" << prepare_ms
              << " mpc_setup_time=" << analysis.mpc_setup_wall_ms
              << " online_total_time=" << analysis.online_total_time
              << " cold_total_time="
              << prepare_ms + analysis.mpc_setup_wall_ms +
                     analysis.online_total_time
              << " exposed_mpc_time=" << analysis.mpc_msb_wall_ms
              << " he_comm=" << he_sent
              << " he_relin_comm=" << analysis.req_relin_size
              << " he_request_comm=" << analysis.req_cts_size
              << " he_response_comm=" << analysis.res_ct_size
              << " mpc_setup_comm=" << mpc_setup_sent
              << " mpc_online_comm=" << mpc_online_sent
              << " base_ot_comm=" << analysis.mpc_base_ot_sent
              << " he_online_time=" << he_window_ms
              << " he_server_compute_time=" << server_compute_ms
              << std::endl;
}

} // namespace
#endif

#if PSI_MODE_SPARSE
namespace {

uint64_t parse_seed_coefficient(std::string_view text) {
    size_t parsed = 0;
    const uint64_t value = std::stoull(std::string(text), &parsed, 0);
    if (parsed != text.size())
        throw std::invalid_argument("invalid fingerprint-seed coefficient");
    return value;
}

std::array<uint8_t, 32> parse_seed256(std::string_view field,
                                      std::string_view name) {
    if (field.starts_with("0x") || field.starts_with("0X"))
        field.remove_prefix(2);
    if (field.size() != 64)
        throw std::invalid_argument(std::string(name) +
                                    " must contain exactly 64 hex digits");
    const auto hex_nibble = [name](char digit) -> uint8_t {
        if (digit >= '0' && digit <= '9')
            return static_cast<uint8_t>(digit - '0');
        if (digit >= 'a' && digit <= 'f')
            return static_cast<uint8_t>(digit - 'a' + 10);
        if (digit >= 'A' && digit <= 'F')
            return static_cast<uint8_t>(digit - 'A' + 10);
        throw std::invalid_argument(std::string(name) +
                                    " contains a non-hex digit");
    };
    std::array<uint8_t, 32> seed{};
    for (size_t i = 0; i < seed.size(); ++i) {
        seed[i] = static_cast<uint8_t>((hex_nibble(field[2 * i]) << 4U) |
                                       hex_nibble(field[2 * i + 1U]));
    }
    return seed;
}

sparse_public_seed parse_sparse_public_seed(std::string_view text) {
    std::array<std::string_view, 5> fields{};
    size_t start = 0;
    for (size_t i = 0; i < fields.size(); ++i) {
        const size_t comma = text.find(',', start);
        if ((i + 1U == fields.size()) !=
            (comma == std::string_view::npos)) {
            throw std::invalid_argument(
                "--sparse-public-seed must contain "
                "location256,downstream256,a_low,a_high,b");
        }
        const size_t end =
            comma == std::string_view::npos ? text.size() : comma;
        fields[i] = text.substr(start, end - start);
        start = end + 1U;
    }

    sparse_public_seed seed{
        .location_hash_seed = parse_seed256(fields[0], "location256"),
        .downstream_permutation_seed =
            parse_seed256(fields[1], "downstream256"),
        .coefficient_low = parse_seed_coefficient(fields[2]),
        .coefficient_high = parse_seed_coefficient(fields[3]),
        .offset = parse_seed_coefficient(fields[4]),
    };
    validate_sparse_public_seed(seed);
    return seed;
}

std::string format_sparse_public_seed(const sparse_public_seed &seed) {
    std::ostringstream output;
    output << std::hex << std::setfill('0');
    output << "0x";
    for (uint8_t byte : seed.location_hash_seed)
        output << std::setw(2) << static_cast<unsigned int>(byte);
    output << ",0x";
    for (uint8_t byte : seed.downstream_permutation_seed)
        output << std::setw(2) << static_cast<unsigned int>(byte);
    output << ',';
    output << "0x" << std::setw(15) << seed.coefficient_low << ",0x"
           << std::setw(15) << seed.coefficient_high << ",0x" << std::setw(15)
           << seed.offset;
    return output.str();
}

bool send_sparse_public_seed(int socket_fd, const sparse_public_seed &seed) {
    const auto wire = serialize_sparse_public_seed(seed);
    return send_all(socket_fd, wire.data(), wire.size()) ==
           static_cast<ssize_t>(wire.size());
}

bool receive_sparse_public_seed(int socket_fd, sparse_public_seed &seed) {
    std::array<uint8_t, kSparsePublicSeedWireSize> wire{};
    if (recv_all(socket_fd, wire.data(), wire.size()) !=
        static_cast<ssize_t>(wire.size())) {
        return false;
    }
    seed = deserialize_sparse_public_seed(wire);
    return true;
}

std::vector<uint8_t> read_sparse_public_seed_file(
    const std::filesystem::path &path) {
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    if (!input)
        throw std::runtime_error("cannot open sparse public seed file: " +
                                 path.string());
    const std::streamsize length = input.tellg();
    if (length < 0)
        throw std::runtime_error("cannot size sparse public seed file: " +
                                 path.string());
    input.seekg(0);
    std::vector<uint8_t> wire(static_cast<size_t>(length));
    if (!wire.empty() &&
        !input.read(reinterpret_cast<char *>(wire.data()), length)) {
        throw std::runtime_error("cannot read sparse public seed file: " +
                                 path.string());
    }
    return wire;
}

void write_sparse_public_seed_file(const std::filesystem::path &path,
                                   std::span<const uint8_t> wire) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output ||
        !output.write(reinterpret_cast<const char *>(wire.data()),
                      static_cast<std::streamsize>(wire.size()))) {
        throw std::runtime_error("cannot write sparse public seed file: " +
                                 path.string());
    }
    output.close();
    if (!output)
        throw std::runtime_error("cannot close sparse public seed file: " +
                                 path.string());
}

sparse_public_seed load_sparse_public_seed_file(
    const std::filesystem::path &path) {
    return deserialize_sparse_public_seed(read_sparse_public_seed_file(path));
}

} // namespace
#endif

