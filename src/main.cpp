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

int main(int argc, char *argv[]) {

    int threads = 1;
    uint32_t inbitlen = 24;
    uint32_t addrbitlen = 13;
    uint32_t outbitlen = 12;
    uint32_t server_neles = 1 << 22;
    uint32_t client_neles = 1 << 10;
#if PSI_MODE_SPARSE
    uint32_t poly_modulus_degree = 16384;
#else
    uint32_t poly_modulus_degree = 8192;
#endif
    uint32_t nhashfuns = 2;
#if PSI_MODE_SPARSE
    uint32_t hamming_weight = 2;
#else
    uint32_t hamming_weight = 4;
#endif
    int role = ROLE_CLIENT;
    const char *ipaddr = "127.0.0.1";
    uint32_t port_arg = 9998;
    int intersection_size = 103;
#if PSI_MODE_2PARTY
    BitExtractionMethod bit_extraction = BitExtractionMethod::MulMsb;
#endif

    double epsilon = 0.2;
    // [Rebuttal, Nov 2026] REVIEW_BETA selects the number of SparsePSI query
    // executions (beta = 2 or 3) for the reviewers' parameter question.
    int max_queries =
        std::getenv("REVIEW_BETA") ? std::stoi(std::getenv("REVIEW_BETA")) : 3;
    if (max_queries < 2 || max_queries > 3)
        throw std::invalid_argument("benchmark beta must be 2 or 3");
    std::vector<int> coeff_modulus_bits;
#if PSI_MODE_SPARSE
    uint32_t source_bitlen = 64;
    std::optional<sparse_public_seed> sparse_public_seed_override;
    std::optional<std::filesystem::path> sparse_public_seed_file;
#endif

    // 定义长选项
    static struct option long_options[] = {
        {"inbitlen", required_argument, nullptr, 'i'},
        {"addrbitlen", required_argument, nullptr, 'a'},
        {"outbitlen", required_argument, nullptr, 'o'},
        {"server-neles", required_argument, nullptr, 's'},
        {"client-neles", required_argument, nullptr, 'c'},
        {"intersection", required_argument, nullptr, 'n'},
        {"epsilon", required_argument, nullptr, 'e'},
        {"threads", required_argument, nullptr, 'j'},
        {"poly-modulus-degree", required_argument, nullptr, 'p'},
        {"nhashfuns", required_argument, nullptr, 'h'},
        {"hamming-weight", required_argument, nullptr, 'w'},
        {"server", no_argument, nullptr, 'S'},
        {"client", no_argument, nullptr, 'C'},
        {"address", required_argument, nullptr, 'A'},
        {"port", required_argument, nullptr, 'P'},
#if PSI_MODE_SPARSE
        {"source-bitlen", required_argument, nullptr, 1001},
        {"sparse-public-seed", required_argument, nullptr, 1002},
        {"sparse-public-seed-file", required_argument, nullptr, 1003},
#endif
#if PSI_MODE_2PARTY
        {"bit-extraction", required_argument, nullptr, 1000},
#endif
        {"coeff-modulus", required_argument, nullptr, 1004},
        {nullptr, 0, nullptr, 0}};

    int opt;
    int option_index = 0;

    while ((opt = getopt_long(argc, argv, "i:a:o:s:c:n:e:j:p:h:w:SCA:P:",
                              long_options, &option_index)) != -1) {
        switch (opt) {
        case 'i':
            inbitlen = std::atoi(optarg);
            break;
        case 'a':
            addrbitlen = std::atoi(optarg);
            break;
        case 'o':
            outbitlen = std::atoi(optarg);
            break;
        case 's':
            server_neles = std::atoi(optarg);
            break;
        case 'c':
            client_neles = std::atoi(optarg);
            break;
        case 'n':
            intersection_size = std::atoi(optarg);
            break;
        case 'e':
            epsilon = std::atof(optarg);
            break;
        case 'j':
            threads = std::atoi(optarg);
            break;
        case 'p':
            poly_modulus_degree = std::atoi(optarg);
            break;
        case 'h':
            nhashfuns = std::atoi(optarg);
            break;
        case 'w':
            hamming_weight = std::atoi(optarg);
            break;
        case 'S':
            role = ROLE_SERVER;
            break;
        case 'C':
            role = ROLE_CLIENT;
            break;
        case 'A':
            ipaddr = strdup(optarg);
            break;
        case 'P':
            port_arg = std::strtoul(optarg, nullptr, 10);
            break;
        case 1000:
#if PSI_MODE_2PARTY
            if (std::string_view(optarg) == "mul-msb") {
                bit_extraction = BitExtractionMethod::MulMsb;
            } else if (std::string_view(optarg) == "a2b-and") {
                bit_extraction = BitExtractionMethod::A2BAnd;
            } else {
                std::cerr << "--bit-extraction must be mul-msb or a2b-and"
                          << std::endl;
                return 1;
            }
#endif
            break;
        case 1001:
#if PSI_MODE_SPARSE
            source_bitlen = std::strtoul(optarg, nullptr, 10);
#endif
            break;
        case 1002:
#if PSI_MODE_SPARSE
            try {
                sparse_public_seed_override = parse_sparse_public_seed(optarg);
            } catch (const std::exception &error) {
                std::cerr << error.what() << std::endl;
                return 1;
            }
#endif
            break;
        case 1004: {
            coeff_modulus_bits.clear();
            std::string_view list(optarg);
            while (!list.empty()) {
                const size_t comma = list.find(',');
                const std::string field(list.substr(0, comma));
                size_t parsed = 0;
                int bits = 0;
                try {
                    bits = std::stoi(field, &parsed);
                } catch (const std::exception &) {
                    parsed = 0;
                }
                if (parsed != field.size() || bits <= 0 || bits > 60) {
                    std::cerr << "--coeff-modulus must be a comma-separated "
                                 "list of prime bit sizes in [1,60]"
                              << std::endl;
                    return 1;
                }
                coeff_modulus_bits.push_back(bits);
                if (comma == std::string_view::npos)
                    break;
                list.remove_prefix(comma + 1);
            }
            if (coeff_modulus_bits.size() < 2) {
                std::cerr << "--coeff-modulus needs at least two primes"
                          << std::endl;
                return 1;
            }
            break;
        }
        case 1003:
#if PSI_MODE_SPARSE
            sparse_public_seed_file = std::filesystem::path(optarg);
#endif
            break;
        default:
            std::cerr
                << "Usage: " << argv[0]
                << " [-i N] [-a N] [-o N] [-s N] [-c N] [-n N] [-j N] [-p N] "
                   "[-h N] [-w N] [-S/-C] [-A ipaddr] [-P port]"
                << std::endl
                << "== PSI ==" << std::endl
                << "  --inbitlen/-i        Total bit-length for domain of "
                   "definition (default 24, max 32)"
                << std::endl
                << "  --addrbitlen/-a      Total bit-length for address "
                   "(default 13)"
                << std::endl
                << "  --outbitlen/-o       Total bit-length for hashing size "
                   "(default 12)"
                << std::endl
                << "  --server-neles/-s    Total Server elements, should < "
                   "2^inbitlen (default 2^22)"
                << std::endl
                << "  --client-neles/-c    Total Client elements, should < "
                   "2^(addrbitlen-log2(nhashfuns)) (default 2^10)"
                << std::endl
                << "  --intersection/-n    intersection element count, can be "
                   "<0 (default 103)"
                << std::endl
                << "  --epsilon/-e         scale factor in sparse mode "
                   "(default 0.2)"
                << std::endl
                << "  --nhashfuns/-h       Cuckoo Hash functions (default 2)"
                << std::endl
                << "  --hamming-weight/-w  Hamming weight for encoding "
#if PSI_MODE_SPARSE
                   "(default 2 in sparse mode)"
#else
                   "(default 4)"
#endif
                << std::endl
                << "  --threads/-j         Parallel threads (default 1)"
                << std::endl
                << "  --server/-S          acts like server" << std::endl
                << "  --client/-C          acts like client (default)"
                << std::endl
                << "  --address/-A         listen/connect ip address (default "
                   "127.0.0.1)"
                << std::endl
                << "  --port/-P            listen/connect port (default 9998)"
                << std::endl
#if PSI_MODE_SPARSE
                << "  --source-bitlen      Source identifier-universe bits "
                   "(default 64)"
                << std::endl
                << "  --sparse-public-seed  Public "
                   "location256,downstream256,a_low,a_high,b override"
                << std::endl
                << "  --sparse-public-seed-file  Load an archived public "
                   "seed, or save a fresh one if the file is absent"
                << std::endl
#endif
#if PSI_MODE_2PARTY
                << "  --bit-extraction    mul-msb or a2b-and (default mul-msb)"
                << std::endl
#endif
                << "== FHE ==" << std::endl
                << "  --poly-modulus-degree/-p  FHE poly modulus degree "
                   "(default 8192)"
                << std::endl
                << "  --coeff-modulus  Comma-separated coefficient-modulus "
                   "bit sizes (default: chosen from the Hamming weight)"
                << std::endl;
            return 1;
        }
    }

    if (threads <= 0) {
        std::cerr << "--threads must be positive" << std::endl;
        return 1;
    }
#if PSI_MODE_SPARSE
    if (source_bitlen == 0 || source_bitlen > 64) {
        std::cerr << "--source-bitlen must be in [1,64]" << std::endl;
        return 1;
    }
    if (nhashfuns != 2) {
        std::cerr << "SparsePSI joint query routing requires --nhashfuns=2"
                  << std::endl;
        return 1;
    }
    if (hamming_weight != 2) {
        std::cerr << "SparsePSI's validated HE parameters require "
                     "--hamming-weight=2"
                  << std::endl;
        return 1;
    }
    // [Rebuttal, Nov 2026] Degree 32768 is accepted for the noise audit.
    if (poly_modulus_degree != 16384 && poly_modulus_degree != 32768) {
        std::cerr << "SparsePSI's validated 438-bit coefficient chain "
                     "requires --poly-modulus-degree=16384 "
                     "(32768 for the noise audit)"
                  << std::endl;
        return 1;
    }
    if (!coeff_modulus_bits.empty()) {
        std::cerr << "SparsePSI uses its validated coefficient chain; "
                     "--coeff-modulus is not supported"
                  << std::endl;
        return 1;
    }
#endif
#if PSI_MODE_2PARTY
    if (port_arg > std::numeric_limits<uint16_t>::max() - 1U) {
        std::cerr << "DensePSI+ requires --port <= 65534 because ABY uses P+1"
                  << std::endl;
        return 1;
    }
#else
    if (port_arg > std::numeric_limits<uint16_t>::max()) {
        std::cerr << "--port must be <= 65535" << std::endl;
        return 1;
    }
#endif
    const uint16_t he_port = static_cast<uint16_t>(port_arg);

    omp_set_num_threads(threads);

#if PSI_MODE_2PARTY
    const char *mode = bit_extraction == BitExtractionMethod::MulMsb
                           ? "DensePSI+ (MUL+MSB)"
                           : "DensePSI+ (A2B+AND)";
#elif PSI_MODE_SPARSE
    const char *mode = "1 round + Sparse Ext";
#else
    const char *mode = "1 round";
#endif

    std::cout << "Running Mode: " << mode << " (" << threads << " threads)"
              << std::endl
              << "  Role : " << (role == ROLE_CLIENT ? "client" : "server")
              << std::endl
              << "  HE   : " << ipaddr << ":" << he_port << std::endl;
#if PSI_MODE_2PARTY
    std::cout << "  ABY  : " << ipaddr << ":" << (he_port + 1U);
    std::cout << " (" << kAbyOtThreads << " OT thread(s))";
    std::cout << std::endl;
#endif

#if PSI_MODE_SPARSE
    inbitlen = ceil(log2((1 + epsilon) * server_neles));
    // [Rebuttal, Nov 2026] Keep b = 2^14 bins (the degree-16384 slot count)
    // at degree 32768 too, so the audit leaves the routing problem unchanged.
    addrbitlen = 14;
    outbitlen = inbitlen + ceil(log2(nhashfuns)) - addrbitlen;
#endif

    psi_params params = create_psi_params({
        .inbitlen = inbitlen,
        .addrbitlen = addrbitlen,
        .outbitlen = outbitlen,
        .nhashfuns = nhashfuns,
        .server_neles = server_neles,
        .client_neles = client_neles,
        .epsilon = epsilon,
        .hamming_weight = hamming_weight,
        .poly_modulus_degree = poly_modulus_degree,
        .coeff_modulus_bits = coeff_modulus_bits,
    });

    print_psi_params(params);
    // [Rebuttal, Nov 2026] Confirm SEAL's 128-bit security level, and check the
    // public flooding bound before any work when REBUTTAL_CP is set.
    const auto key_ctx = params.context.key_context_data();
    if (!params.context.parameters_set() || !key_ctx ||
        key_ctx->qualifiers().sec_level != seal::sec_level_type::tc128)
        throw std::runtime_error("SEAL tc128 check failed");
    std::cout << "SEAL_context_tc128=ok" << std::endl;
    if (std::getenv("REBUTTAL_CP")) {
        cp::Plan plan(params.context, params.row_size, params.col_size,
                      params.weight, PSI_MODE_2PARTY);
        if (!plan.fits())
            throw std::runtime_error("public flooding bound does not fit");
    }

    psi_analysis analysis = {0};

#if PSI_MODE_2PARTY
    initialize_log_table();
#endif

    std::cout << "----------------- Prepare -----------------" << std::endl;
    std::cout << "generate random numbers ... " << std::endl;

    if (role == ROLE_SERVER) {

#if PSI_MODE_SPARSE
        std::vector<uint64_t> datas =
            generate_random_longlong(0, params.server_neles, source_bitlen);
#else
        std::vector<psi_element_t> elements;
        if (params.inbitlen > 32) {
            // [Rebuttal, Nov 2026] Wide identifiers: draw server inputs from
            // the full >32-bit domain and check that some exceed 32 bits.
            elements = generate_random_longlong(0, params.server_neles,
                                                params.inbitlen);
            const auto high_ids =
                std::count_if(elements.begin(), elements.end(),
                              [](uint64_t v) { return v >> 32; });
            if (!high_ids)
                throw std::runtime_error(
                    "server inputs did not span the wide domain");
            std::cout << "server_ids_above_uint32=" << high_ids << std::endl;
        } else {
            const auto narrow = generate_random_numbers(params.inbitlen, 0,
                                                        params.server_neles);
            elements.assign(narrow.begin(), narrow.end());
        }
#endif

        std::cout << "prepare server..." << std::endl;
        auto prepare_start = std::chrono::high_resolution_clock::now();

#if PSI_MODE_SPARSE
        sparse_csprng seed_rng;
        bool loaded_public_seed = false;
        sparse_public_seed public_seed{};
        if (sparse_public_seed_file &&
            std::filesystem::exists(*sparse_public_seed_file)) {
            public_seed =
                load_sparse_public_seed_file(*sparse_public_seed_file);
            loaded_public_seed = true;
            if (sparse_public_seed_override &&
                public_seed != *sparse_public_seed_override) {
                throw std::runtime_error(
                    "--sparse-public-seed differs from archived seed file");
            }
        } else {
            public_seed = sparse_public_seed_override
                              ? *sparse_public_seed_override
                              : generate_sparse_public_seed(seed_rng);
            if (sparse_public_seed_file) {
                const auto wire = serialize_sparse_public_seed(public_seed);
                write_sparse_public_seed_file(*sparse_public_seed_file, wire);
            }
        }
        std::cout << "sparse public seed (wire v3): "
                  << format_sparse_public_seed(public_seed);
        if (sparse_public_seed_file)
            std::cout << " file=" << sparse_public_seed_file->string();
        std::cout << std::endl;

        const uint32_t permutation_table_length =
            uint32_t{1} << params.outbitlen;
        const uint32_t permutation_bucket_count =
            static_cast<uint32_t>(params.nbins / params.nhashfuns);
        const auto permutation_start =
            std::chrono::high_resolution_clock::now();
        install_sparse_downstream_permutations(
            params.hs, generate_sparse_downstream_permutations(
                           permutation_table_length,
                           permutation_bucket_count,
                           public_seed.downstream_permutation_seed));
        const auto permutation_end =
            std::chrono::high_resolution_clock::now();
        const uint64_t downstream_permutation_setup_time =
            (permutation_end - permutation_start).count() / 1000000;
        std::cout << "sparse downstream permutations: model=SHAKE256-RO"
                  << " source="
                  << (loaded_public_seed ? "seed-file" : "public-seed")
                  << " L=" << permutation_table_length
                  << " B=" << permutation_bucket_count
                  << " forward_bytes="
                  << params.hs.downstream_permutations.size() *
                         sizeof(uint16_t)
                  << " expansion_time="
                  << downstream_permutation_setup_time << " ms" << std::endl;

        std::cout << "cuckoo hashing..." << std::endl;
        const uint32_t compression_mask =
            params.inbitlen == 32
                ? std::numeric_limits<uint32_t>::max()
                : (uint32_t{1} << params.inbitlen) - 1U;
        auto compression =
            universe_compress(datas, compression_mask, public_seed);
        std::cout << "sparse universe mapping: status=success"
                  << " items=" << compression.hashes.size()
                  << " choices=" << kSparseCompressionChoices
                  << " max_augmenting_search="
                  << compression.max_augmenting_search << std::endl;
        std::vector<uint32_t> elements = std::move(compression.hashes);
        std::vector<uint64_t> fingerprints =
            std::move(compression.fingerprints);
        std::cout << "simple hashing..." << std::endl;
        server_ctx server = prepare_server(params, elements, fingerprints);
        std::vector<uint16_t>().swap(params.hs.downstream_permutations);
        params.hs.permutation_bucket_count = 0;
#else
        std::cout << "simple hashing..." << std::endl;
        server_ctx server = prepare_server(params, elements);
#endif
        auto prepare_end = std::chrono::high_resolution_clock::now();
        uint64_t setup_time = (prepare_end - prepare_start).count() / 1000000;

        int fd = create_server_socket(ipaddr, he_port);
#if PSI_MODE_2PARTY
        std::unique_ptr<MulMsbBitExtraction> mul_msb_extractor;
        std::unique_ptr<A2BAnd> a2b_and_extractor;
        if (bit_extraction == BitExtractionMethod::MulMsb) {
            mul_msb_extractor = std::make_unique<MulMsbBitExtraction>(
                SERVER, ipaddr, he_port + 1U, params.nbins);
        } else {
            a2b_and_extractor = std::make_unique<A2BAnd>(
                SERVER, ipaddr, he_port + 1U, params.nbins);
        }
        std::cout << "preparing ABY connection and base OTs..." << std::endl;
        record_mpc_setup(
            analysis,
            bit_extraction == BitExtractionMethod::MulMsb
                ? mul_msb_extractor->ConnectAndBaseOTs()
                : a2b_and_extractor->ConnectAndBaseOTs());
#endif
        sockaddr_in addr;
        socklen_t addrlen = sizeof(addr);
        std::stringstream ss;

        uint64_t online_time = 0;

#if PSI_MODE_SPARSE
        std::cout << "waiting for sparse setup connection..." << std::endl;
        int setup_client = accept(fd, (sockaddr *)&addr, &addrlen);
        if (setup_client < 0) {
            perror("accept sparse setup");
            close(fd);
            exit(1);
        }
        if (!send_sparse_public_seed(setup_client, public_seed)) {
            perror("send_sparse_public_seed");
            close(setup_client);
            close(fd);
            exit(1);
        }
        analysis.public_seed_size += kSparsePublicSeedWireSize;
        close(setup_client);
        std::cout << "sparse setup seed sent; waiting for online readiness"
                  << std::endl;

        for (int t = 0; t < max_queries; ++t) {
#endif

            std::cout << "waiting client..." << std::endl;
            int client = accept(fd, (sockaddr *)&addr, &addrlen);
            if (client < 0) {
                perror("accept");
                close(fd);
                exit(1);
            }

            char ip_str[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &addr.sin_addr, ip_str, sizeof(ip_str));
            uint16_t cport = ntohs(addr.sin_port);
            std::cout << "connected from " << ip_str << ":" << cport
                      << std::endl;

            const auto server_start = std::chrono::steady_clock::now();
#if PSI_MODE_2PARTY
            std::vector<uint16_t> server_mask_share_a =
                generate_server_mask_share_a(params.nbins);
            std::future<MulProductShares> mul_future;
            if (bit_extraction == BitExtractionMethod::MulMsb) {
                // MUL starts as soon as the fresh HE mask exists and overlaps
                // request receipt and HE response computation.
                mul_future = std::async(
                    std::launch::async,
                    [extractor = mul_msb_extractor.get(),
                     &server_mask_share_a]() {
                        return extractor->RunMulAndPrepareMsb(
                            server_mask_share_a);
                    });
            }
#endif

            const auto he_window_start = std::chrono::steady_clock::now();
            if (!recv_stream(client, ss)) {
                perror("recv_stream");
                close(client);
                close(fd);
                exit(1);
            }
#if PSI_MODE_SPARSE
            analysis.wire_request_size += ss.str().size();
#endif

            std::cout << "server computing..." << std::endl;
            const auto he_compute_start = std::chrono::steady_clock::now();
#if PSI_MODE_2PARTY
            psi_response_ctx res = server_compute_psi(
                server, params, ss, analysis, server_mask_share_a);
#elif PSI_MODE_SPARSE
            psi_response_ctx res = server_compute_psi(
                server, params, ss, analysis, t == 0);
#else
            psi_response_ctx res =
                server_compute_psi(server, params, ss, analysis);
#endif
            const auto he_compute_end = std::chrono::steady_clock::now();

            std::cout << "sending response..." << std::endl;
            if (!send_stream(client, res.stream)) {
                perror("send_stream");
                close(client);
                close(fd);
                exit(1);
            }
#if PSI_MODE_SPARSE
            analysis.wire_response_size += res.stream.str().size();
#endif
            const auto he_window_end = std::chrono::steady_clock::now();
            close(client);
#if PSI_MODE_2PARTY
            if (bit_extraction == BitExtractionMethod::MulMsb) {
                std::cout << "finishing MUL+MSB extraction..." << std::endl;
                const auto mul_exposed_wait_start =
                    std::chrono::steady_clock::now();
                MulProductShares mul_product_shares = mul_future.get();
                analysis.mpc_mul_exposed_wait_ms =
                    std::chrono::duration<double, std::milli>(
                        std::chrono::steady_clock::now() -
                        mul_exposed_wait_start)
                        .count();
                server_finish_mul_msb_extraction(
                    params, analysis, *mul_msb_extractor,
                    std::move(mul_product_shares));
            } else {
                std::cout << "finishing A2B+AND extraction..." << std::endl;
                server_finish_a2b_and(params, analysis, *a2b_and_extractor,
                                      server_mask_share_a);
            }
#endif
            const auto server_end = std::chrono::steady_clock::now();
#if PSI_MODE_2PARTY
            analysis.online_total_time =
                std::chrono::duration<double, std::milli>(server_end -
                                                          server_start)
                    .count();
#else
            online_time += (server_end - server_start).count() / 1000000;
            // [Rebuttal, Nov 2026] Unrounded online time for E2E_METRICS.
            analysis.online_total_time =
                std::chrono::duration<double, std::milli>(server_end -
                                                          server_start)
                    .count();
#endif

#if PSI_MODE_SPARSE
        }
#endif

        close(fd);


        std::cout << "server done." << std::endl;

        std::cout << "Analysis" << std::endl;
        std::cout << "  setup_time  = " << setup_time << " ms" << std::endl;
#if PSI_MODE_SPARSE
        std::cout << "  downstream_permutation_setup_time = "
                  << downstream_permutation_setup_time << " ms" << std::endl;
#endif
#if !PSI_MODE_2PARTY
        std::cout << "  online_time   = " << online_time << " ms" << std::endl;
#endif
        std::cout << "  response_size = " << analysis.res_ct_size / 1000000.0
                  << " MB" << std::endl;
#if PSI_MODE_NORMAL
        // [Rebuttal, Nov 2026] Machine-readable metrics in the same format as
        // DensePSI+ (no MPC phase in DensePSI, hence the zero MPC fields).
        std::cout << "E2E_METRICS role=server prepare_time=" << setup_time
                  << " online_total_time=" << analysis.online_total_time
                  << " cold_total_time="
                  << setup_time + analysis.online_total_time
                  << " he_comm=" << analysis.res_ct_size
                  << " mpc_setup_comm=0 mpc_online_comm=0 base_ot_comm=0"
                  << std::endl;
#endif
#if PSI_MODE_SPARSE
        std::cout << "SPARSE_COMM role=server"
                  << " executions=" << max_queries
                  << " public_seed=" << analysis.public_seed_size
                  << " location_seed=" << kSparseLocationSeedBytes
                  << " downstream_seed=" << kSparseDownstreamSeedBytes
                  << " public_parameters=" << analysis.public_seed_size
                  << " request_payload=" << analysis.wire_request_size
                  << " response_payload=" << analysis.wire_response_size
                  << " total_payload="
                  << analysis.public_seed_size + analysis.wire_request_size +
                         analysis.wire_response_size
                  << " stream_framing="
                  << 2U * max_queries * sizeof(uint32_t)
                  << " total_wire="
                  << analysis.public_seed_size + analysis.wire_request_size +
                         analysis.wire_response_size +
                         2U * max_queries * sizeof(uint32_t)
                  << std::endl;
#endif
#if PSI_MODE_2PARTY
        std::cout << "  aby_server_setup  = "
                  << analysis.server_setup_sent / 1000000.0 << " MB"
                  << std::endl;
        std::cout << "  aby_server_online = "
                  << analysis.server_online_sent / 1000000.0 << " MB"
                  << std::endl;
        std::cout << "  aby_server_setup_time  = " << analysis.server_setup_time
                  << " ms" << std::endl;
        std::cout << "  aby_server_online_time = "
                  << analysis.server_online_time << " ms" << std::endl;
        print_mpc_analysis(analysis);
        print_e2e_metrics(
            analysis, SERVER, setup_time, threads, bit_extraction, he_port,
            std::chrono::duration<double, std::milli>(
                he_window_end - he_window_start).count(),
            std::chrono::duration<double, std::milli>(
                he_compute_end - he_compute_start).count());
#endif
    } else {
        std::cout << "prepare client..." << std::endl;

        uint32_t intersection_count = 0;
        uint64_t setup_time = 0;
        uint64_t online_time = 0;

#if PSI_MODE_SPARSE
        std::vector<uint64_t> datas = generate_random_longlong(
            params.server_neles - intersection_size,
            params.server_neles - intersection_size + params.client_neles,
            source_bitlen);

        std::vector<bool> found(params.client_neles);
        sparse_public_seed public_seed{};
        uint64_t downstream_permutation_setup_time = 0;
        uint64_t public_parameter_setup_time = 0;
        sparse_query_routing query_routing{};
        const auto key_setup_start =
            std::chrono::high_resolution_clock::now();
        client_ctx client = prepare_client(params);
        const auto key_setup_end = std::chrono::high_resolution_clock::now();
        setup_time +=
            (key_setup_end - key_setup_start).count() / 1000000;

        const auto public_setup_start =
            std::chrono::high_resolution_clock::now();
        std::cout << "connecting for sparse setup..." << std::endl;
        int setup_fd = create_client_socket(ipaddr, he_port);
        if (!receive_sparse_public_seed(setup_fd, public_seed)) {
            perror("receive_sparse_public_seed");
            close(setup_fd);
            exit(1);
        }
        close(setup_fd);
        analysis.public_seed_size += kSparsePublicSeedWireSize;
        if (sparse_public_seed_override &&
            public_seed != *sparse_public_seed_override) {
            throw std::runtime_error(
                "server public seed differs from CLI override");
        }
        if (sparse_public_seed_file) {
            if (std::filesystem::exists(*sparse_public_seed_file)) {
                const sparse_public_seed archived_seed =
                    load_sparse_public_seed_file(*sparse_public_seed_file);
                if (archived_seed != public_seed) {
                    throw std::runtime_error(
                        "server public seed differs from "
                        "--sparse-public-seed-file");
                }
            } else {
                const auto wire = serialize_sparse_public_seed(public_seed);
                write_sparse_public_seed_file(*sparse_public_seed_file, wire);
            }
        }
        std::cout << "sparse public seed (wire v3): "
                  << format_sparse_public_seed(public_seed) << std::endl;

        const uint32_t permutation_table_length =
            uint32_t{1} << params.outbitlen;
        const uint32_t permutation_bucket_count =
            static_cast<uint32_t>(params.nbins / params.nhashfuns);
        const auto permutation_start =
            std::chrono::high_resolution_clock::now();
        install_sparse_downstream_permutations(
            params.hs, generate_sparse_downstream_permutations(
                           permutation_table_length,
                           permutation_bucket_count,
                           public_seed.downstream_permutation_seed));
        const auto permutation_end =
            std::chrono::high_resolution_clock::now();
        downstream_permutation_setup_time =
            (permutation_end - permutation_start).count() / 1000000;
        std::cout << "sparse downstream permutations: model=SHAKE256-RO"
                  << " source=server-seed"
                  << " L=" << permutation_table_length
                  << " B=" << permutation_bucket_count
                  << " forward_bytes="
                  << params.hs.downstream_permutations.size() *
                         sizeof(uint16_t)
                  << " expansion_time=" << downstream_permutation_setup_time
                  << " ms" << std::endl;

        const uint32_t compression_mask =
            params.inbitlen == 32
                ? std::numeric_limits<uint32_t>::max()
                : (uint32_t{1} << params.inbitlen) - 1U;
        const std::vector<query_t> candidates =
            construct_query_candidates(datas, compression_mask, public_seed);
        query_routing = route_sparse_query_candidates(
            params.hs, candidates, max_queries);
        std::vector<uint16_t>().swap(params.hs.downstream_permutations);
        params.hs.permutation_bucket_count = 0;
        const auto public_setup_end =
            std::chrono::high_resolution_clock::now();
        public_parameter_setup_time =
            (public_setup_end - public_setup_start).count() / 1000000;
        setup_time += public_parameter_setup_time;

        std::cout << "sparse query routing: status=success"
                  << " candidates=" << query_routing.candidate_count
                  << " k=" << params.nhashfuns
                  << " executions=" << max_queries
                  << " max_multiplicity="
                  << query_routing.max_compressed_multiplicity
                  << " max_bucket_load=" << query_routing.max_bucket_load
                  << " execution_loads=";
        for (size_t i = 0; i < query_routing.execution_loads.size(); ++i) {
            if (i != 0)
                std::cout << ',';
            std::cout << query_routing.execution_loads[i];
        }
        std::cout << " public_setup_time=" << public_parameter_setup_time
                  << " ms" << std::endl;

        for (int t = 0; t < max_queries; ++t) {
            std::cout << "connecting to server..." << std::endl;
            int fd = create_client_socket(ipaddr, he_port);
            const auto &preassigned_table =
                query_routing.execution_tables.at(t);
            std::cout << "there are " << query_routing.execution_loads.at(t)
                      << " elements in this query." << std::endl;

#else
        std::vector<psi_element_t> elements;
        if (params.inbitlen > 32) {
            // [Rebuttal, Nov 2026] Wide identifiers. The last client element
            // is a negative that shares its low 32 bits with a positive, so a
            // truncation to 32 bits would be caught by the exact lane check.
            elements = generate_random_longlong(
                params.server_neles - intersection_size,
                params.server_neles - intersection_size + params.client_neles,
                params.inbitlen);
            if (intersection_size > 0 &&
                static_cast<size_t>(intersection_size) < elements.size()) {
                elements.back() = elements.front() ^ (uint64_t{1} << 32);
                std::cout << "high_bit_pair=" << elements.front() << ","
                          << elements.back() << std::endl;
            }
        } else {
            const auto narrow = generate_random_numbers(
                params.inbitlen, params.server_neles - intersection_size,
                params.server_neles - intersection_size + params.client_neles);
            elements.assign(narrow.begin(), narrow.end());
        }
#endif

#if !PSI_MODE_SPARSE
            auto prepare_start = std::chrono::high_resolution_clock::now();
            client_ctx client = prepare_client(params);
            auto prepare_end = std::chrono::high_resolution_clock::now();
            setup_time += (prepare_end - prepare_start).count() / 1000000;
#endif

#if !PSI_MODE_SPARSE
            std::cout << "connecting to server..." << std::endl;
            int fd = create_client_socket(ipaddr, he_port);
#endif
#if PSI_MODE_2PARTY
            std::unique_ptr<MulMsbBitExtraction> mul_msb_extractor;
            std::unique_ptr<A2BAnd> a2b_and_extractor;
            if (bit_extraction == BitExtractionMethod::MulMsb) {
                mul_msb_extractor = std::make_unique<MulMsbBitExtraction>(
                    CLIENT, ipaddr, he_port + 1U, params.nbins);
            } else {
                a2b_and_extractor = std::make_unique<A2BAnd>(
                    CLIENT, ipaddr, he_port + 1U, params.nbins);
            }
            std::future<MulProductShares> mul_future;
            std::cout << "preparing ABY connection and base OTs..." << std::endl;
            record_mpc_setup(
                analysis,
                bit_extraction == BitExtractionMethod::MulMsb
                    ? mul_msb_extractor->ConnectAndBaseOTs()
                    : a2b_and_extractor->ConnectAndBaseOTs());
#endif

            auto send_start = std::chrono::high_resolution_clock::now();
            std::cout << "making request..." << std::endl;
#if PSI_MODE_SPARSE
            psi_request_ctx req = client_make_request(
                client, params, analysis, std::span<uint32_t>{}, {},
                preassigned_table, t == 0);
#elif PSI_MODE_2PARTY
            std::function<void(const std::vector<uint16_t> &)>
                on_multiplier_ready;
            if (bit_extraction == BitExtractionMethod::MulMsb) {
                on_multiplier_ready =
                    [extractor = mul_msb_extractor.get(), &mul_future](
                        const std::vector<uint16_t> &multiplier_m) {
                        if (mul_future.valid())
                            throw std::logic_error(
                                "arithmetic MUL phase launched more than once");
                        mul_future = std::async(
                            std::launch::async,
                            [extractor, multiplier_m]() {
                                return extractor->RunMulAndPrepareMsb(
                                    multiplier_m);
                            });
                    };
            }
            psi_request_ctx req = client_make_request(
                client, params, analysis, elements, {}, on_multiplier_ready);
            if (bit_extraction == BitExtractionMethod::MulMsb &&
                !mul_future.valid()) {
                throw std::logic_error(
                    "request construction did not launch arithmetic MUL "
                    "phase");
            }
#else
            psi_request_ctx req =
                client_make_request(client, params, analysis, elements);
#endif

#if PSI_MODE_SPARSE
            analysis.wire_request_size += req.stream.str().size();
#endif

            std::cout << "sending request..." << std::endl;
            if (!send_stream(fd, req.stream)) {
                perror("send_stream");
                close(fd);
                exit(1);
            }
            auto send_end = std::chrono::high_resolution_clock::now();
#if !PSI_MODE_2PARTY
            online_time += (send_end - send_start).count() / 1000000;
#endif

            std::cout << "waiting response..." << std::endl;
            std::stringstream ss;
            if (!recv_stream(fd, ss)) {
                perror("recv_stream");
                close(fd);
                exit(1);
            }
#if PSI_MODE_SPARSE
            analysis.wire_response_size += ss.str().size();
#endif
            close(fd);

#if PSI_MODE_SPARSE
            std::cout << "client analyzing (sparse)..." << std::endl;
            auto analysis_start = std::chrono::high_resolution_clock::now();
            auto decrypted =
                client_analyze_response_noaby(client, params, ss, analysis);
            uint32_t count = 0;
            // [Rebuttal, Nov 2026] Scan nbins lanes, not all slots: at degree
            // 32768 (noise audit) the ciphertext has more slots than bins.
            for (size_t i = 0; i < params.nbins; ++i) {
                if (decrypted[i] == 0 && client.indexes_table[i] != DUMMY &&
                    !found[client.indexes_table[i]]) {
                    found[client.indexes_table[i]] = 1;
                    std::cout << "intersection: datas["
                              << client.indexes_table[i]
                              << "] = " << datas[client.indexes_table[i]]
                              << std::endl;
                    count += 1;
                }
            }
            std::cout << "find " << count << " new intersection elements."
                      << std::endl;
            intersection_count += count;
            auto analysis_end = std::chrono::high_resolution_clock::now();
            online_time += (analysis_end - analysis_start).count() / 1000000;
        }
#endif

#if PSI_MODE_NORMAL
        std::cout << "client analyzing..." << std::endl;
        auto analysis_start = std::chrono::high_resolution_clock::now();
        auto decrypted =
            client_analyze_response_noaby(client, params, ss, analysis);
        for (size_t i = 0; i < decrypted.size(); ++i) {
            if (decrypted[i] == 1) {
                intersection_count += 1;
            }
        }
        auto analysis_end = std::chrono::high_resolution_clock::now();
        online_time += (analysis_end - analysis_start).count() / 1000000;
        // [Rebuttal, Nov 2026] End-to-end online time for E2E_METRICS.
        analysis.online_total_time =
            std::chrono::duration<double, std::milli>(analysis_end - send_start)
                .count();
        {
            // [Rebuttal, Nov 2026] Exact lane-by-lane correctness check: every
            // slot must decrypt to 1 iff its cuckoo bin holds an intersection
            // element (the first intersection_size client elements).
            std::vector<additional_data> indices(elements.size());
            for (size_t i = 0; i < indices.size(); ++i)
                indices[i].index = i;
            const auto bins = cuckoo_hash(params.hs, elements, indices);
            for (size_t i = 0; i < decrypted.size(); ++i) {
                const bool expected =
                    i < bins.size() && bins[i].value != DUMMY &&
                    bins[i].data.index < static_cast<size_t>(intersection_size);
                if (decrypted[i] != static_cast<uint64_t>(expected))
                    throw std::runtime_error(
                        "incorrect DensePSI membership lane");
            }
            std::cout << "exact_lane_check=" << bins.size() << "/"
                      << bins.size() << std::endl;
        }
#endif

#if PSI_MODE_2PARTY
        if (bit_extraction == BitExtractionMethod::MulMsb) {
            std::cout << "finishing MUL+MSB extraction..." << std::endl;
            intersection_count = client_analyze_response_mul_msb(
                client, params, ss, analysis, *mul_msb_extractor, mul_future);
        } else {
            std::cout << "finishing A2B+AND extraction..." << std::endl;
            intersection_count = client_finish_a2b_and(
                client, params, ss, analysis, *a2b_and_extractor);
        }
        const auto e2e_end = std::chrono::high_resolution_clock::now();
        analysis.online_total_time =
            std::chrono::duration<double, std::milli>(e2e_end - send_start)
                .count();
        online_time += static_cast<uint64_t>(analysis.online_total_time);
        if (bit_extraction == BitExtractionMethod::MulMsb) {
            // [Rebuttal, Nov 2026] Exact lane-by-lane correctness check of the
            // MUL+MSB output bits, plus a check that the permutation hash
            // inverts to the full (possibly >32-bit) identifier.
            std::vector<additional_data> indices(elements.size());
            for (size_t i = 0; i < indices.size(); ++i)
                indices[i].index = i;
            const auto bins = cuckoo_hash(params.hs, elements, indices);
            if (client.measured_bits.size() != bins.size())
                throw std::runtime_error("result lane count mismatch");
            for (size_t i = 0; i < bins.size(); ++i) {
                const bool expected =
                    bins[i].value != DUMMY &&
                    bins[i].data.index < static_cast<size_t>(intersection_size);
                if (client.measured_bits[i] != expected)
                    throw std::runtime_error("incorrect membership output lane");
                if (bins[i].value != DUMMY &&
                    hash_inverse(params.hs, i, bins[i].value) !=
                        elements.at(bins[i].data.index))
                    throw std::runtime_error(
                        "identifier truncation in permutation hash");
            }
            std::cout << "exact_lane_check=" << bins.size() << "/"
                      << bins.size() << std::endl;
        }
#endif

        std::cout << "client done." << std::endl;

#if PSI_MODE_SPARSE
        intersection_size = std::max(intersection_size, 0);
        // [Rebuttal, Nov 2026] Exact per-element check: exactly the first
        // intersection_size client elements must be reported as members.
        for (size_t i = 0; i < found.size(); ++i)
            if (bool(found[i]) != (i < size_t(intersection_size)))
                throw std::runtime_error("individual sparse membership mismatch");
        std::cout << "AUDIT exact_sparse_membership=" << found.size() << "\n";
        const bool sparse_intersection_correct =
            intersection_count == static_cast<uint32_t>(intersection_size);
        std::cout << "intersection_count = " << intersection_count << "/"
                  << intersection_size << std::endl;
        std::cout << "error rate = "
                  << (static_cast<double>(intersection_count) -
                      static_cast<double>(intersection_size)) /
                         params.client_neles * 100.0
                  << "%" << std::endl;
        if (!sparse_intersection_correct) {
            std::cerr << "[error] sparse intersection incorrect: "
                      << intersection_count << " (expect "
                      << intersection_size << ")" << std::endl;
        }
#else
        std::cout << "intersection_count = " << intersection_count << "/"
                  << intersection_size << std::endl;
        if (intersection_count != intersection_size) {
            std::cerr << "[error] intersection incorrent: "
                      << intersection_count << " (expect " << intersection_size
                      << ")" << std::endl;
            std::abort();
        } else {
            std::cout << "[ok] intersection is correct" << std::endl;
        }
#endif

        std::cout << "Analysis" << std::endl;
        std::cout << "  setup_time   = " << setup_time << " ms" << std::endl;
#if PSI_MODE_SPARSE
        std::cout << "  downstream_permutation_setup_time = "
                  << downstream_permutation_setup_time << " ms" << std::endl;
        std::cout << "  public_parameter_setup_time = "
                  << public_parameter_setup_time << " ms" << std::endl;
#endif
#if !PSI_MODE_2PARTY
        std::cout << "  online_time  = " << online_time << " ms" << std::endl;
#endif
        std::cout << "  req_relin_keys = "
                  << analysis.req_relin_size / 1000000.0 << " MB" << std::endl;
        std::cout << "  req_cts_size   = " << analysis.req_cts_size / 1000000.0
                  << " MB" << std::endl;
#if PSI_MODE_NORMAL
        // [Rebuttal, Nov 2026] Machine-readable metrics (see server side).
        std::cout << "E2E_METRICS role=client prepare_time=" << setup_time
                  << " online_total_time=" << analysis.online_total_time
                  << " cold_total_time="
                  << setup_time + analysis.online_total_time
                  << " he_comm="
                  << analysis.req_relin_size + analysis.req_cts_size
                  << " mpc_setup_comm=0 mpc_online_comm=0 base_ot_comm=0"
                  << std::endl;
#endif
#if PSI_MODE_SPARSE
        std::cout << "SPARSE_COMM role=client"
                  << " executions=" << max_queries
                  << " public_seed=" << analysis.public_seed_size
                  << " location_seed=" << kSparseLocationSeedBytes
                  << " downstream_seed=" << kSparseDownstreamSeedBytes
                  << " public_parameters=" << analysis.public_seed_size
                  << " relin_key=" << analysis.req_relin_size
                  << " query_ciphertexts=" << analysis.req_cts_size
                  << " request_payload=" << analysis.wire_request_size
                  << " response_payload=" << analysis.wire_response_size
                  << " total_payload="
                  << analysis.public_seed_size + analysis.wire_request_size +
                         analysis.wire_response_size
                  << " stream_framing="
                  << 2U * max_queries * sizeof(uint32_t)
                  << " total_wire="
                  << analysis.public_seed_size + analysis.wire_request_size +
                         analysis.wire_response_size +
                         2U * max_queries * sizeof(uint32_t)
                  << std::endl;
#endif
#if PSI_MODE_2PARTY
        std::cout << "  aby_client_setup   = "
                  << analysis.client_setup_sent / 1000000.0 << " MB"
                  << std::endl;
        std::cout << "  aby_client_online  = "
                  << analysis.client_online_sent / 1000000.0 << " MB"
                  << std::endl;
        std::cout << "  aby_client_setup_time  = " << analysis.client_setup_time
                  << " ms" << std::endl;
        std::cout << "  aby_client_online_time = "
                  << analysis.client_online_time << " ms" << std::endl;
        print_mpc_analysis(analysis);
        print_e2e_metrics(analysis, CLIENT, setup_time, threads,
                          bit_extraction, he_port, 0.0, 0.0);
#endif
#if PSI_MODE_SPARSE
        if (!sparse_intersection_correct)
            return 1;
#endif
    }

    return 0;
}
