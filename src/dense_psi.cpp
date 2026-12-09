// DensePSI and DensePSI+ driver. SparsePSI has its own driver in
// sparse_psi.cpp; both share psi_common.h.
#include "psi_common.h"

int main(int argc, char *argv[]) {

    int threads = 1;
    uint32_t inbitlen = 24;
    uint32_t addrbitlen = 13;
    uint32_t outbitlen = 12;
    uint32_t server_neles = 1 << 22;
    uint32_t client_neles = 1 << 10;
    uint32_t poly_modulus_degree = 8192;
    uint32_t nhashfuns = 2;
    uint32_t hamming_weight = 4;
    int role = ROLE_CLIENT;
    const char *ipaddr = "127.0.0.1";
    uint32_t port_arg = 9998;
    int intersection_size = 103;
#if PSI_MODE_2PARTY
    BitExtractionMethod bit_extraction = BitExtractionMethod::MulMsb;
#endif

    double epsilon = 0.2;
    std::vector<int> coeff_modulus_bits;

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
            break;
        case 1002:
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
            break;
        default:
            std::cerr
                << "Usage: " << argv[0]
                << " [-i N] [-a N] [-o N] [-s N] [-c N] [-n N] [-j N] [-p N] "
                   "[-h N] [-w N] [-S/-C] [-A ipaddr] [-P port]"
                << std::endl
                << "== PSI ==" << std::endl
                << "  --inbitlen/-i        Total bit-length for domain of "
                   "definition (default 24, max 36)"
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
                   "(default 4)"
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
    // Confirm SEAL's 128-bit security level, and check the
    // public flooding bound before any work when PSI_CIRCUIT_PRIVACY is set.
    const auto key_ctx = params.context.key_context_data();
    if (!params.context.parameters_set() || !key_ctx ||
        key_ctx->qualifiers().sec_level != seal::sec_level_type::tc128)
        throw std::runtime_error("SEAL tc128 check failed");
    std::cout << "SEAL_context_tc128=ok" << std::endl;
    if (std::getenv("PSI_CIRCUIT_PRIVACY")) {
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

        std::vector<psi_element_t> elements;
        if (params.inbitlen > 32) {
            // Wide identifiers: draw server inputs from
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

        std::cout << "prepare server..." << std::endl;
        auto prepare_start = std::chrono::high_resolution_clock::now();

        std::cout << "simple hashing..." << std::endl;
        server_ctx server = prepare_server(params, elements);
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

            std::cout << "server computing..." << std::endl;
            const auto he_compute_start = std::chrono::steady_clock::now();
#if PSI_MODE_2PARTY
            psi_response_ctx res = server_compute_psi(
                server, params, ss, analysis, server_mask_share_a);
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
            // Unrounded online time for E2E_METRICS.
            analysis.online_total_time =
                std::chrono::duration<double, std::milli>(server_end -
                                                          server_start)
                    .count();
#endif


        close(fd);


        std::cout << "server done." << std::endl;

        std::cout << "Analysis" << std::endl;
        std::cout << "  setup_time  = " << setup_time << " ms" << std::endl;
#if !PSI_MODE_2PARTY
        std::cout << "  online_time   = " << online_time << " ms" << std::endl;
#endif
        std::cout << "  response_size = " << analysis.res_ct_size / 1000000.0
                  << " MB" << std::endl;
#if PSI_MODE_NORMAL
        // Machine-readable metrics in the same format as
        // DensePSI+ (no MPC phase in DensePSI, hence the zero MPC fields).
        std::cout << "E2E_METRICS role=server prepare_time=" << setup_time
                  << " online_total_time=" << analysis.online_total_time
                  << " cold_total_time="
                  << setup_time + analysis.online_total_time
                  << " he_comm=" << analysis.res_ct_size
                  << " mpc_setup_comm=0 mpc_online_comm=0 base_ot_comm=0"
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

        std::vector<psi_element_t> elements;
        if (params.inbitlen > 32) {
            // Wide identifiers. The last client element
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

            auto prepare_start = std::chrono::high_resolution_clock::now();
            client_ctx client = prepare_client(params);
            auto prepare_end = std::chrono::high_resolution_clock::now();
            setup_time += (prepare_end - prepare_start).count() / 1000000;

            std::cout << "connecting to server..." << std::endl;
            int fd = create_client_socket(ipaddr, he_port);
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
#if   PSI_MODE_2PARTY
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
            close(fd);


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
        // End-to-end online time for E2E_METRICS.
        analysis.online_total_time =
            std::chrono::duration<double, std::milli>(analysis_end - send_start)
                .count();
        {
            // Exact lane-by-lane correctness check: every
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
            // Exact lane-by-lane correctness check of the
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

        std::cout << "Analysis" << std::endl;
        std::cout << "  setup_time   = " << setup_time << " ms" << std::endl;
#if !PSI_MODE_2PARTY
        std::cout << "  online_time  = " << online_time << " ms" << std::endl;
#endif
        std::cout << "  req_relin_keys = "
                  << analysis.req_relin_size / 1000000.0 << " MB" << std::endl;
        std::cout << "  req_cts_size   = " << analysis.req_cts_size / 1000000.0
                  << " MB" << std::endl;
#if PSI_MODE_NORMAL
        // Machine-readable metrics (see server side).
        std::cout << "E2E_METRICS role=client prepare_time=" << setup_time
                  << " online_total_time=" << analysis.online_total_time
                  << " cold_total_time="
                  << setup_time + analysis.online_total_time
                  << " he_comm="
                  << analysis.req_relin_size + analysis.req_cts_size
                  << " mpc_setup_comm=0 mpc_online_comm=0 base_ot_comm=0"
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
    }

    return 0;
}
