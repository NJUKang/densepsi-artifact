#include <ENCRYPTO_utils/crypto/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <barrier>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {

using Digest = std::array<uint8_t, EVP_MAX_MD_SIZE>;

Digest reference_hash(const EVP_MD *algorithm, const uint8_t *input,
                      size_t size, uint64_t counter) {
    std::vector<uint8_t> prefixed(sizeof(counter) + size);
    // Preserve ENCRYPTO_utils' existing native-byte-order counter encoding.
    std::memcpy(prefixed.data(), &counter, sizeof(counter));
    std::memcpy(prefixed.data() + sizeof(counter), input, size);
    Digest result{};
    unsigned int length = 0;
    if (EVP_Digest(prefixed.data(), prefixed.size(), result.data(), &length,
                   algorithm, nullptr) != 1)
        throw std::runtime_error("reference hash failed");
    return result;
}

void test_hash_vectors() {
    for (uint32_t security : {80U, 112U, 128U, 192U, 256U}) {
        crypto crypt(security);
        const auto bytes = crypt.get_hash_bytes();
        const EVP_MD *algorithm = bytes == 20 ? EVP_sha1()
                                 : bytes == 32 ? EVP_sha256() : EVP_sha512();
        std::array<uint8_t, 384> input{};
        for (size_t i = 0; i < input.size(); ++i)
            input[i] = static_cast<uint8_t>(i * 37 + security);
        for (size_t size : {size_t{0}, size_t{1}, size_t{16}, input.size()}) {
            for (uint64_t counter : {uint64_t{0}, uint64_t{1},
                                     std::numeric_limits<uint64_t>::max()}) {
                const auto expected = reference_hash(algorithm, input.data(), size, counter);
                for (uint32_t output_size : {1U, 16U, bytes}) {
                    Digest actual;
                    actual.fill(0xa5);
                    crypt.hash_ctr(actual.data(), output_size, input.data(), size, counter);
                    if (!std::equal(actual.begin(), actual.begin() + output_size,
                                    expected.begin()))
                        throw std::runtime_error("hash_ctr changed digest or counter encoding");
                    if (!std::all_of(actual.begin() + output_size, actual.end(),
                                     [](uint8_t x) { return x == 0xa5; }))
                        throw std::runtime_error("hash_ctr wrote past requested digest size");
                }
            }
        }
    }
    std::cout << "hash_ctr reference vectors passed (SHA1/SHA256/SHA512)\n";
}

void test_concurrent_hashes() {
    constexpr unsigned workers = 4;
    constexpr size_t iterations = 500000;
    constexpr size_t vectors = 64;
    crypto shared(128);
    std::barrier start(workers);
    std::atomic<size_t> mismatches{0};
    std::vector<std::thread> threads;
    for (unsigned id = 0; id < workers; ++id) {
        threads.emplace_back([&, id] {
            std::array<uint8_t, 384> input;
            input.fill(static_cast<uint8_t>(17 + id * 43));
            std::array<Digest, vectors> expected;
            for (size_t i = 0; i < vectors; ++i)
                expected[i] = reference_hash(EVP_sha256(), input.data(), input.size(), i);
            Digest actual{};
            size_t errors = 0;
            // Synchronize only the start: a per-call barrier can mask the race.
            start.arrive_and_wait();
            for (size_t i = 0; i < iterations; ++i) {
                const size_t index = i % vectors;
                shared.hash_ctr(actual.data(), 32, input.data(), input.size(), index);
                errors += !std::equal(actual.begin(), actual.begin() + 32,
                                      expected[index].begin());
            }
            mismatches += errors;
        });
    }
    for (auto &thread : threads)
        thread.join();
    std::cout << "hash_ctr concurrent calls=" << workers * iterations
              << " mismatches=" << mismatches << std::endl;
    if (mismatches != 0)
        throw std::runtime_error("shared crypto instance produced incorrect concurrent hashes");
}

} // namespace

int main() {
    try {
        test_hash_vectors();
        test_concurrent_hashes();
        return 0;
    } catch (const std::exception &error) {
        std::cerr << error.what() << std::endl;
        return 1;
    }
}
