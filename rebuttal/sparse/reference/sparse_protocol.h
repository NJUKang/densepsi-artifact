#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <numeric>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

// The fingerprint field is the first prime above 2^56.  The affine family
// below therefore has collision probability 1/p < 2^-56, while its nonzero
// encoding still fits in a 57-bit BGV batching plaintext modulus.
inline constexpr uint64_t kSparseFingerprintPrime =
    UINT64_C(72057594037928017); // 2^56 + 81
inline constexpr int kSparsePlainModulusBits = 57;
inline constexpr size_t kSparseCompressionChoices = 3;
inline constexpr size_t kSparseDownstreamChoices = 2;
inline constexpr size_t kSparseLocationSeedBytes = 32;
inline constexpr size_t kSparseDownstreamSeedBytes = 32;

struct sparse_public_seed {
    // Public SHA-256 random-oracle seed for H_0,H_1,H_2.
    std::array<uint8_t, kSparseLocationSeedBytes> location_hash_seed;
    // Public SHAKE256 seed for domain-separated Fisher--Yates permutations.
    // It is sampled only after the protocol inputs have been fixed.
    std::array<uint8_t, kSparseDownstreamSeedBytes>
        downstream_permutation_seed;
    uint64_t coefficient_low;
    uint64_t coefficient_high;
    uint64_t offset;

    friend bool operator==(const sparse_public_seed &,
                           const sparse_public_seed &) = default;
};

inline void validate_sparse_public_seed(const sparse_public_seed &seed) {
    if (seed.coefficient_low >= kSparseFingerprintPrime ||
        seed.coefficient_high >= kSparseFingerprintPrime ||
        seed.offset >= kSparseFingerprintPrime) {
        throw std::invalid_argument(
            "fingerprint seed coefficients must be smaller than the "
            "fingerprint prime");
    }
}

// For distinct 64-bit inputs, at least one of the two 32-bit limb differences
// is nonzero in F_p.  Uniform independent (a_low, a_high, b) therefore make
// (a_low*x_low + a_high*x_high + b) mod p an exact pairwise-independent hash.
// Adding one is a bijection into [1,p], so an empty sparse-table cell can keep
// using zero without sacrificing pairwise independence.
inline uint64_t sparse_fingerprint(uint64_t input,
                                   const sparse_public_seed &seed) {
    const uint64_t low = static_cast<uint32_t>(input);
    const uint64_t high = input >> 32U;
    const __uint128_t sum =
        static_cast<__uint128_t>(seed.coefficient_low) * low +
        static_cast<__uint128_t>(seed.coefficient_high) * high + seed.offset;
    return static_cast<uint64_t>(sum % kSparseFingerprintPrime) + 1U;
}

// One domain-separated SHA-256 invocation yields the three 32-bit random-
// oracle words used by the compression mapping. Callers mask them to N'-1.
inline std::array<uint32_t, kSparseCompressionChoices>
sparse_location_hashes(
    uint64_t input,
    const std::array<uint8_t, kSparseLocationSeedBytes> &location_seed) {
    std::array<uint8_t, 48> ro_input{};
    static constexpr std::array<uint8_t, 8> domain{
        'S', 'P', 'S', 'I', '-', 'H', '3', 1};
    std::copy(domain.begin(), domain.end(), ro_input.begin());
    std::copy(location_seed.begin(), location_seed.end(), ro_input.begin() + 8);
    for (size_t i = 0; i < sizeof(input); ++i)
        ro_input[40 + i] = static_cast<uint8_t>(input >> (56U - 8U * i));

    std::array<uint8_t, SHA256_DIGEST_LENGTH> digest{};
    if (SHA256(ro_input.data(), ro_input.size(), digest.data()) == nullptr)
        throw std::runtime_error("SHA-256 location hashing failed");
    std::array<uint32_t, kSparseCompressionChoices> result{};
    for (size_t choice = 0; choice < result.size(); ++choice) {
        const size_t offset = 4 * choice;
        result[choice] =
            (static_cast<uint32_t>(digest[offset]) << 24U) |
            (static_cast<uint32_t>(digest[offset + 1U]) << 16U) |
            (static_cast<uint32_t>(digest[offset + 2U]) << 8U) |
            digest[offset + 3U];
    }
    return result;
}

template <typename NextWord>
uint64_t rejection_sample_below(uint64_t upper_bound, NextWord &&next_word) {
    if (upper_bound == 0)
        throw std::invalid_argument("random-sampling bound must be nonzero");
    if (upper_bound == 1)
        return 0;

    const unsigned int bits = std::bit_width(upper_bound - 1U);
    const uint64_t mask =
        bits == 64 ? std::numeric_limits<uint64_t>::max()
                   : (uint64_t{1} << bits) - 1U;
    while (true) {
        const uint64_t candidate = next_word() & mask;
        if (candidate < upper_bound)
            return candidate;
    }
}

class sparse_csprng {
  public:
    uint64_t next_word() {
        if (next_ == words_.size())
            refill();
        return words_[next_++];
    }

    uint64_t uniform_below(uint64_t upper_bound) {
        return rejection_sample_below(upper_bound,
                                      [this]() { return next_word(); });
    }

    uint64_t nonzero_mod(uint64_t modulus) {
        if (modulus <= 1)
            throw std::invalid_argument(
                "nonzero modular sampling requires modulus > 1");
        return uniform_below(modulus - 1U) + 1U;
    }

    void fill_bytes(std::span<uint8_t> output) {
        while (!output.empty()) {
            const size_t count = std::min(
                output.size(),
                static_cast<size_t>(std::numeric_limits<int>::max()));
            if (RAND_bytes(output.data(), static_cast<int>(count)) != 1)
                throw std::runtime_error("OpenSSL RAND_bytes failed");
            output = output.subspan(count);
        }
    }

  private:
    void refill() {
        static_assert(sizeof(words_) <=
                      static_cast<size_t>(std::numeric_limits<int>::max()));
        if (RAND_bytes(reinterpret_cast<unsigned char *>(words_.data()),
                       static_cast<int>(sizeof(words_))) != 1) {
            throw std::runtime_error("OpenSSL RAND_bytes failed");
        }
        next_ = 0;
    }

    std::array<uint64_t, 256> words_{};
    size_t next_ = words_.size();
};

inline sparse_public_seed generate_sparse_public_seed(sparse_csprng &rng) {
    sparse_public_seed seed{
        .coefficient_low = rng.uniform_below(kSparseFingerprintPrime),
        .coefficient_high = rng.uniform_below(kSparseFingerprintPrime),
        .offset = rng.uniform_below(kSparseFingerprintPrime),
    };
    rng.fill_bytes(seed.location_hash_seed);
    rng.fill_bytes(seed.downstream_permutation_seed);
    return seed;
}

inline std::vector<uint64_t> generate_nonzero_sparse_masks(size_t count,
                                                           uint64_t modulus,
                                                           sparse_csprng &rng) {
    std::vector<uint64_t> masks(count);
    for (uint64_t &mask : masks)
        mask = rng.nonzero_mod(modulus);
    return masks;
}

class sparse_shake_permutation_stream {
  public:
    sparse_shake_permutation_stream(
        const std::array<uint8_t, kSparseDownstreamSeedBytes> &seed,
        uint32_t choice, uint32_t low_part)
        : seed_(seed), choice_(choice), low_part_(low_part) {}

    uint64_t uniform_below(uint64_t upper_bound) {
        return rejection_sample_below(upper_bound, [this]() {
            return static_cast<uint64_t>(next_u16());
        });
    }

  private:
    uint16_t next_u16() {
        if (offset_ + sizeof(uint16_t) > block_.size())
            refill();
        const uint16_t value = static_cast<uint16_t>(
            (static_cast<uint16_t>(block_[offset_]) << 8U) |
            block_[offset_ + 1U]);
        offset_ += sizeof(uint16_t);
        return value;
    }

    void refill() {
        using md_ctx_ptr =
            std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
        md_ctx_ptr context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        if (!context)
            throw std::runtime_error("EVP_MD_CTX_new failed");

        static constexpr std::string_view domain =
            "SparsePSI/downstream-permutation/v1";
        std::array<uint8_t, 16> coordinates{};
        store_u32(choice_, coordinates.data());
        store_u32(low_part_, coordinates.data() + 4);
        store_u64(block_counter_, coordinates.data() + 8);
        if (EVP_DigestInit_ex(context.get(), EVP_shake256(), nullptr) != 1 ||
            EVP_DigestUpdate(context.get(), domain.data(), domain.size()) != 1 ||
            EVP_DigestUpdate(context.get(), seed_.data(), seed_.size()) != 1 ||
            EVP_DigestUpdate(context.get(), coordinates.data(),
                             coordinates.size()) != 1 ||
            EVP_DigestFinalXOF(context.get(), block_.data(), block_.size()) !=
                1) {
            throw std::runtime_error("SHAKE256 permutation expansion failed");
        }
        ++block_counter_;
        offset_ = 0;
    }

    static void store_u32(uint32_t value, uint8_t *output) {
        for (size_t i = 0; i < sizeof(value); ++i)
            output[i] = static_cast<uint8_t>(value >> (24U - 8U * i));
    }

    static void store_u64(uint64_t value, uint8_t *output) {
        for (size_t i = 0; i < sizeof(value); ++i)
            output[i] = static_cast<uint8_t>(value >> (56U - 8U * i));
    }

    const std::array<uint8_t, kSparseDownstreamSeedBytes> &seed_;
    uint32_t choice_;
    uint32_t low_part_;
    uint64_t block_counter_ = 0;
    std::array<uint8_t, 32768> block_{};
    size_t offset_ = block_.size();
};

struct sparse_downstream_permutations {
    uint32_t table_length = 0;
    uint32_t bucket_count = 0;
    // Layout is [choice][low part][high part]. Only the forward table is
    // stored; the rarely used inverse API scans the corresponding slice.
    std::vector<uint16_t> forward;

    size_t slice_offset(size_t choice, size_t low_part) const {
        return (choice * table_length + low_part) * bucket_count;
    }
};

inline void validate_sparse_downstream_permutations(
    const sparse_downstream_permutations &permutations) {
    if (permutations.table_length == 0 ||
        (permutations.table_length & (permutations.table_length - 1U)) != 0 ||
        permutations.bucket_count == 0 ||
        permutations.bucket_count > UINT32_C(65536)) {
        throw std::invalid_argument("invalid sparse permutation geometry");
    }
    const size_t expected =
        kSparseDownstreamChoices *
        static_cast<size_t>(permutations.table_length) *
        permutations.bucket_count;
    if (permutations.forward.size() != expected)
        throw std::invalid_argument("invalid sparse permutation table size");

    std::vector<uint8_t> seen(permutations.bucket_count);
    for (size_t choice = 0; choice < kSparseDownstreamChoices; ++choice) {
        for (size_t low = 0; low < permutations.table_length; ++low) {
            std::fill(seen.begin(), seen.end(), uint8_t{0});
            const size_t offset = permutations.slice_offset(choice, low);
            for (size_t high = 0; high < permutations.bucket_count; ++high) {
                const uint16_t image = permutations.forward[offset + high];
                if (image >= permutations.bucket_count || seen[image] != 0)
                    throw std::invalid_argument(
                        "downstream slice is not a permutation");
                seen[image] = 1;
            }
        }
    }
}

inline sparse_downstream_permutations generate_sparse_downstream_permutations(
    uint32_t table_length, uint32_t bucket_count,
    const std::array<uint8_t, kSparseDownstreamSeedBytes> &seed) {
    if (table_length == 0 || (table_length & (table_length - 1U)) != 0 ||
        bucket_count == 0 || bucket_count > UINT32_C(65536)) {
        throw std::invalid_argument("invalid sparse permutation geometry");
    }
    sparse_downstream_permutations result{
        .table_length = table_length, .bucket_count = bucket_count};
    result.forward.resize(kSparseDownstreamChoices *
                          static_cast<size_t>(table_length) * bucket_count);

#pragma omp parallel for collapse(2) schedule(static)
    for (int choice = 0;
         choice < static_cast<int>(kSparseDownstreamChoices); ++choice) {
        for (uint32_t low = 0; low < table_length; ++low) {
            const size_t offset = result.slice_offset(choice, low);
            auto first = result.forward.begin() + offset;
            std::iota(first, first + bucket_count, uint16_t{0});
            sparse_shake_permutation_stream stream(
                seed, static_cast<uint32_t>(choice), low);
            for (uint32_t remaining = bucket_count; remaining > 1;
                 --remaining) {
                const uint32_t swap_with = static_cast<uint32_t>(
                    stream.uniform_below(remaining));
                std::swap(*(first + remaining - 1U), *(first + swap_with));
            }
        }
    }
    return result;
}

inline constexpr size_t kSparsePublicSeedWireSize = 92;

inline void store_u64_big_endian(uint64_t value, uint8_t *output) {
    for (size_t i = 0; i < sizeof(value); ++i)
        output[i] = static_cast<uint8_t>(value >> (56U - 8U * i));
}

inline uint64_t load_u64_big_endian(const uint8_t *input) {
    uint64_t value = 0;
    for (size_t i = 0; i < sizeof(value); ++i)
        value = (value << 8U) | input[i];
    return value;
}

inline std::array<uint8_t, kSparsePublicSeedWireSize>
serialize_sparse_public_seed(const sparse_public_seed &seed) {
    validate_sparse_public_seed(seed);
    std::array<uint8_t, kSparsePublicSeedWireSize> wire{};
    wire[0] = 'S';
    wire[1] = 'F';
    wire[2] = 'P';
    wire[3] = 3;
    std::copy(seed.location_hash_seed.begin(), seed.location_hash_seed.end(),
              wire.begin() + 4);
    std::copy(seed.downstream_permutation_seed.begin(),
              seed.downstream_permutation_seed.end(), wire.begin() + 36);
    store_u64_big_endian(seed.coefficient_low, wire.data() + 68);
    store_u64_big_endian(seed.coefficient_high, wire.data() + 76);
    store_u64_big_endian(seed.offset, wire.data() + 84);
    return wire;
}

inline sparse_public_seed deserialize_sparse_public_seed(
    std::span<const uint8_t> wire) {
    if (wire.size() != kSparsePublicSeedWireSize || wire[0] != 'S' ||
        wire[1] != 'F' || wire[2] != 'P' || wire[3] != 3) {
        throw std::invalid_argument(
            "invalid sparse-fingerprint seed wire format");
    }
    sparse_public_seed seed{
        .coefficient_low = load_u64_big_endian(wire.data() + 68),
        .coefficient_high = load_u64_big_endian(wire.data() + 76),
        .offset = load_u64_big_endian(wire.data() + 84),
    };
    std::copy(wire.begin() + 4, wire.begin() + 36,
              seed.location_hash_seed.begin());
    std::copy(wire.begin() + 36, wire.begin() + 68,
              seed.downstream_permutation_seed.begin());
    validate_sparse_public_seed(seed);
    return seed;
}
