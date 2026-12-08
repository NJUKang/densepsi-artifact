#include <cstdint>

// ChaCha20 Quarter Round 核心宏
#define CHACHA20_QUARTERROUND(a, b, c, d)                                      \
    a += b;                                                                    \
    d ^= a;                                                                    \
    d = (d << 16) | (d >> 16);                                                 \
    c += d;                                                                    \
    b ^= c;                                                                    \
    b = (b << 12) | (b >> 20);                                                 \
    a += b;                                                                    \
    d ^= a;                                                                    \
    d = (d << 8) | (d >> 24);                                                  \
    c += d;                                                                    \
    b ^= c;                                                                    \
    b = (b << 7) | (b >> 25);

/**
 * 使用 ChaCha20 核心置换的强哈希函数
 * element: 输入的 64 位原始数据
 * key: 用于区分不同用途的 key (比如 key_hash 和 key_fp)
 * nonce: 额外的随机扰动 (可选)
 */
uint32_t chacha20_fingerprint(uint64_t element, uint64_t key,
                              uint64_t nonce = 0) {
    // ChaCha20 状态矩阵 (16个 32-bit 整数)
    // 我们只需要足够混淆 64-bit 输入即可，不需要完整的 512-bit 状态
    uint32_t s[16] = {0x61707865,
                      0x3320646e,
                      0x79622d32,
                      0x6b206574, // 常数: "expand 32-byte k"
                      static_cast<uint32_t>(key),
                      static_cast<uint32_t>(key >> 32),
                      0,
                      0,
                      static_cast<uint32_t>(element),
                      static_cast<uint32_t>(element >> 32),
                      static_cast<uint32_t>(nonce),
                      static_cast<uint32_t>(nonce >> 32),
                      0,
                      0,
                      0,
                      0};

    // 执行 10 轮 (20次 quarter rounds 的简化版，足以提供极强的雪崩效应)
    for (int i = 0; i < 10; i++) {
        CHACHA20_QUARTERROUND(s[0], s[4], s[8], s[12]);
        CHACHA20_QUARTERROUND(s[1], s[5], s[9], s[13]);
        CHACHA20_QUARTERROUND(s[2], s[6], s[10], s[14]);
        CHACHA20_QUARTERROUND(s[3], s[7], s[11], s[15]);
        CHACHA20_QUARTERROUND(s[0], s[5], s[10], s[15]);
        CHACHA20_QUARTERROUND(s[1], s[6], s[11], s[12]);
        CHACHA20_QUARTERROUND(s[2], s[7], s[8], s[13]);
        CHACHA20_QUARTERROUND(s[3], s[4], s[9], s[14]);
    }

    // 返回其中一个状态字作为 32-bit 指纹
    return s[0] ^ s[15];
}