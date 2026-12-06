#include <iostream>
#include <cstring>
#include <chrono>
#include <vector>
#include <cstdint>
#include <cstdlib>

#define SHA256_DIGEST_LENGTH 32

static const uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EP0(x) (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define EP1(x) (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define SIG0(x) (ROTR(x, 7) ^ ROTR(x, 18) ^ ((x) >> 3))
#define SIG1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ ((x) >> 10))

static inline void sha256_compress(uint32_t state[8], const uint8_t block[64]) {
    uint32_t m[64];
    const uint32_t* w = reinterpret_cast<const uint32_t*>(block);

    for (int i = 0; i < 16; ++i) {
        m[i] = __builtin_bswap32(w[i]);
    }
    for (int i = 16; i < 64; ++i) {
        m[i] = SIG1(m[i - 2]) + m[i - 7] + SIG0(m[i - 15]) + m[i - 16];
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t t1 = h + EP1(e) + CH(e, f, g) + K[i] + m[i];
        uint32_t t2 = EP0(a) + MAJ(a, b, c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

static inline int fast_lltoa(long long val, char* buf) {
    char tmp[24];
    int len = 0;
    uint64_t uval = static_cast<uint64_t>(val);
    do {
        tmp[len++] = static_cast<char>('0' + (uval % 10));
        uval /= 10;
    } while (uval > 0);

    for (int i = 0; i < len; ++i) {
        buf[i] = tmp[len - 1 - i];
    }
    return len;
}

static inline void hex_to_bytes32(const char* hex, uint8_t out[32]) {
    for (int i = 0; i < 32; ++i) {
        char buf[3] = { hex[i * 2], hex[i * 2 + 1], '\0' };
        out[i] = static_cast<uint8_t>(std::strtoul(buf, nullptr, 16));
    }
}

#ifdef _WIN32
    #define EXPORT __declspec(dllexport)
#else
    #define EXPORT __attribute__((visibility("default")))
#endif

extern "C" {
    // target_hex — 64-символьная HEX-строка числового порога Bitcoin-формата
    EXPORT long long run_hash_worker(const char* static_string, const char* target_hex, long long start_nonce, long long step) {
        long long nonce = start_nonce;
        size_t static_len = std::strlen(static_string);

        uint8_t target_bytes[32];
        hex_to_bytes32(target_hex, target_bytes);

        // Берем старшие 64 бита таргета для мгновенного аппаратного сравнения за 1 такт CPU
        uint64_t target_hi64;
        std::memcpy(&target_hi64, target_bytes, 8);
        target_hi64 = __builtin_bswap64(target_hi64);

        uint32_t midstate[8] = {
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
        };

        size_t full_blocks = static_len / 64;
        size_t rem_len = static_len % 64;

        for (size_t b = 0; b < full_blocks; ++b) {
            sha256_compress(midstate, reinterpret_cast<const uint8_t*>(static_string + b * 64));
        }

        alignas(64) uint8_t tail_buf[128];
        std::memcpy(tail_buf, static_string + full_blocks * 64, rem_len);

        long long hash_count = 0;
        auto start_time = std::chrono::steady_clock::now();
        static const char hex_chars[] = "0123456789abcdef";

        while (true) {
            int nonce_len = fast_lltoa(nonce, reinterpret_cast<char*>(tail_buf + rem_len));
            size_t tail_data_len = rem_len + nonce_len;
            uint64_t total_bits = (static_len + nonce_len) * 8;

            uint32_t state[8] = {
                midstate[0], midstate[1], midstate[2], midstate[3],
                midstate[4], midstate[5], midstate[6], midstate[7]
            };

            tail_buf[tail_data_len] = 0x80;
            size_t pad_start = tail_data_len + 1;

            if (pad_start <= 56) {
                std::memset(tail_buf + pad_start, 0, 56 - pad_start);
                uint64_t bitlen_be = __builtin_bswap64(total_bits);
                std::memcpy(tail_buf + 56, &bitlen_be, 8);
                sha256_compress(state, tail_buf);
            } else {
                std::memset(tail_buf + pad_start, 0, 120 - pad_start);
                uint64_t bitlen_be = __builtin_bswap64(total_bits);
                std::memcpy(tail_buf + 120, &bitlen_be, 8);
                sha256_compress(state, tail_buf);
                sha256_compress(state, tail_buf + 64);
            }

            hash_count++;

            // Сверхбыстрое сравнение старших 64 бит хэша с target_hi64
            uint64_t hash_hi64 = (static_cast<uint64_t>(state[0]) << 32) | static_cast<uint64_t>(state[1]);

            if (hash_hi64 <= target_hi64) {
                unsigned char hash[SHA256_DIGEST_LENGTH];
                for (int i = 0; i < 8; ++i) {
                    uint32_t be_word = __builtin_bswap32(state[i]);
                    std::memcpy(hash + i * 4, &be_word, 4);
                }

                // Точная 256-битная побайтовая сверка
                if (std::memcmp(hash, target_bytes, 32) <= 0) {
                    char hex_output[SHA256_DIGEST_LENGTH * 2 + 1];
                    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
                        hex_output[i * 2] = hex_chars[hash[i] >> 4];
                        hex_output[i * 2 + 1] = hex_chars[hash[i] & 0x0F];
                    }
                    hex_output[SHA256_DIGEST_LENGTH * 2] = '\0';
                    
                    std::cout << "\n[🎉 НАЙДЕН БЛОК!] Nonce: " << nonce << " | Hash: " << hex_output << std::endl;
                    std::cout.flush();
                    
                    return nonce;
                }
            }

            if (hash_count % 200000 == 0) {
                auto current_time = std::chrono::steady_clock::now();
                auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(current_time - start_time).count();
                
                if (elapsed_ms > 0) {
                    double kH_s = (hash_count / (elapsed_ms / 1000.0)) / 1000.0;
                    std::cout << "[🔥 C++ ЯДРО " << start_nonce << "] Скорость: " << kH_s << " kH/s | Nonce: " << nonce << std::endl;
                    std::cout.flush();
                }
            }

            nonce += step;
        }
    }
}
