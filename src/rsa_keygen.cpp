#if defined(ARDUINO) || defined(HSM_HOST_MBEDTLS)
#include "rsa_keygen.h"

#include "mbedtls/bignum.h"

namespace hsm {
namespace {

constexpr size_t kPrimeLen = kRsaLen / 2;
constexpr uint32_t kExponent = 65537;
constexpr uint32_t kSieveLimit = 2048;
constexpr uint32_t kSearchSpan = 1 << 14; // then start again from a new random number
// FIPS 186-4 table C.3 asks for 5 for 1024-bit primes at a 2^-112 error bound.
constexpr int kMillerRabinRounds = 8;

struct Mpi {
    mbedtls_mpi v;
    Mpi() { mbedtls_mpi_init(&v); }
    ~Mpi() { mbedtls_mpi_free(&v); } // also zeroises
    Mpi(const Mpi &) = delete;
    Mpi &operator=(const Mpi &) = delete;
    operator mbedtls_mpi *() { return &v; }
};

struct Rng {
    RandomFn fn;
    void *ctx;
    Progress progress;
};

// Miller-Rabin with random bases. Returns 1 for probably prime, 0 for
// composite, negative on error.
int isPrime(mbedtls_mpi *n, const Rng &rng) {
    Mpi nMinus1, d, a, x, rr;
    if (mbedtls_mpi_sub_int(nMinus1, n, 1) != 0) return -1;
    const size_t s = mbedtls_mpi_lsb(nMinus1);
    if (mbedtls_mpi_copy(d, nMinus1) != 0 || mbedtls_mpi_shift_r(d, s) != 0) return -1;

    for (int round = 0; round < kMillerRabinRounds; round++) {
        if (rng.progress) rng.progress();
        do { // 1 < a < n - 1
            if (mbedtls_mpi_fill_random(a, kPrimeLen, rng.fn, rng.ctx) != 0) return -1;
        } while (mbedtls_mpi_cmp_int(a, 1) <= 0 || mbedtls_mpi_cmp_mpi(a, nMinus1) >= 0);
        if (mbedtls_mpi_exp_mod(x, a, d, n, rr) != 0) return -1;
        if (mbedtls_mpi_cmp_int(x, 1) == 0 || mbedtls_mpi_cmp_mpi(x, nMinus1) == 0) continue;
        bool witness = true;
        for (size_t i = 1; i < s && witness; i++) {
            if (mbedtls_mpi_mul_mpi(x, x, x) != 0 || mbedtls_mpi_mod_mpi(x, x, n) != 0) return -1;
            if (mbedtls_mpi_cmp_mpi(x, nMinus1) == 0) witness = false;
        }
        if (witness) return 0;
    }
    return 1;
}

bool findPrime(mbedtls_mpi *p, const Rng &rng) {
    static uint16_t primes[320], residues[320]; // odd primes below kSieveLimit
    static size_t count = 0;
    for (uint32_t c = 3; count == 0 || (c < kSieveLimit && primes[count - 1] < c); c += 2) {
        bool prime = true;
        for (uint32_t f = 3; f * f <= c; f += 2) prime = prime && c % f != 0;
        if (prime) primes[count++] = (uint16_t)c;
    }

    for (;;) {
        Mpi start;
        if (mbedtls_mpi_fill_random(start, kPrimeLen, rng.fn, rng.ctx) != 0 ||
            mbedtls_mpi_set_bit(start, 0, 1) != 0 ||
            // Both top bits set, so that P * Q always has 2048 bits.
            mbedtls_mpi_set_bit(start, kPrimeLen * 8 - 1, 1) != 0 ||
            mbedtls_mpi_set_bit(start, kPrimeLen * 8 - 2, 1) != 0) {
            return false;
        }
        mbedtls_mpi_uint r;
        for (size_t i = 0; i < count; i++) {
            if (mbedtls_mpi_mod_int(&r, start, primes[i]) != 0) return false;
            residues[i] = (uint16_t)r;
        }
        for (uint32_t delta = 0; delta < kSearchSpan; delta += 2) {
            bool divisible = false;
            for (size_t i = 0; i < count && !divisible; i++) {
                divisible = (residues[i] + delta) % primes[i] == 0;
            }
            if (divisible) continue;
            if (mbedtls_mpi_add_int(p, start, delta) != 0) return false;
            if (mbedtls_mpi_bitlen(p) != kPrimeLen * 8) break;
            // e must be invertible modulo P - 1.
            if (mbedtls_mpi_mod_int(&r, p, kExponent) != 0) return false;
            if (r == 1) continue;
            const int result = isPrime(p, rng);
            if (result < 0) return false;
            if (result == 1) return true;
        }
    }
}

} // namespace

bool generateRsaPrimes(RandomFn random, void *ctx, uint8_t primes[kRsaLen],
                       uint8_t modulus[kRsaLen], Progress progress) {
    const Rng rng = {random, ctx, progress};
    Mpi p, q, n, diff;
    if (!findPrime(p, rng)) return false;
    do {
        if (!findPrime(q, rng) || mbedtls_mpi_sub_mpi(diff, p, q) != 0) return false;
    } while (mbedtls_mpi_bitlen(diff) <= kPrimeLen * 8 - 100); // FIPS 186-4 B.3.3
    if (mbedtls_mpi_cmp_mpi(p, q) < 0) mbedtls_mpi_swap(p, q);
    return mbedtls_mpi_mul_mpi(n, p, q) == 0 && mbedtls_mpi_bitlen(n) == kRsaLen * 8 &&
           mbedtls_mpi_write_binary(p, primes, kPrimeLen) == 0 &&
           mbedtls_mpi_write_binary(q, primes + kPrimeLen, kPrimeLen) == 0 &&
           mbedtls_mpi_write_binary(n, modulus, kRsaLen) == 0;
}

} // namespace hsm
#endif
