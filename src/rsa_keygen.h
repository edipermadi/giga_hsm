// RSA-2048 key generation. The Giga core's mbedTLS is built without it, but
// has the big-number arithmetic it needs.
#pragma once
#include "hsm_types.h"

namespace hsm {

typedef int (*RandomFn)(void *ctx, unsigned char *out, size_t len);

// Writes P || Q (P > Q) and the 2048-bit modulus, for e = 65537.
bool generateRsaPrimes(RandomFn random, void *ctx, uint8_t primes[kRsaLen],
                       uint8_t modulus[kRsaLen], Progress progress);

} // namespace hsm
