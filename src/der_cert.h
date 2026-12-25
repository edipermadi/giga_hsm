// Minimal self-signed X.509 certificate builder (the core's mbedTLS has none).
#pragma once
#include "hsm_types.h"

namespace hsm {

// X.509 KeyUsage BIT STRING contents: { unused bit count, bits }.
struct KeyUsage {
    uint8_t unusedBits;
    uint8_t bits;
};

// Returns the certificate length, or 0 on failure.
size_t buildSelfSignedCert(Crypto &crypto, const uint8_t priv[kPrivLen], const uint8_t pub[kPubLen],
                           const char *commonName, KeyUsage usage, uint8_t *out, size_t outCap);

} // namespace hsm
