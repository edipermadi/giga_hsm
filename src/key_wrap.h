// AES key wrap (RFC 3394, "KW" in NIST SP 800-38F) with the default IV.
#pragma once
#include "hsm_types.h"

namespace hsm {

constexpr size_t kWrapOverhead = 8;

// `len` is a multiple of 8 from 16 to kMaxSecretLen. `out` gets len + 8 bytes.
bool wrapKey(Crypto &crypto, const uint8_t *key, size_t keyLen, const uint8_t *in, size_t len, uint8_t *out);

// `len` is that of the result; `in` has len + 8 bytes. False, with `out`
// zeroed, when the input is not intact or was wrapped with another key.
bool unwrapKey(Crypto &crypto, const uint8_t *key, size_t keyLen, const uint8_t *in, size_t len, uint8_t *out);

} // namespace hsm
