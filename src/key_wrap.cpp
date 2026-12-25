#include "key_wrap.h"

#include <string.h>

#include "card_util.h"

namespace hsm {
namespace {

const uint8_t kIv[8] = {0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6};

bool validLength(size_t len) { return len >= 16 && len <= kMaxSecretLen && len % 8 == 0; }

} // namespace

bool wrapKey(Crypto &crypto, const uint8_t *key, size_t keyLen, const uint8_t *in, size_t len, uint8_t *out) {
    if (!validLength(len)) return false;
    const size_t n = len / 8;
    uint8_t b[16]; // A || R[i]
    memcpy(b, kIv, 8);
    memmove(out + 8, in, len);
    bool ok = true;
    for (size_t t = 1; ok && t <= 6 * n; t++) {
        uint8_t *r = out + 8 + (t - 1) % n * 8;
        memcpy(b + 8, r, 8);
        ok = crypto.aesBlock(true, key, keyLen, b, b);
        b[7] ^= (uint8_t)t; // t is at most 48
        memcpy(r, b + 8, 8);
    }
    memcpy(out, b, 8);
    if (!ok) secureZero(out, len + 8);
    secureZero(b, sizeof(b));
    return ok;
}

bool unwrapKey(Crypto &crypto, const uint8_t *key, size_t keyLen, const uint8_t *in, size_t len, uint8_t *out) {
    if (!validLength(len)) return false;
    const size_t n = len / 8;
    uint8_t b[16];
    memcpy(b, in, 8);
    memmove(out, in + 8, len);
    bool ok = true;
    for (size_t t = 6 * n; ok && t >= 1; t--) {
        uint8_t *r = out + (t - 1) % n * 8;
        memcpy(b + 8, r, 8);
        b[7] ^= (uint8_t)t;
        ok = crypto.aesBlock(false, key, keyLen, b, b);
        memcpy(r, b + 8, 8);
    }
    ok = ok && equalConstantTime(b, kIv, 8);
    if (!ok) secureZero(out, len);
    secureZero(b, sizeof(b));
    return ok;
}

} // namespace hsm
