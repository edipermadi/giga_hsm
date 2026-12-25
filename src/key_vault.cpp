#include "key_vault.h"

#include <string.h>

#include "card_util.h"

namespace hsm {
namespace {

constexpr size_t kMaxAttributes = 64;

struct Aad {
    uint8_t bytes[17 + kMaxAttributes];
    size_t len;
    Aad(const uint8_t guid[16], uint8_t domain, const void *attributes, size_t n) : len(17 + n) {
        memcpy(bytes, guid, 16);
        bytes[16] = domain;
        if (n) memcpy(bytes + 17, attributes, n);
    }
};

} // namespace

bool KeyVault::create() {
    close();
    return _open = _crypto.random(_master, sizeof(_master));
}

void KeyVault::close() {
    secureZero(_master, sizeof(_master));
    _open = false;
}

// Every round needs the chip and the result of the round before, so guesses can
// be neither computed elsewhere nor sped up. The last one uses up a count.
bool KeyVault::derive(const uint8_t hash[32], uint32_t rounds, uint8_t out[32]) {
    uint8_t in[32 + 4], next[32];
    bool ok = rounds <= 1000; // more can only be corrupt data
    memcpy(out, hash, 32);
    for (uint32_t i = 0; ok && i <= rounds; i++) {
        const bool last = i == rounds;
        in[32] = last ? 1 : 0;
        in[33] = 0;
        in[34] = (uint8_t)(i >> 8);
        in[35] = (uint8_t)i;
        ok = _chip.mac(last, out, in) && _crypto.hmac(Crypto::Hash::Sha256, out, 32, in, sizeof(in), next);
        memcpy(out, next, 32);
    }
    secureZero(in, sizeof(in));
    secureZero(next, sizeof(next));
    if (!ok) secureZero(out, 32);
    return ok;
}

bool KeyVault::wrap(const uint8_t guid[16], uint8_t which, const uint8_t hash[32], uint32_t rounds,
                    uint8_t wrapped[32], Seal &seal) {
    uint8_t kek[32];
    const Aad aad(guid, which, nullptr, 0);
    bool ok = _open && derive(hash, rounds, kek) && _crypto.random(seal.iv, sizeof(seal.iv));
    if (ok) {
        memcpy(wrapped, _master, 32);
        ok = _crypto.gcmEncrypt(kek, 32, seal.iv, sizeof(seal.iv), aad.bytes, aad.len, wrapped, 32,
                                seal.tag, sizeof(seal.tag));
        if (!ok) secureZero(wrapped, 32);
    }
    secureZero(kek, sizeof(kek));
    return ok;
}

KeyVault::Result KeyVault::open(const uint8_t guid[16], uint8_t which, const uint8_t hash[32],
                                uint32_t rounds, const uint8_t wrapped[32], const Seal &seal) {
    uint8_t kek[32], key[32];
    const Aad aad(guid, which, nullptr, 0);
    if (!derive(hash, rounds, kek)) return Result::Error;
    memcpy(key, wrapped, 32);
    const bool ok = _crypto.gcmDecrypt(kek, 32, seal.iv, sizeof(seal.iv), aad.bytes, aad.len, key, 32,
                                       seal.tag, sizeof(seal.tag));
    if (ok) {
        memcpy(_master, key, 32);
        _open = true;
    }
    secureZero(kek, sizeof(kek));
    secureZero(key, sizeof(key));
    return ok ? Result::Ok : Result::Wrong;
}

bool KeyVault::encrypt(const uint8_t guid[16], uint8_t domain, const void *attributes,
                       size_t attributesLen, uint8_t *value, size_t len, Seal &seal) {
    if (!_open || attributesLen > kMaxAttributes) return false;
    const Aad aad(guid, domain, attributes, attributesLen);
    return _crypto.random(seal.iv, sizeof(seal.iv)) &&
           _crypto.gcmEncrypt(_master, 32, seal.iv, sizeof(seal.iv), aad.bytes, aad.len, value, len,
                              seal.tag, sizeof(seal.tag));
}

bool KeyVault::decrypt(const uint8_t guid[16], uint8_t domain, const void *attributes,
                       size_t attributesLen, uint8_t *value, size_t len, const Seal &seal) {
    if (!_open || attributesLen > kMaxAttributes) return false;
    const Aad aad(guid, domain, attributes, attributesLen);
    const bool ok = _crypto.gcmDecrypt(_master, 32, seal.iv, sizeof(seal.iv), aad.bytes, aad.len, value,
                                       len, seal.tag, sizeof(seal.tag));
    if (!ok) secureZero(value, len);
    return ok;
}

} // namespace hsm
