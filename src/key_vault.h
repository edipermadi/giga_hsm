// Encrypts stored keys with a random master key. The master key itself is stored
// twice, encrypted with keys derived from the PIN and from the PUK. That
// derivation needs the security chip, so a copy of the flash is not enough to
// try PINs. The master key is in RAM only while someone is logged in.
#pragma once
#include "hsm_types.h"

namespace hsm {

class KeyVault {
public:
    static constexpr uint32_t kRounds = 16;
    enum class Result { Ok, Wrong, Error };

    KeyVault(Crypto &crypto, SecureElement &chip) : _crypto(crypto), _chip(chip), _master(), _open(false) {}

    SecureElement &chip() { return _chip; }

    bool create(); // makes a new master key and opens the vault with it
    void close();
    bool isOpen() const { return _open; }

    // `which` tells the PIN from the PUK, `hash` is the salted hash of either.
    bool wrap(const uint8_t guid[16], uint8_t which, const uint8_t hash[32], uint32_t rounds,
              uint8_t wrapped[32], Seal &seal);
    // Opens the vault if the hash is right, otherwise leaves it as it was.
    Result open(const uint8_t guid[16], uint8_t which, const uint8_t hash[32], uint32_t rounds,
                const uint8_t wrapped[32], const Seal &seal);

    // Only while open. A value is tied to its card, to `domain`, and to its
    // attributes, so it cannot be moved or relabelled in flash.
    bool encrypt(const uint8_t guid[16], uint8_t domain, const void *attributes, size_t attributesLen,
                 uint8_t *value, size_t len, Seal &seal);
    bool decrypt(const uint8_t guid[16], uint8_t domain, const void *attributes, size_t attributesLen,
                 uint8_t *value, size_t len, const Seal &seal);

private:
    bool derive(const uint8_t hash[32], uint32_t rounds, uint8_t out[32]);

    Crypto &_crypto;
    SecureElement &_chip;
    uint8_t _master[32];
    bool _open;
};

} // namespace hsm
