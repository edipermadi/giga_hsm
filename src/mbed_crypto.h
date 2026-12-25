// Crypto backend: the core's mbedTLS, seeded from the STM32 hardware RNG.
#pragma once
#ifdef ARDUINO
#include "hsm_types.h"

class MbedCrypto : public hsm::Crypto {
public:
    bool begin(); // call once before use

    bool random(uint8_t *out, size_t len) override;
    bool sha256(const uint8_t *in, size_t len, uint8_t out[32]) override;
    bool generateKey(hsm::Algorithm curve, uint8_t *priv, uint8_t *pub) override;
    bool sign(hsm::Algorithm curve, const uint8_t *priv, const uint8_t *digest, size_t digestLen,
              uint8_t *sig, size_t *sigLen) override;
    bool ecdh(hsm::Algorithm curve, const uint8_t *priv, const uint8_t *peer, uint8_t *out) override;
    bool generateRsa(uint8_t primes[hsm::kRsaLen], uint8_t modulus[hsm::kRsaLen],
                     hsm::Progress progress) override;
    bool rsaPrivate(const uint8_t primes[hsm::kRsaLen], const uint8_t modulus[hsm::kRsaLen],
                    const uint8_t in[hsm::kRsaLen], uint8_t out[hsm::kRsaLen]) override;
    bool hmac(Hash hash, const uint8_t *key, size_t keyLen, const uint8_t *in, size_t len,
              uint8_t *out) override;
    bool cmac(const uint8_t *key, size_t keyLen, const uint8_t *in, size_t len, uint8_t out[16]) override;
    bool aesBlock(bool encrypt, const uint8_t *key, size_t keyLen, const uint8_t in[16],
                  uint8_t out[16]) override;
    bool gcmEncrypt(const uint8_t *key, size_t keyLen, const uint8_t *iv, size_t ivLen,
                    const uint8_t *aad, size_t aadLen, uint8_t *text, size_t len, uint8_t *tag,
                    size_t tagLen) override;
    bool gcmDecrypt(const uint8_t *key, size_t keyLen, const uint8_t *iv, size_t ivLen,
                    const uint8_t *aad, size_t aadLen, uint8_t *text, size_t len,
                    const uint8_t *tag, size_t tagLen) override;
};
#endif
