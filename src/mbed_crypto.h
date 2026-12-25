// Crypto backend: the core's mbedTLS, seeded from the STM32 hardware RNG.
#pragma once
#ifdef ARDUINO
#include "hsm_types.h"

class MbedCrypto : public hsm::Crypto {
public:
    bool begin(); // call once before use

    bool random(uint8_t *out, size_t len) override;
    bool sha256(const uint8_t *in, size_t len, uint8_t out[32]) override;
    bool generateKey(uint8_t priv[hsm::kPrivLen], uint8_t pub[hsm::kPubLen]) override;
    bool sign(const uint8_t priv[hsm::kPrivLen], const uint8_t *digest, size_t digestLen,
              uint8_t *sig, size_t *sigLen) override;
    bool ecdh(const uint8_t priv[hsm::kPrivLen], const uint8_t peer[hsm::kPubLen],
              uint8_t out[32]) override;
};
#endif
