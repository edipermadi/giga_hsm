// Stands in for the security chip in test builds (-DGIGA_HSM_SIMULATED_CHIP), to
// try encrypted storage on a board without locking its chip for good. It protects
// nothing: its secret is in the firmware.
#pragma once
#ifdef GIGA_HSM_SIMULATED_CHIP
#include <Arduino.h>
#include <string.h>

#include "hsm_types.h"
#warning "Test build: the security chip is simulated. Do not use it with real keys."

class SimulatedChip : public hsm::SecureElement {
public:
    explicit SimulatedChip(hsm::Crypto &crypto) : _crypto(crypto) {}
    State state() override { return State::Ready; }
    bool setUp(hsm::Crypto &) override { return false; }
    bool hasSecrets(hsm::Crypto &) override { return true; }
    bool mac(bool counted, const uint8_t in[32], uint8_t out[32]) override {
        delay(30); // about as long as the real one
        const uint8_t key[2] = {0x5A, counted};
        return _crypto.hmac(hsm::Crypto::Hash::Sha256, key, sizeof(key), in, 32, out);
    }

private:
    hsm::Crypto &_crypto;
};
#endif
