// Driver for the ATECC608A security chip on the Giga R1, as far as KeyVault needs
// it. setUp() locks the chip with its factory configuration. In that, slots 4 and
// 7 hold secrets that can never be read or replaced once the chip is locked, and
// every use of slot 7 increments a counter that cannot be reset. No board
// dependencies, so that the permanent steps can be tested on a simulated chip.
#pragma once
#include "hsm_types.h"

namespace hsm {

class AteccBus {
public:
    virtual ~AteccBus() {}
    virtual void wake() = 0; // holds SDA low for at least 60 us, then waits 1.5 ms
    virtual bool write(const uint8_t *data, size_t len) = 0; // false when not acknowledged
    virtual bool read(uint8_t *data, size_t len) = 0;
    virtual void wait(unsigned ms) = 0;
};

class Atecc : public SecureElement {
public:
    static constexpr size_t kConfigLen = 128;
    static constexpr uint32_t kMaxUses = 2097151;

    explicit Atecc(AteccBus &bus) : _bus(bus) {}

    State state() override;
    bool setUp(Crypto &crypto) override;
    bool hasSecrets(Crypto &crypto) override;
    bool mac(bool counted, const uint8_t in[32], uint8_t out[32]) override;

    bool readConfig(uint8_t config[kConfigLen]);
    bool uses(uint32_t &count); // of the counted secret

    static uint16_t crc(const uint8_t *data, size_t len);

private:
    static constexpr uint8_t kPlainSlot = 4, kCountedSlot = 7;
    static State classify(const uint8_t config[kConfigLen]);
    static bool expectedMac(Crypto &crypto, const uint8_t config[kConfigLen], uint8_t slot,
                            const uint8_t secret[32], const uint8_t in[32], uint8_t out[32]);
    // Runs one command that returns `respLen` bytes. Repeats it after
    // transmission errors, up to `tries` times in total.
    bool command(uint8_t op, uint8_t p1, uint16_t p2, const uint8_t *data, size_t len, uint8_t *resp,
                 size_t respLen, int tries = 3);
    bool slotMac(uint8_t slot, const uint8_t in[32], uint8_t out[32]);
    // Sets `match` to whether the chip computes with this secret.
    bool compare(Crypto &crypto, const uint8_t config[kConfigLen], uint8_t slot, const uint8_t secret[32],
                 bool &match);

    AteccBus &_bus;
};

} // namespace hsm
