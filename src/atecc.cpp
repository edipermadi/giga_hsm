#include "atecc.h"

#include <string.h>

#include <initializer_list>

#include "card_util.h"

namespace hsm {
namespace {

enum : uint8_t { OP_READ = 0x02, OP_MAC = 0x08, OP_WRITE = 0x12, OP_LOCK = 0x17, OP_RANDOM = 0x1B, OP_COUNTER = 0x24 };
enum : uint8_t { ZONE_CONFIG = 0, ZONE_DATA = 2, ZONE_32_BYTES = 0x80 };
enum : uint8_t { LOCK_CONFIG = 0x00, LOCK_DATA_NO_CRC = 0x81 };
constexpr uint8_t kWordCommand = 0x03;
const uint8_t kSleep[1] = {0x01};
enum : uint8_t { STATUS_OK = 0x00, STATUS_WATCHDOG = 0xEE, STATUS_CRC = 0xFF };
enum : size_t { CONFIG_COUNTERS = 52, CONFIG_COUNTERS_END = 68, CONFIG_USER_EXTRA = 84, CONFIG_LOCK_DATA = 86, CONFIG_LOCK_CONFIG = 87 };
constexpr uint8_t kUnlocked = 0x55, kLocked = 0x00;
constexpr size_t kMaxData = 32, kMaxTransfer = 1 + 7 + kMaxData;

// Bytes 16 to 127 as shipped. The ones before are the serial number and revision.
const uint8_t kFactoryConfig[Atecc::kConfigLen - 16] = {
    0xC0, 0x00, 0x00, 0x00,                         // I2C address, count match, chip mode
    0x83, 0x20, 0x87, 0x20, 0x8F, 0x20, 0xC4, 0x8F, // SlotConfig 0-3
    0x8F, 0x8F,                                     // 4: secret, no reads, no writes
    0x8F, 0x8F, 0x9F, 0x8F,                         // 5, 6
    0xAF, 0x8F,                                     // 7: the same as 4, and limited use
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 8-14
    0xAF, 0x8F,                                     // 15
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, // counter 0, at zero
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, // counter 1
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, kUnlocked, kUnlocked,               // user bytes, data lock, configuration lock
    0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // no slot locked, chip options, X.509
    0x33, 0x00, 0x33, 0x00, 0x33, 0x00, 0x1C, 0x00, // KeyConfig 0-3
    0x1C, 0x00, 0x1C, 0x00, 0x1C, 0x00, 0x1C, 0x00, // 4-7: not an ECC key, no conditions
    0x3C, 0x00, 0x3C, 0x00, 0x3C, 0x00, 0x3C, 0x00, 0x3C, 0x00, 0x3C, 0x00, 0x3C, 0x00, 0x1C, 0x00};

} // namespace

uint16_t Atecc::crc(const uint8_t *data, size_t len) {
    uint16_t c = 0;
    for (; len; len--, data++) {
        for (uint8_t mask = 1; mask; mask = (uint8_t)(mask << 1)) {
            const bool bit = (*data & mask) != 0, top = (c >> 15) != 0;
            c = (uint16_t)(c << 1);
            if (bit != top) c ^= 0x8005;
        }
    }
    return c;
}

bool Atecc::command(uint8_t op, uint8_t p1, uint16_t p2, const uint8_t *data, size_t len, uint8_t *resp,
                    size_t respLen, int tries) {
    static const uint8_t kAwake[4] = {0x04, 0x11, 0x33, 0x43};
    uint8_t out[kMaxTransfer], in[kMaxData + 3];
    if (len > kMaxData || respLen > kMaxData) return false;
    out[0] = kWordCommand;
    out[1] = (uint8_t)(7 + len);
    out[2] = op;
    out[3] = p1;
    out[4] = (uint8_t)p2;
    out[5] = (uint8_t)(p2 >> 8);
    if (len) memcpy(out + 6, data, len);
    const uint16_t sum = crc(out + 1, 5 + len);
    out[6 + len] = (uint8_t)sum;
    out[7 + len] = (uint8_t)(sum >> 8);

    bool ok = false, again = true;
    while (!ok && again && tries-- > 0) {
        _bus.wake();
        if (_bus.read(in, sizeof(kAwake)) && memcmp(in, kAwake, sizeof(kAwake)) == 0 &&
            _bus.write(out, 8 + len)) {
            // The chip does not answer while it is working.
            bool answered = false;
            for (unsigned ms = 0; !answered && ms < 250; ms += 2) {
                _bus.wait(2);
                answered = _bus.read(in, respLen + 3);
            }
            const size_t n = answered ? in[0] : 0;
            if ((n == 4 || n == respLen + 3) && crc(in, n - 2) == (uint16_t)(in[n - 2] | in[n - 1] << 8)) {
                if (n == respLen + 3) {
                    memcpy(resp, in + 1, respLen);
                    ok = respLen != 1 || in[1] == STATUS_OK;
                }
                again = n == 4 && (in[1] == STATUS_CRC || in[1] == STATUS_WATCHDOG);
            }
        }
        _bus.write(kSleep, sizeof(kSleep));
    }
    secureZero(out, sizeof(out));
    secureZero(in, sizeof(in));
    return ok;
}

bool Atecc::readConfig(uint8_t config[kConfigLen]) {
    for (uint16_t block = 0; block < kConfigLen / 32; block++) {
        if (!command(OP_READ, ZONE_CONFIG | ZONE_32_BYTES, (uint16_t)(block << 3), nullptr, 0,
                     config + 32 * block, 32)) {
            return false;
        }
    }
    return true;
}

SecureElement::State Atecc::classify(const uint8_t config[kConfigLen]) {
    const bool configLocked = config[CONFIG_LOCK_CONFIG] == kLocked;
    const bool dataLocked = config[CONFIG_LOCK_DATA] == kLocked;
    for (size_t i = 16; i < kConfigLen; i++) {
        if (i == CONFIG_LOCK_CONFIG || i == CONFIG_LOCK_DATA) {
            if (config[i] != kLocked && config[i] != kUnlocked) return State::Unusable;
        } else if (configLocked && ((i >= CONFIG_COUNTERS && i < CONFIG_COUNTERS_END) ||
                                    i == CONFIG_USER_EXTRA || i == CONFIG_USER_EXTRA + 1)) {
            continue; // these change in use
        } else if (config[i] != kFactoryConfig[i - 16]) {
            return State::Unusable;
        }
    }
    if (dataLocked) return configLocked ? State::Ready : State::Unusable;
    return configLocked ? State::HalfSet : State::Unset;
}

SecureElement::State Atecc::state() {
    uint8_t config[kConfigLen];
    return readConfig(config) ? classify(config) : State::Missing;
}

bool Atecc::expectedMac(Crypto &crypto, const uint8_t config[kConfigLen], uint8_t slot,
                        const uint8_t secret[32], const uint8_t in[32], uint8_t out[32]) {
    uint8_t m[88] = {};
    memcpy(m, secret, 32);
    memcpy(m + 32, in, 32);
    m[64] = OP_MAC;
    m[66] = slot;
    m[79] = config[12]; // serial number bytes 8, 0 and 1
    m[84] = config[0];
    m[85] = config[1];
    const bool ok = crypto.sha256(m, sizeof(m), out);
    secureZero(m, sizeof(m));
    return ok;
}

bool Atecc::slotMac(uint8_t slot, const uint8_t in[32], uint8_t out[32]) {
    return command(OP_MAC, 0, slot, in, 32, out, 32);
}

bool Atecc::mac(bool counted, const uint8_t in[32], uint8_t out[32]) {
    return slotMac(counted ? kCountedSlot : kPlainSlot, in, out);
}

bool Atecc::uses(uint32_t &count) {
    uint8_t c[4];
    if (!command(OP_COUNTER, 0, 0, nullptr, 0, c, sizeof(c))) return false;
    count = (uint32_t)c[3] << 24 | (uint32_t)c[2] << 16 | (uint32_t)c[1] << 8 | c[0];
    return true;
}

bool Atecc::compare(Crypto &crypto, const uint8_t config[kConfigLen], uint8_t slot,
                    const uint8_t secret[32], bool &match) {
    uint8_t in[32], actual[32], expected[32];
    if (!crypto.random(in, sizeof(in)) || !slotMac(slot, in, actual) ||
        !expectedMac(crypto, config, slot, secret, in, expected)) {
        return false;
    }
    match = equalConstantTime(actual, expected, sizeof(actual));
    return true;
}

bool Atecc::hasSecrets(Crypto &crypto) {
    uint8_t config[kConfigLen], blank[32];
    if (!readConfig(config) || classify(config) != State::Ready) return false;
    const uint8_t slots[2] = {kPlainSlot, kCountedSlot};
    for (uint8_t slot : slots) {
        for (int fill : {0x00, 0xFF}) {
            bool match = true;
            memset(blank, fill, sizeof(blank));
            if (!compare(crypto, config, slot, blank, match) || match) return false;
        }
    }
    return true;
}

bool Atecc::setUp(Crypto &crypto) {
    uint8_t config[kConfigLen];
    if (!readConfig(config)) return false;
    State s = classify(config);
    if (s == State::Unset) {
        // The chip compares the checksum with its own contents before it locks, so
        // it can only lock what was checked here.
        uint8_t status;
        command(OP_LOCK, LOCK_CONFIG, crc(config, sizeof(config)), nullptr, 0, &status, 1, 1);
        // Its answer may have been lost, so look at the result instead.
        if (!readConfig(config)) return false;
        s = classify(config);
    }
    if (s != State::HalfSet) return false;

    // Until the data is locked, the secrets can still be replaced.
    const uint8_t slots[2] = {kPlainSlot, kCountedSlot};
    uint8_t secrets[2][32];
    bool ok = true;
    for (int i = 0; ok && i < 2; i++) {
        uint8_t mixed[64], status; // from both random number generators, in case one is weak
        ok = crypto.random(mixed, 32) && command(OP_RANDOM, 0, 0, nullptr, 0, mixed + 32, 32) &&
             crypto.sha256(mixed, sizeof(mixed), secrets[i]) &&
             command(OP_WRITE, ZONE_DATA | ZONE_32_BYTES, (uint16_t)(slots[i] << 3), secrets[i], 32, &status, 1);
        secureZero(mixed, sizeof(mixed));
    }
    if (ok) {
        // No checksum here: it would cover the unused slots, whose contents are unknown.
        uint8_t status;
        command(OP_LOCK, LOCK_DATA_NO_CRC, 0, nullptr, 0, &status, 1, 1);
        ok = readConfig(config) && classify(config) == State::Ready;
    }
    for (int i = 0; ok && i < 2; i++) {
        bool match = false;
        ok = compare(crypto, config, slots[i], secrets[i], match) && match;
    }
    secureZero(secrets, sizeof(secrets));
    return ok;
}

} // namespace hsm
