// Shared by the card applications.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace hsm {

enum : uint16_t {
    SW_OK = 0x9000,
    SW_VERIFICATION_FAILED = 0x6300, // wrong MAC or authentication tag
    SW_WRONG_LENGTH = 0x6700,
    SW_CHAINING_UNSUPPORTED = 0x6884,
    SW_SECURITY_STATUS = 0x6982,
    SW_BLOCKED = 0x6983,
    SW_CONDITIONS = 0x6985,
    SW_WRONG_DATA = 0x6A80,
    SW_NOT_FOUND = 0x6A82,
    SW_NO_SPACE = 0x6A84,
    SW_WRONG_P1P2 = 0x6A86,
    SW_REF_NOT_FOUND = 0x6A88,
    SW_INS_UNSUPPORTED = 0x6D00,
    SW_CLA_UNSUPPORTED = 0x6E00,
    SW_MEMORY_FAILURE = 0x6581,
    SW_INTERNAL = 0x6F00,
};

inline void secureZero(void *p, size_t n) {
    volatile uint8_t *v = static_cast<volatile uint8_t *>(p);
    while (n--) *v++ = 0;
}

inline bool equalConstantTime(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= a[i] ^ b[i];
    return diff == 0;
}

} // namespace hsm
