// Interfaces between the portable card logic and the platform.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace hsm {

constexpr size_t kPrivLen = 32;   // P-256 scalar
constexpr size_t kPubLen = 65;    // 04 || X || Y
constexpr size_t kMaxSigLen = 72; // DER ECDSA-Sig-Value for P-256
constexpr size_t kMaxCertLen = 512;
constexpr size_t kNumKeys = 3;
constexpr uint8_t kMaxRetries = 3;

struct KeySlot {
    uint8_t priv[kPrivLen];
    uint8_t pub[kPubLen];
    uint8_t reserved;
    uint16_t certLen;
    uint8_t cert[kMaxCertLen];
};

// Everything that persists. Bump FlashStore's version when the layout changes.
struct CardState {
    uint8_t guid[16];
    uint8_t salt[16];
    uint8_t pinHash[32];
    uint8_t pukHash[32];
    uint8_t pinRetries;
    uint8_t pukRetries;
    uint8_t reserved[2];
    KeySlot keys[kNumKeys];
};

class Crypto {
public:
    virtual ~Crypto() {}
    virtual bool random(uint8_t *out, size_t len) = 0;
    virtual bool sha256(const uint8_t *in, size_t len, uint8_t out[32]) = 0;
    virtual bool generateKey(uint8_t priv[kPrivLen], uint8_t pub[kPubLen]) = 0;
    // Writes a DER signature of at most kMaxSigLen bytes.
    virtual bool sign(const uint8_t priv[kPrivLen], const uint8_t *digest, size_t digestLen,
                      uint8_t *sig, size_t *sigLen) = 0;
    // Must reject points that are not on the curve.
    virtual bool ecdh(const uint8_t priv[kPrivLen], const uint8_t peer[kPubLen],
                      uint8_t out[32]) = 0;
};

// One private-key operation waiting for the user's consent.
struct ApprovalRequest {
    uint8_t keyId;        // PKCS#11 ID: 1, 2 or 3
    const char *keyName;
    bool isKeyAgreement;  // otherwise a signature
    const uint8_t *data;  // digest to sign, or the peer's public key
    size_t dataLen;
};

class Approver {
public:
    virtual ~Approver() {}
    // Blocks until the user decides. Anything but a clear yes must return false.
    virtual bool approve(const ApprovalRequest &request) = 0;
};

class Store {
public:
    virtual ~Store() {}
    virtual bool load(CardState &state) = 0; // false when nothing valid is stored
    virtual bool save(const CardState &state) = 0;
    virtual bool wipe() = 0; // destroy every stored copy
};

} // namespace hsm
