// Interfaces between the portable card logic and the platform.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace hsm {

// PIV algorithm identifiers.
enum class Algorithm : uint8_t { Rsa2048 = 0x07, P256 = 0x11, P384 = 0x14 };

constexpr size_t kPrivLen = 32;   // P-256 scalar
constexpr size_t kPubLen = 65;    // 04 || X || Y
constexpr size_t kPriv384Len = 48;
constexpr size_t kPub384Len = 97;
constexpr size_t kRsaLen = 256;    // RSA-2048 modulus; also both primes together
constexpr size_t kMaxSigLen = 104; // DER ECDSA-Sig-Value for P-384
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

// The original three keys, the PIN and its counters. This is rewritten on every
// PIN check. Do not change the layout: boards in use have it in flash.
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

struct P384Slot {
    uint8_t priv[kPriv384Len];
    uint8_t pub[kPub384Len];
    uint8_t reserved;
    uint16_t certLen;
    uint8_t cert[560];
};

struct RsaSlot {
    uint8_t primes[kRsaLen]; // P || Q
    uint8_t modulus[kRsaLen];
    uint16_t certLen;
    uint8_t cert[1000];
};

// Keys added later. Stored apart from CardState and written only once.
struct ExtraKeys {
    uint8_t guid[16]; // of the CardState these belong to
    P384Slot sign384;
    P384Slot ecdh384;
    RsaSlot rsa;
};

// Called often during slow operations, to keep USB and the display alive.
typedef void (*Progress)();

class Crypto {
public:
    virtual ~Crypto() {}
    virtual bool random(uint8_t *out, size_t len) = 0;
    virtual bool sha256(const uint8_t *in, size_t len, uint8_t out[32]) = 0;

    // Elliptic curves. Keys, points and secrets have the curve's fixed length.
    virtual bool generateKey(Algorithm curve, uint8_t *priv, uint8_t *pub) = 0;
    // Writes a DER signature of at most kMaxSigLen bytes.
    virtual bool sign(Algorithm curve, const uint8_t *priv, const uint8_t *digest,
                      size_t digestLen, uint8_t *sig, size_t *sigLen) = 0;
    // Must reject points that are not on the curve.
    virtual bool ecdh(Algorithm curve, const uint8_t *priv, const uint8_t *peer, uint8_t *out) = 0;

    // RSA-2048 with e = 65537.
    virtual bool generateRsa(uint8_t primes[kRsaLen], uint8_t modulus[kRsaLen],
                             Progress progress) = 0;
    // Raw private operation, without padding.
    virtual bool rsaPrivate(const uint8_t primes[kRsaLen], const uint8_t modulus[kRsaLen],
                            const uint8_t in[kRsaLen], uint8_t out[kRsaLen]) = 0;
};

// One private-key operation waiting for the user's consent.
struct ApprovalRequest {
    enum Action {
        Sign,         // data: the digest
        KeyAgreement, // data: the peer's public key
        RsaRaw,       // decryption or an RSA-PSS signature, which look the same; data: the input
    };
    uint8_t keyId; // PKCS#11 ID
    const char *keyName;
    Action action;
    const uint8_t *data;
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
    virtual bool loadExtra(ExtraKeys &keys) = 0;
    virtual bool saveExtra(const ExtraKeys &keys) = 0;
    virtual bool wipe() = 0; // destroy every stored copy of both
};

} // namespace hsm
