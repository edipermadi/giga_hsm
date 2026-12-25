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

constexpr size_t kNumSecrets = 16;
constexpr size_t kMaxSecretLen = 64;
constexpr size_t kMaxIdLen = 16;
constexpr size_t kMaxLabelLen = 32;

struct SecretKey {
    // An AES key does one job only, because mixing them can expose wrapped keys.
    enum Type : uint8_t { AesGcm = 1, Hmac = 2, AesCmac = 3, AesWrap = 4 };
    enum Flags : uint8_t { TouchOncePerSession = 1, Imported = 2, Exportable = 4 };
    uint32_t serial; // never reused; 0 for an empty slot
    uint8_t type;
    uint8_t valueLen;
    uint8_t flags;
    uint8_t idLen;
    uint8_t id[kMaxIdLen];
    uint8_t label[kMaxLabelLen];
    uint8_t labelLen;
    uint8_t reserved[3];
    uint8_t value[kMaxSecretLen];
};

// The AES and HMAC keys. Rewritten whenever one is created or deleted.
struct SecretTable {
    uint8_t guid[16]; // of the CardState these belong to
    uint32_t lastSerial;
    SecretKey keys[kNumSecrets];
};

// How private and secret values are stored. Encrypted ones stay encrypted in RAM
// too, except while they are being used.
enum : uint32_t { kSchemePlain = 0, kSchemeSealed = 1 };

// Goes with a value encrypted in place with AES-256-GCM.
struct Seal {
    uint8_t iv[12];
    uint8_t tag[16];
};

// With kSchemeSealed, pinHash and pukHash hold the master key instead, encrypted
// with a key that takes the PIN or PUK and the security chip to compute.
struct CardSeals {
    uint32_t scheme;
    uint32_t rounds; // security chip operations for one PIN check
    uint32_t generation; // changes with the PIN and PUK; the store erases records of older ones
    Seal pin, puk;
    Seal keys[kNumKeys];
};

struct ExtraSeals {
    uint32_t scheme;
    Seal sign384, ecdh384, rsa;
};

struct SecretSeals {
    uint32_t scheme;
    Seal keys[kNumSecrets];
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

    enum class Hash : uint8_t { Sha256 = 0, Sha384 = 1, Sha512 = 2 };
    static size_t hashLen(Hash h) { return h == Hash::Sha256 ? 32 : h == Hash::Sha384 ? 48 : 64; }
    virtual bool hmac(Hash hash, const uint8_t *key, size_t keyLen, const uint8_t *in, size_t len,
                      uint8_t *out) = 0;
    virtual bool cmac(const uint8_t *key, size_t keyLen, const uint8_t *in, size_t len,
                      uint8_t out[16]) = 0;
    // One block, without a mode. `in` and `out` may be the same.
    virtual bool aesBlock(bool encrypt, const uint8_t *key, size_t keyLen, const uint8_t in[16],
                          uint8_t out[16]) = 0;
    // AES-GCM, in place.
    virtual bool gcmEncrypt(const uint8_t *key, size_t keyLen, const uint8_t *iv, size_t ivLen,
                            const uint8_t *aad, size_t aadLen, uint8_t *text, size_t len,
                            uint8_t *tag, size_t tagLen) = 0;
    // False when the tag is wrong; `text` is then not the plaintext.
    virtual bool gcmDecrypt(const uint8_t *key, size_t keyLen, const uint8_t *iv, size_t ivLen,
                            const uint8_t *aad, size_t aadLen, uint8_t *text, size_t len,
                            const uint8_t *tag, size_t tagLen) = 0;
};

// One use of a key waiting for the user's consent.
struct ApprovalRequest {
    enum Action {
        Sign,         // data: the digest
        KeyAgreement, // data: the peer's public key
        RsaRaw,       // decryption or an RSA-PSS signature, which look the same; data: the input
        Mac, Encrypt, Decrypt, UnwrapKey, // data: SHA-256 of the input
        DeleteKey,                        // no data
        ExportKey,                        // no data; otherKey is the wrapping key
        EncryptStorage,                   // no key, no data
        LockChipAndEncrypt,               // the same, and permanently locks the security chip
    };
    uint8_t keyId; // PKCS#11 ID, or the slot number of a secret key
    const char *keyName;
    Action action;
    const uint8_t *data;
    size_t dataLen;
    bool secretKey;    // AES or HMAC
    bool wholeSession; // a yes also covers later uses, until the PIN session ends
    uint8_t otherKeyId;
    const char *otherKeyName;
};

class Approver {
public:
    virtual ~Approver() {}
    // Blocks until the user decides. Anything but a clear yes must return false.
    virtual bool approve(const ApprovalRequest &request) = 0;
};

// A chip holding secrets that cannot be read out.
class SecureElement {
public:
    virtual ~SecureElement() {}
    enum class State {
        Missing,  // or not answering
        Unset,    // factory state
        HalfSet,  // setUp() was interrupted and can be repeated
        Ready,
        Unusable, // set up for something else
    };
    virtual State state() = 0;
    // Creates the secrets and locks the chip. PERMANENT: this can never be undone.
    virtual bool setUp(Crypto &crypto) = 0;
    // Whether a Ready chip really holds secrets, rather than blank memory.
    virtual bool hasSecrets(Crypto &crypto) = 0;
    // A keyed hash of `in`. The counted secret stops working for good after about
    // two million uses, which limits how many PINs can ever be tried.
    virtual bool mac(bool counted, const uint8_t in[32], uint8_t out[32]) = 0;
};

// Seals belong to the keys saved with them. A plain scheme is stored in the
// format of firmware from before encryption.
class Store {
public:
    virtual ~Store() {}
    virtual bool load(CardState &state, CardSeals &seals) = 0; // false when nothing valid is stored
    virtual bool save(const CardState &state, const CardSeals &seals) = 0;
    virtual bool loadExtra(ExtraKeys &keys, ExtraSeals &seals) = 0;
    virtual bool saveExtra(const ExtraKeys &keys, const ExtraSeals &seals) = 0;
    virtual bool loadSecrets(SecretTable &keys, SecretSeals &seals) = 0;
    // Also destroys the previous copy, so that deleted keys are really gone.
    virtual bool saveSecrets(const SecretTable &keys, const SecretSeals &seals, Progress progress) = 0;
    virtual bool wipe(Progress progress) = 0; // destroy every stored copy of everything
};

} // namespace hsm
