// AES and HMAC keys, used through commands with class byte 80. They need no
// SELECT, so they do not disturb a program that is using the PIV application.
// host/pkcs11 has the PC side.
//
//   INS            P1     data                                  response
//   10 INFO        -      -                                     version, slots, max data (4)
//   11 GET KEY     slot   -                                     serial (4), attributes
//   12 GENERATE    -      attributes                            serial (4)
//   13 IMPORT      -      attributes, value                     serial (4)
//   14 DELETE      -      serial (4)                            -
//   15 START       -      -                                     -
//   16 APPEND      -      part of the input                     -
//   17 COMPUTE     op, P2 serial (4), parameters                MAC, or result length (4)
//   18 READ        P1P2 = block number                          256 bytes of the result
//   19 RANDOM      -, P2 = length                               random bytes
//   1A TOKEN ID    -      -                                     first 8 bytes of the card's GUID
//   1B WRAP        -      wrapping serial (4), serial (4)       value wrapped with AES-KW
//   1C UNWRAP      -      wrapping serial (4), attributes, wrapped value   serial (4)
//   20 VERIFY      as in PIV, but with a login state of its own
//
// Attributes are: type, value length, flags, ID length, ID, label length, label.
// Numbers are big-endian. COMPUTE works on the bytes collected by APPEND:
//   op 1 MAC:      input = message; P2 = 0, 1 or 2 for HMAC-SHA256, 384 or 512, and 0 for CMAC
//   op 2 CHECK:    the same; parameters = expected MAC
//   op 3 ENCRYPT:  input = IV, AAD, plaintext; parameters = IV length (1), AAD length (4), tag length (1)
//   op 4 DECRYPT:  the same with ciphertext and tag
#pragma once
#include "card_util.h"
#include "hsm_types.h"
#include "key_vault.h"

namespace hsm {

class SecretKeys {
public:
    static constexpr size_t kMaxData = 32 * 1024; // of one operation, all input together
    static constexpr size_t kMaxResponse = 256;

    SecretKeys(Crypto &crypto, Store &store, Approver &approver, KeyVault &vault);

    // Loads the keys belonging to this card. Having none is normal. With `sealed`,
    // new keys are encrypted.
    void begin(const uint8_t guid[16], bool sealed);
    bool sealed() const { return _seals.scheme == kSchemeSealed; }
    // Encrypts keys from before encryption was set up. The vault must be open.
    bool seal(Progress progress);
    // Ends the PIN session: forgets data in progress and session approvals.
    void endSession();

    uint16_t process(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len,
                     bool loggedIn, Progress progress, uint8_t *resp, size_t *respLen);

private:
    // Room for one key in the clear, erased after use.
    struct Value {
        uint8_t bytes[kMaxSecretLen];
        Value() : bytes() {}
        ~Value() { secureZero(bytes, sizeof(bytes)); }
    };
    bool getValue(const SecretKey &key, Value &out);
    bool sealValue(SecretKey &key, Seal &seal);
    SecretKey *find(const uint8_t *serial);
    enum Source { Generate, Import, Unwrap };
    bool approve(const SecretKey &key, ApprovalRequest::Action action, const uint8_t *data, size_t len,
                 const SecretKey *other = nullptr);
    void clearData();
    uint16_t getKey(uint8_t slot, uint8_t *resp, size_t *respLen);
    uint16_t create(const uint8_t *data, size_t len, Source source, Progress progress, uint8_t *resp,
                    size_t *respLen);
    uint16_t remove(const uint8_t *data, size_t len, Progress progress);
    uint16_t wrap(const uint8_t *data, size_t len, uint8_t *resp, size_t *respLen);
    uint16_t mac(const SecretKey &key, bool check, uint8_t algorithm, const uint8_t *expected,
                 size_t expectedLen, uint8_t *resp, size_t *respLen);
    uint16_t compute(uint8_t op, uint8_t algorithm, const uint8_t *data, size_t len, uint8_t *resp, size_t *respLen);
    uint16_t read(size_t block, uint8_t *resp, size_t *respLen);

    Crypto &_crypto;
    Store &_store;
    Approver &_approver;
    KeyVault &_vault;
    SecretTable _table;
    SecretSeals _seals;
    uint32_t _approved; // bit per slot: approved for the rest of the PIN session
    bool _collecting;
    size_t _dataLen;
    size_t _resultPos, _resultLen; // in _data
    uint8_t _data[kMaxData + 16];  // room for a tag
};

} // namespace hsm
