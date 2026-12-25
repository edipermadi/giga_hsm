// Virtual smart card implementing the subset of the PIV card application
// (NIST SP 800-73) that OpenSC's PKCS#11 module needs. Also owns the PIN and
// passes on the commands for AES and HMAC keys.
#pragma once
#include <atomic>

#include "hsm_types.h"
#include "secret_keys.h"

namespace hsm {

class PivCard {
public:
    static constexpr size_t kMaxResponse = 258; // 256 data bytes + SW

    static constexpr size_t kNameLen = 24;

    PivCard(Crypto &crypto, Store &store, Approver &approver);

    // Called during a factory reset and flash updates, which take several seconds.
    void setProgress(Progress progress) { _progress = progress; }

    // Loads the stored state, creating keys and certificates on first use.
    bool begin();
    bool ready() const { return _ready; }
    bool hasExtraKeys() const { return _haveExtra; } // P-384 and RSA

    // Token name as shown by PKCS#11, e.g. "Giga HSM 1A2B3C4D".
    void name(char out[kNameLen]) const;

    // Card reset: forgets the PIN and any partly read response.
    void reset();

    // Runs one short APDU. `out` needs kMaxResponse bytes. Returns the length.
    size_t transceive(const uint8_t *apdu, size_t len, uint8_t *out);

    static size_t atr(uint8_t *out, size_t cap);

private:
    struct Apdu {
        uint8_t cla, ins, p1, p2;
        const uint8_t *data;
        size_t lc;
        size_t le;
    };

    // Where a slot's key lives, whichever structure it is stored in.
    struct Key {
        const uint8_t *priv, *pub, *cert;
        size_t certLen;
    };
    Key key(size_t slot) const;
    size_t slotCount() const;

    void logOut();
    bool provision();
    bool provisionExtra();
    uint16_t dispatch(const Apdu &a);
    uint16_t select(const Apdu &a);
    uint16_t getData(const Apdu &a);
    uint16_t verify(const Apdu &a, bool &loggedIn);
    uint16_t secretCommand(const Apdu &a);
    uint16_t changeReference(const Apdu &a);
    uint16_t resetRetryCounter(const Apdu &a);
    uint16_t generalAuthenticate(const Apdu &a, bool pinJustVerified);
    uint16_t factoryReset(const Apdu &a);

    bool hashSecret(uint8_t which, const uint8_t secret[8], uint8_t out[32]);
    uint16_t checkSecret(uint8_t which, const uint8_t secret[8]);
    uint16_t storeSecret(uint8_t which, const uint8_t secret[8]);

    void respond(const uint8_t *data, size_t len);

    Crypto &_crypto;
    Store &_store;
    Approver &_approver;
    SecretKeys _secrets;
    Progress _progress;
    CardState _state;
    ExtraKeys _extra;
    bool _haveExtra;
    std::atomic<bool> _ready; // begin() may run in another thread than process()
    bool _pinVerified;
    bool _pinFresh; // the previous command was a successful VERIFY
    bool _secretsPin; // logged in for the AES and HMAC keys
    uint8_t _chain[300]; // data of a command sent in several parts
    size_t _chainLen;
    uint8_t _chainHeader[3];
    uint8_t _resp[1000 + 16]; // largest certificate object
    size_t _respLen;
    size_t _respPos;
};

} // namespace hsm
