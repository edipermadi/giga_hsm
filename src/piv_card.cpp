#include "piv_card.h"

#include <stdio.h>
#include <string.h>

#include "card_util.h"
#include "der_cert.h"

namespace hsm {
namespace {

enum : uint8_t { REF_PIN = 0x80, REF_PUK = 0x81, REF_ADMIN = 0x9B };

const uint8_t kPivAid[] = {0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00};
const uint8_t kDefaultPin[8] = {'1', '2', '3', '4', '5', '6', 0xFF, 0xFF};
const uint8_t kDefaultPuk[8] = {'1', '2', '3', '4', '5', '6', '7', '8'};

enum class Use : uint8_t { Sign, Ecdh, Rsa };

struct SlotInfo {
    uint8_t ref;
    const char *name;
    uint8_t certTag; // last byte of the 5FC1xx object tag
    uint8_t keyId;   // the PKCS#11 ID OpenSC gives this slot
    Algorithm alg;
    Use use;
    bool pinAlways;
    KeyUsage usage;
};
const SlotInfo kSlots[] = {
    // In CardState::keys, in this order
    {0x9A, "Authentication", 0x05, 1, Algorithm::P256, Use::Sign, false, {7, 0x80}}, // digitalSignature
    {0x9C, "Digital signature", 0x0A, 2, Algorithm::P256, Use::Sign, true, {6, 0xC0}}, // + nonRepudiation
    {0x9D, "Key management", 0x0B, 3, Algorithm::P256, Use::Ecdh, false, {3, 0x08}}, // keyAgreement
    // In ExtraKeys. PIV's "retired key" slots are the only spare ones.
    {0x82, "P-384 signature", 0x0D, 5, Algorithm::P384, Use::Sign, false, {7, 0x80}},
    {0x83, "RSA-2048", 0x0E, 6, Algorithm::Rsa2048, Use::Rsa, false, {5, 0xA0}}, // + keyEncipherment
    {0x84, "P-384 key agreement", 0x0F, 7, Algorithm::P384, Use::Ecdh, false, {3, 0x08}},
};
constexpr size_t kNumSlots = sizeof(kSlots) / sizeof(kSlots[0]);

// PIV PINs are 6-8 digits, padded to 8 bytes with FF. PUKs are any 8 bytes.
bool validNewSecret(uint8_t which, const uint8_t s[8]) {
    if (which == REF_PUK) return true;
    size_t n = 0;
    while (n < 8 && s[n] >= '0' && s[n] <= '9') n++;
    if (n < 6) return false;
    for (; n < 8; n++) {
        if (s[n] != 0xFF) return false;
    }
    return true;
}

// Reads one TLV with a single-byte tag. Advances p past it.
bool readTlv(const uint8_t *&p, const uint8_t *end, uint8_t &tag, const uint8_t *&val, size_t &len) {
    if (end - p < 2) return false;
    tag = *p++;
    len = *p++;
    if (len == 0x81) {
        if (p == end) return false;
        len = *p++;
    } else if (len == 0x82) {
        if (end - p < 2) return false;
        len = (size_t)p[0] << 8 | p[1];
        p += 2;
    } else if (len >= 0x80) {
        return false;
    }
    if ((size_t)(end - p) < len) return false;
    val = p;
    p += len;
    return true;
}

size_t putLength(uint8_t *p, size_t len) {
    if (len < 0x80) {
        p[0] = (uint8_t)len;
        return 1;
    }
    if (len < 0x100) {
        p[0] = 0x81;
        p[1] = (uint8_t)len;
        return 2;
    }
    p[0] = 0x82;
    p[1] = (uint8_t)(len >> 8);
    p[2] = (uint8_t)len;
    return 3;
}

// Describes an RSA input for the user. PKCS#1 v1.5 signature padding is
// recognisable, so then the digest inside it can be shown.
void describeRsa(const uint8_t in[kRsaLen], ApprovalRequest &request) {
    request.action = ApprovalRequest::RsaRaw;
    request.data = in;
    request.dataLen = kRsaLen;
    if (in[0] != 0x00 || in[1] != 0x01) return;
    size_t i = 2;
    while (i < kRsaLen && in[i] == 0xFF) i++;
    if (i < 10 || i == kRsaLen || in[i] != 0x00) return;
    request.action = ApprovalRequest::Sign;
    request.data = in + i + 1;
    request.dataLen = kRsaLen - i - 1;
    const size_t digestLens[] = {20, 28, 32, 48, 64};
    for (size_t n : digestLens) { // DigestInfo ends in an OCTET STRING
        const uint8_t *digest = in + kRsaLen - n;
        if (request.dataLen > n + 2 && request.data[0] == 0x30 && digest[-2] == 0x04 && digest[-1] == n) {
            request.data = digest;
            request.dataLen = n;
            return;
        }
    }
}

} // namespace

PivCard::PivCard(Crypto &crypto, Store &store, Approver &approver, SecureElement &chip)
    : _crypto(crypto), _store(store), _approver(approver), _vault(crypto, chip),
      _secrets(crypto, store, approver, _vault), _progress(nullptr), _state(), _seals(), _extra(), _extraSeals(),
      _haveExtra(false), _ready(false), _pinVerified(false), _pinFresh(false),
      _secretsPin(false), _chainLen(0), _respLen(0), _respPos(0) {}

bool PivCard::begin() {
    reset();
    _ready = false;
    if (!_store.load(_state, _seals) && !provision()) return false;
    _haveExtra = loadRest();
    _ready = true; // the original keys work even if the extra ones could not be made
    return true;
}

bool PivCard::loadRest() {
    // A mismatch means a factory reset was interrupted before these were replaced.
    const bool have = (_store.loadExtra(_extra, _extraSeals) &&
                       memcmp(_extra.guid, _state.guid, sizeof(_state.guid)) == 0) ||
                      // An encrypted card saved them before its state, and cannot
                      // encrypt new ones without the PIN.
                      (!sealed() && provisionExtra());
    _secrets.begin(_state.guid, sealed());
    return have;
}

PivCard::Protection PivCard::protection() const {
    if (!sealed()) return Protection::None;
    const bool all = _secrets.sealed() && (!_haveExtra || _extraSeals.scheme == kSchemeSealed);
    return all ? Protection::Full : Protection::Partial;
}

void PivCard::reset() {
    logOut();
    _chainLen = 0;
    _respLen = _respPos = 0;
}

void PivCard::logOut() {
    _pinVerified = _pinFresh = _secretsPin = false;
    _vault.close();
    _secrets.endSession();
}

size_t PivCard::atr(uint8_t *out, size_t cap) {
    // T=1 only; historical bytes are compact-TLV card issuer data "GigaHSM".
    static const uint8_t kAtr[] = {0x3B, 0x89, 0x01, 0x80, 0x57, 'G', 'i', 'g', 'a', 'H', 'S', 'M'};
    if (cap < sizeof(kAtr) + 1) return 0;
    memcpy(out, kAtr, sizeof(kAtr));
    uint8_t tck = 0;
    for (size_t i = 1; i < sizeof(kAtr); i++) tck ^= kAtr[i];
    out[sizeof(kAtr)] = tck;
    return sizeof(kAtr) + 1;
}

void PivCard::name(char out[kNameLen]) const {
    snprintf(out, kNameLen, "Giga HSM %02X%02X%02X%02X", _state.guid[0], _state.guid[1],
             _state.guid[2], _state.guid[3]);
}

bool PivCard::provision() {
    memset(&_state, 0, sizeof(_state));
    memset(&_seals, 0, sizeof(_seals));
    if (!_crypto.random(_state.guid, sizeof(_state.guid)) ||
        !_crypto.random(_state.salt, sizeof(_state.salt))) {
        return false;
    }
    _state.guid[6] = (_state.guid[6] & 0x0F) | 0x40; // UUID version 4
    _state.guid[8] = (_state.guid[8] & 0x3F) | 0x80;

    char tokenName[kNameLen];
    name(tokenName);

    for (size_t i = 0; i < kNumKeys; i++) {
        KeySlot &k = _state.keys[i];
        if (!_crypto.generateKey(Algorithm::P256, k.priv, k.pub)) return false;
        k.certLen = (uint16_t)buildSelfSignedCert(_crypto, Algorithm::P256, k.priv, k.pub, tokenName,
                                                  kSlots[i].usage, k.cert, sizeof(k.cert));
        if (k.certLen == 0) return false;
    }
    if (!hashSecret(REF_PIN, kDefaultPin, _state.pinHash) ||
        !hashSecret(REF_PUK, kDefaultPuk, _state.pukHash)) {
        return false;
    }
    _state.pinRetries = _state.pukRetries = kMaxRetries;
    if (_vault.chip().state() != SecureElement::State::Ready) return _store.save(_state, _seals);

    // The state goes last: once it is stored, the PIN is needed to encrypt more.
    const bool ok = _vault.chip().hasSecrets(_crypto) && _vault.create() && makeExtra() && sealExtra() &&
                    sealCard();
    _vault.close();
    return ok;
}

bool PivCard::provisionExtra() { return makeExtra() && _store.saveExtra(_extra, _extraSeals); }

bool PivCard::makeExtra() {
    memset(&_extra, 0, sizeof(_extra));
    memset(&_extraSeals, 0, sizeof(_extraSeals));
    memcpy(_extra.guid, _state.guid, sizeof(_state.guid));
    char tokenName[kNameLen];
    name(tokenName);

    P384Slot *const ec[] = {&_extra.sign384, &_extra.ecdh384};
    const size_t ecSlot[] = {3, 5};
    for (size_t i = 0; i < 2; i++) {
        P384Slot &k = *ec[i];
        if (_progress) _progress();
        if (!_crypto.generateKey(Algorithm::P384, k.priv, k.pub)) return false;
        k.certLen = (uint16_t)buildSelfSignedCert(_crypto, Algorithm::P384, k.priv, k.pub, tokenName,
                                                  kSlots[ecSlot[i]].usage, k.cert, sizeof(k.cert));
        if (k.certLen == 0) return false;
    }
    RsaSlot &rsa = _extra.rsa;
    if (!_crypto.generateRsa(rsa.primes, rsa.modulus, _progress)) return false;
    rsa.certLen = (uint16_t)buildSelfSignedCert(_crypto, Algorithm::Rsa2048, rsa.primes, rsa.modulus,
                                                tokenName, kSlots[4].usage, rsa.cert, sizeof(rsa.cert));
    return rsa.certLen != 0;
}

// Encrypts the original keys with the open vault, and replaces the PIN and PUK
// hashes, which could be used to try PINs. Everything is checked before the old
// copy in flash is given up.
bool PivCard::sealCard() {
    CardState next = _state;
    CardSeals seals = {};
    seals.scheme = kSchemeSealed;
    seals.rounds = KeyVault::kRounds;
    bool ok = _vault.wrap(_state.guid, REF_PIN, _state.pinHash, seals.rounds, next.pinHash, seals.pin) &&
              _vault.wrap(_state.guid, REF_PUK, _state.pukHash, seals.rounds, next.pukHash, seals.puk);
    for (size_t i = 0; ok && i < kNumKeys; i++) {
        ok = _vault.encrypt(_state.guid, kSlots[i].ref, nullptr, 0, next.keys[i].priv, kPrivLen, seals.keys[i]);
    }
    using Result = KeyVault::Result;
    ok = ok &&
         _vault.open(_state.guid, REF_PUK, _state.pukHash, seals.rounds, next.pukHash, seals.puk) == Result::Ok &&
         _vault.open(_state.guid, REF_PIN, _state.pinHash, seals.rounds, next.pinHash, seals.pin) == Result::Ok;
    for (size_t i = 0; ok && i < kNumKeys; i++) {
        uint8_t priv[kPrivLen];
        memcpy(priv, next.keys[i].priv, sizeof(priv));
        ok = _vault.decrypt(_state.guid, kSlots[i].ref, nullptr, 0, priv, sizeof(priv), seals.keys[i]) &&
             memcmp(priv, _state.keys[i].priv, sizeof(priv)) == 0;
        secureZero(priv, sizeof(priv));
    }
    if (_progress) _progress();
    if (!ok || !_store.save(next, seals)) return false;
    _state = next; // overwrites the last plain copy in RAM
    _seals = seals;
    return true;
}

bool PivCard::sealExtra() {
    if (_extraSeals.scheme == kSchemeSealed) return true;
    bool ok = _vault.encrypt(_state.guid, 0x82, nullptr, 0, _extra.sign384.priv, kPriv384Len, _extraSeals.sign384) &&
                    _vault.encrypt(_state.guid, 0x83, nullptr, 0, _extra.rsa.primes, kRsaLen, _extraSeals.rsa) &&
                    _vault.encrypt(_state.guid, 0x84, nullptr, 0, _extra.ecdh384.priv, kPriv384Len, _extraSeals.ecdh384);
    if (ok) {
        _extraSeals.scheme = kSchemeSealed;
        if (_progress) _progress();
        ok = _store.saveExtra(_extra, _extraSeals);
    }
    // Flash still has the plain ones, for another attempt at the next login.
    if (!ok) _haveExtra = _store.loadExtra(_extra, _extraSeals);
    return ok;
}

// Encrypts what an interrupted encryptStorage() left in the clear.
bool PivCard::sealRest() {
    const bool extra = !_haveExtra || sealExtra();
    return _secrets.seal(_progress) && extra;
}

uint16_t PivCard::encryptStorage(const Apdu &a) {
    using State = SecureElement::State;
    if (a.p1 || a.p2 || a.lc) return SW_WRONG_P1P2;
    if (sealed()) return protection() == Protection::Full ? SW_OK : SW_SECURITY_STATUS; // log in to finish
    const State chip = _vault.chip().state();
    if (chip == State::Missing || chip == State::Unusable) return SW_NOT_FOUND;
    logOut();
    ApprovalRequest request = {};
    request.action = chip == State::Ready ? ApprovalRequest::EncryptStorage : ApprovalRequest::LockChipAndEncrypt;
    request.keyName = request.otherKeyName = "";
    if (!_approver.approve(request)) return SW_CONDITIONS;
    if (_progress) _progress();
    if (chip != State::Ready && !_vault.chip().setUp(_crypto)) return SW_MEMORY_FAILURE;
    const bool ok = _vault.chip().hasSecrets(_crypto) && _vault.create() && sealCard() && sealRest();
    _vault.close();
    return ok ? SW_OK : SW_MEMORY_FAILURE;
}

size_t PivCard::slotCount() const { return _haveExtra ? kNumSlots : kNumKeys; }

PivCard::Key PivCard::key(size_t slot) const {
    if (slot < kNumKeys) {
        const KeySlot &k = _state.keys[slot];
        return {k.priv, k.pub, k.cert, k.certLen, kPrivLen, sealed() ? &_seals.keys[slot] : nullptr};
    }
    const bool extraSealed = _extraSeals.scheme == kSchemeSealed;
    if (kSlots[slot].alg == Algorithm::Rsa2048) {
        const RsaSlot &k = _extra.rsa;
        return {k.primes, k.modulus, k.cert, k.certLen, kRsaLen, extraSealed ? &_extraSeals.rsa : nullptr};
    }
    const bool sign = kSlots[slot].use == Use::Sign;
    const P384Slot &k = sign ? _extra.sign384 : _extra.ecdh384;
    const Seal &seal = sign ? _extraSeals.sign384 : _extraSeals.ecdh384;
    return {k.priv, k.pub, k.cert, k.certLen, kPriv384Len, extraSealed ? &seal : nullptr};
}

bool PivCard::privateKey(size_t slot, uint8_t out[kRsaLen]) {
    const Key k = key(slot);
    memcpy(out, k.priv, k.privLen);
    return !k.seal || _vault.decrypt(_state.guid, kSlots[slot].ref, nullptr, 0, out, k.privLen, *k.seal);
}

void PivCard::respond(const uint8_t *data, size_t len) {
    memcpy(_resp, data, len);
    _respLen = len;
    _respPos = 0;
}

size_t PivCard::transceive(const uint8_t *apdu, size_t len, uint8_t *out) {
    uint16_t sw;
    Apdu a = {};
    a.le = 256;

    bool lengthOk = len >= 4;
    if (lengthOk) {
        a.cla = apdu[0];
        a.ins = apdu[1];
        a.p1 = apdu[2];
        a.p2 = apdu[3];
        if (len == 5) {
            a.le = apdu[4] ? apdu[4] : 256;
        } else if (len > 5) {
            a.lc = apdu[4];
            a.data = apdu + 5;
            if (a.lc != 0 && len == 6 + a.lc) {
                a.le = apdu[len - 1] ? apdu[len - 1] : 256;
            } else if (a.lc == 0 || len != 5 + a.lc) {
                lengthOk = false;
            }
        }
    }

    const bool isGetResponse = lengthOk && a.ins == 0xC0;
    if (!isGetResponse) _respLen = _respPos = 0;

    if (!lengthOk) {
        _pinFresh = false;
        sw = SW_WRONG_LENGTH;
    } else if (!_ready) {
        sw = SW_INTERNAL;
    } else if (a.cla == 0x10) { // one part of a longer command
        const bool more = _chainLen > 0 && memcmp(_chainHeader, apdu + 1, 3) == 0;
        if (!more) _chainLen = 0;
        if (a.ins != 0x87) {
            _pinFresh = false;
            sw = SW_CHAINING_UNSUPPORTED;
        } else if (a.lc == 0 || _chainLen + a.lc > sizeof(_chain)) {
            _chainLen = 0;
            _pinFresh = false;
            sw = SW_WRONG_LENGTH;
        } else {
            memcpy(_chainHeader, apdu + 1, 3);
            memcpy(_chain + _chainLen, a.data, a.lc);
            _chainLen += a.lc;
            sw = SW_OK;
        }
    } else if (a.cla == 0x80) {
        _pinFresh = false;
        _chainLen = 0;
        sw = secretCommand(a);
    } else if (a.cla != 0x00) {
        _pinFresh = false;
        sw = SW_CLA_UNSUPPORTED;
    } else if (isGetResponse) {
        sw = _respPos < _respLen ? SW_OK : SW_CONDITIONS;
    } else {
        if (_chainLen > 0 && memcmp(_chainHeader, apdu + 1, 3) == 0) { // the last part
            if (_chainLen + a.lc > sizeof(_chain)) {
                lengthOk = false;
            } else {
                if (a.lc) memcpy(_chain + _chainLen, a.data, a.lc);
                a.data = _chain;
                a.lc += _chainLen;
            }
        }
        _chainLen = 0;
        if (!lengthOk) _pinFresh = false;
        sw = lengthOk ? dispatch(a) : (uint16_t)SW_WRONG_LENGTH;
    }

    if (!_pinVerified && !_secretsPin) _vault.close();

    size_t n = 0;
    if (sw == SW_OK && _respPos < _respLen) {
        n = _respLen - _respPos;
        if (n > a.le) n = a.le;
        memcpy(out, _resp + _respPos, n);
        _respPos += n;
        const size_t left = _respLen - _respPos;
        if (left) {
            sw = 0x6100 | (left > 0xFF ? 0 : (uint16_t)left);
        } else {
            secureZero(_resp, _respLen); // may have held an ECDH secret
            _respLen = _respPos = 0;
        }
    }
    out[n] = (uint8_t)(sw >> 8);
    out[n + 1] = (uint8_t)sw;
    return n + 2;
}

uint16_t PivCard::dispatch(const Apdu &a) {
    const bool pinJustVerified = _pinFresh;
    _pinFresh = false;
    switch (a.ins) {
        case 0xA4: return select(a);
        case 0xCB: return getData(a);
        case 0x20: {
            const uint16_t sw = verify(a, _pinVerified);
            _pinFresh = a.lc && sw == SW_OK;
            return sw;
        }
        case 0x24: return changeReference(a);
        case 0x2C: return resetRetryCounter(a);
        case 0x87: return generalAuthenticate(a, pinJustVerified);
        case 0xFB: return factoryReset(a);
        // Writing objects and generating keys need the PIV admin key, which
        // this card does not have.
        case 0xDB:
        case 0x47: return SW_SECURITY_STATUS;
        default: return SW_INS_UNSUPPORTED;
    }
}

// The PIN is the same as for PIV, but logging in to one does not open the other:
// another program may be using it.
uint16_t PivCard::secretCommand(const Apdu &a) {
    if (a.ins == 0x20) {
        const uint16_t sw = verify(a, _secretsPin);
        if (a.p1 == 0xFF || a.lc) _secrets.endSession();
        return sw;
    }
    if (a.ins == 0x21) return encryptStorage(a);
    size_t len = 0;
    const uint16_t sw =
        _secrets.process(a.ins, a.p1, a.p2, a.data, a.lc, _secretsPin, _progress, _resp, &len);
    if (sw == SW_OK) {
        _respLen = len;
        _respPos = 0;
    }
    return sw;
}

uint16_t PivCard::select(const Apdu &a) {
    if (a.p1 != 0x04 || a.p2 != 0x00) return SW_WRONG_P1P2;
    // The version suffix may be left off, but the 5-byte RID must be there.
    if (a.lc < 5 || a.lc > sizeof(kPivAid) || memcmp(a.data, kPivAid, a.lc) != 0) {
        return SW_NOT_FOUND;
    }
    static const uint8_t kTemplate[] = {
        0x61, 0x11,
        0x4F, 0x06, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,       // PIX
        0x79, 0x07, 0x4F, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08, // allocation authority
    };
    respond(kTemplate, sizeof(kTemplate));
    return SW_OK;
}

uint16_t PivCard::getData(const Apdu &a) {
    if (a.p1 != 0x3F || a.p2 != 0xFF) return SW_WRONG_P1P2;
    const uint8_t *p = a.data, *tagBytes = nullptr;
    uint8_t t = 0;
    size_t tagLen = 0;
    if (a.lc == 0 || !readTlv(p, a.data + a.lc, t, tagBytes, tagLen) || t != 0x5C) {
        return SW_WRONG_DATA;
    }

    if (tagLen == 1 && tagBytes[0] == 0x7E) { // Discovery Object
        static const uint8_t kDiscovery[] = {
            0x7E, 0x12,
            0x4F, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00,
            0x5F, 0x2F, 0x02, 0x40, 0x00, // PIN policy: application PIN only
        };
        respond(kDiscovery, sizeof(kDiscovery));
        return SW_OK;
    }
    if (tagLen != 3 || tagBytes[0] != 0x5F || tagBytes[1] != 0xC1) return SW_NOT_FOUND;

    if (tagBytes[2] == 0x02) { // CHUID; OpenSC takes the serial number from its GUID
        uint8_t chuid[61] = {
            0x53, 0x3B,
            0x30, 0x19, 0xD4, 0xE7, 0x39, 0xDA, 0x73, 0x9C, 0xED, 0x39, 0xCE, 0x73, 0x9D, 0x83, 0x68,
            0x58, 0x21, 0x08, 0x42, 0x10, 0x84, 0x21, 0xC8, 0x42, 0x10, 0xC3, 0xEB, // non-federal FASC-N
            0x34, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,             // GUID
            0x35, 0x08, '9', '9', '9', '9', '1', '2', '3', '1',                    // expiry
            0x3E, 0x00, 0xFE, 0x00};
        memcpy(chuid + 31, _state.guid, sizeof(_state.guid));
        respond(chuid, sizeof(chuid));
        return SW_OK;
    }

    if (tagBytes[2] == 0x0C && _haveExtra) { // Key History: how many retired slots are in use
        const uint8_t history[] = {0x53, 0x0A, 0xC1, 0x01, kNumSlots - kNumKeys, 0xC2, 0x01, 0x00,
                                   0xF3, 0x00, 0xFE, 0x00};
        respond(history, sizeof(history));
        return SW_OK;
    }

    for (size_t i = 0; i < slotCount(); i++) {
        if (tagBytes[2] != kSlots[i].certTag) continue;
        const Key k = key(i);
        uint8_t lenBuf[3];
        const size_t certHdr = 1 + putLength(lenBuf, k.certLen);
        uint8_t *w = _resp;
        *w++ = 0x53;
        w += putLength(w, certHdr + k.certLen + 5);
        *w++ = 0x70;
        w += putLength(w, k.certLen);
        memcpy(w, k.cert, k.certLen);
        w += k.certLen;
        const uint8_t trailer[] = {0x71, 0x01, 0x00, 0xFE, 0x00}; // uncompressed, no LRC
        memcpy(w, trailer, sizeof(trailer));
        _respLen = (size_t)(w - _resp) + sizeof(trailer);
        _respPos = 0;
        return SW_OK;
    }
    return SW_NOT_FOUND;
}

bool PivCard::hashSecret(uint8_t which, const uint8_t secret[8], uint8_t out[32]) {
    uint8_t buf[sizeof(_state.salt) + 1 + 8];
    memcpy(buf, _state.salt, sizeof(_state.salt));
    buf[sizeof(_state.salt)] = which;
    memcpy(buf + sizeof(_state.salt) + 1, secret, 8);
    const bool ok = _crypto.sha256(buf, sizeof(buf), out);
    secureZero(buf, sizeof(buf));
    return ok;
}

// Encrypted storage has no hash to compare with. The right PIN opens the vault,
// and a wrong one does not.
KeyVault::Result PivCard::compareSecret(uint8_t which, const uint8_t secret[8]) {
    using Result = KeyVault::Result;
    const bool isPin = which == REF_PIN;
    const uint8_t *expected = isPin ? _state.pinHash : _state.pukHash;
    uint8_t actual[32];
    Result result = Result::Error;
    if (hashSecret(which, secret, actual)) {
        if (sealed()) {
            result = _vault.open(_state.guid, which, actual, _seals.rounds, expected, isPin ? _seals.pin : _seals.puk);
        } else {
            result = equalConstantTime(actual, expected, sizeof(actual)) ? Result::Ok : Result::Wrong;
        }
    }
    secureZero(actual, sizeof(actual));
    return result;
}

// The attempt is recorded in flash before the comparison, so cutting the power
// after a wrong guess does not give the attempt back. It is given back when the
// security chip did not answer. A failed PIN check ends every login.
uint16_t PivCard::checkSecret(uint8_t which, const uint8_t secret[8]) {
    uint8_t &retries = which == REF_PIN ? _state.pinRetries : _state.pukRetries;
    uint16_t sw = SW_OK;
    if (retries == 0) {
        sw = SW_BLOCKED;
    } else {
        retries--;
        if (!_store.save(_state, _seals)) {
            sw = SW_MEMORY_FAILURE;
        } else {
            const KeyVault::Result result = compareSecret(which, secret);
            if (result == KeyVault::Result::Wrong) {
                sw = retries ? (0x63C0 | retries) : (uint16_t)SW_BLOCKED;
            } else {
                if (result == KeyVault::Result::Ok) {
                    retries = kMaxRetries;
                } else {
                    retries++;
                    sw = SW_INTERNAL;
                }
                if (!_store.save(_state, _seals)) sw = SW_MEMORY_FAILURE;
            }
        }
    }
    if (sw == SW_OK && sealed()) sealRest(); // if this fails, the next login tries again
    if (sw != SW_OK && which == REF_PIN) logOut();
    return sw;
}

uint16_t PivCard::storeSecret(uint8_t which, const uint8_t secret[8]) {
    const bool isPin = which == REF_PIN;
    uint8_t *stored = isPin ? _state.pinHash : _state.pukHash;
    uint8_t hash[32], wrapped[32];
    Seal seal = {};
    bool ok = hashSecret(which, secret, hash);
    if (ok && sealed()) { // the vault is open: this always follows a correct PIN or PUK
        ok = _vault.wrap(_state.guid, which, hash, _seals.rounds, wrapped, seal);
        if (ok) {
            memcpy(stored, wrapped, sizeof(wrapped));
            (isPin ? _seals.pin : _seals.puk) = seal;
            _seals.generation++;
        }
    } else if (ok) {
        memcpy(stored, hash, sizeof(hash));
    }
    secureZero(hash, sizeof(hash));
    if (!ok) return SW_INTERNAL;
    (isPin ? _state.pinRetries : _state.pukRetries) = kMaxRetries;
    return _store.save(_state, _seals) ? SW_OK : SW_MEMORY_FAILURE;
}

uint16_t PivCard::verify(const Apdu &a, bool &loggedIn) {
    if (a.p2 != REF_PIN) return SW_REF_NOT_FOUND;
    if (a.p1 == 0xFF) { // log out
        if (a.lc) return SW_WRONG_DATA;
        loggedIn = false;
        return SW_OK;
    }
    if (a.p1 != 0x00) return SW_WRONG_P1P2;
    if (a.lc == 0) { // status query
        if (loggedIn) return SW_OK;
        return _state.pinRetries ? (0x63C0 | _state.pinRetries) : (uint16_t)SW_BLOCKED;
    }
    if (a.lc != 8) return SW_WRONG_DATA;
    const uint16_t sw = checkSecret(REF_PIN, a.data);
    loggedIn = sw == SW_OK;
    return sw;
}

uint16_t PivCard::changeReference(const Apdu &a) {
    if (a.p1 != 0x00) return SW_WRONG_P1P2;
    if (a.p2 != REF_PIN && a.p2 != REF_PUK) return SW_REF_NOT_FOUND;
    if (a.lc != 16 || !validNewSecret(a.p2, a.data + 8)) return SW_WRONG_DATA;
    if (a.p2 == REF_PIN) logOut();
    uint16_t sw = checkSecret(a.p2, a.data);
    if (sw == SW_OK) sw = storeSecret(a.p2, a.data + 8);
    if (a.p2 == REF_PIN) _pinVerified = (sw == SW_OK);
    return sw;
}

uint16_t PivCard::resetRetryCounter(const Apdu &a) {
    if (a.p1 != 0x00) return SW_WRONG_P1P2;
    if (a.p2 != REF_PIN) return SW_REF_NOT_FOUND;
    if (a.lc != 16 || !validNewSecret(REF_PIN, a.data + 8)) return SW_WRONG_DATA;
    logOut();
    const uint16_t sw = checkSecret(REF_PUK, a.data);
    return sw == SW_OK ? storeSecret(REF_PIN, a.data + 8) : sw;
}

uint16_t PivCard::generalAuthenticate(const Apdu &a, bool pinJustVerified) {
    const uint8_t *p = a.data, *body = nullptr, *val = nullptr;
    const uint8_t *input = nullptr, *peer = nullptr;
    size_t bodyLen = 0, len = 0, inputLen = 0, peerLen = 0;
    uint8_t tag = 0;
    if (a.lc == 0 || !readTlv(p, a.data + a.lc, tag, body, bodyLen) || tag != 0x7C) {
        return SW_WRONG_DATA;
    }
    for (p = body; p < body + bodyLen;) {
        if (!readTlv(p, body + bodyLen, tag, val, len)) return SW_WRONG_DATA;
        if (tag == 0x81) {
            input = val;
            inputLen = len;
        } else if (tag == 0x85) {
            peer = val;
            peerLen = len;
        }
    }

    // An empty challenge for the admin key is how OpenSC asks for random bytes.
    if (a.p2 == REF_ADMIN) {
        if (!input || inputLen != 0) return SW_SECURITY_STATUS;
        uint8_t r[4 + 16] = {0x7C, 0x12, 0x81, 0x10};
        if (!_crypto.random(r + 4, 16)) return SW_INTERNAL;
        respond(r, sizeof(r));
        return SW_OK;
    }

    size_t slot = 0;
    while (slot < slotCount() && kSlots[slot].ref != a.p2) slot++;
    if (slot == slotCount()) return SW_REF_NOT_FOUND;
    const SlotInfo &info = kSlots[slot];
    if (a.p1 != (uint8_t)info.alg) return SW_WRONG_P1P2;
    if (!_pinVerified || (info.pinAlways && !pinJustVerified)) return SW_SECURITY_STATUS;

    const size_t fieldLen = info.alg == Algorithm::P256 ? kPrivLen : kPriv384Len;
    ApprovalRequest request = {info.keyId, info.name, ApprovalRequest::Sign, input, inputLen, false, false, 0, ""};
    switch (info.use) {
        case Use::Sign:
            if (!input || inputLen == 0 || inputLen > fieldLen) return SW_WRONG_DATA;
            break;
        case Use::Ecdh:
            if (!peer || peerLen != 2 * fieldLen + 1) return SW_WRONG_DATA;
            request.action = ApprovalRequest::KeyAgreement;
            request.data = peer;
            request.dataLen = peerLen;
            break;
        case Use::Rsa:
            if (!input || inputLen != kRsaLen) return SW_WRONG_DATA;
            describeRsa(input, request);
            break;
    }
    if (!_approver.approve(request)) return SW_CONDITIONS;

    uint8_t result[kRsaLen], priv[kRsaLen];
    size_t resultLen = 0;
    uint16_t sw = SW_OK;
    if (!privateKey(slot, priv)) {
        sw = SW_INTERNAL;
    } else if (info.use == Use::Sign) {
        if (!_crypto.sign(info.alg, priv, input, inputLen, result, &resultLen)) sw = SW_INTERNAL;
    } else if (info.use == Use::Ecdh) {
        if (!_crypto.ecdh(info.alg, priv, peer, result)) sw = SW_WRONG_DATA;
        resultLen = fieldLen;
    } else {
        if (!_crypto.rsaPrivate(priv, key(slot).pub, input, result)) sw = SW_WRONG_DATA;
        resultLen = kRsaLen;
    }
    secureZero(priv, sizeof(priv));
    if (sw != SW_OK) return sw;

    uint8_t lenBuf[3];
    uint8_t *w = _resp;
    *w++ = 0x7C;
    w += putLength(w, 1 + putLength(lenBuf, resultLen) + resultLen);
    *w++ = 0x82;
    w += putLength(w, resultLen);
    memcpy(w, result, resultLen);
    _respLen = (size_t)(w - _resp) + resultLen;
    _respPos = 0;
    secureZero(result, sizeof(result));
    return SW_OK;
}

// Same rule as YubiKeys: only possible once both the PIN and PUK are blocked.
uint16_t PivCard::factoryReset(const Apdu &a) {
    if (a.p1 || a.p2 || a.lc) return SW_WRONG_P1P2;
    if (_state.pinRetries || _state.pukRetries) return SW_CONDITIONS;
    // An encrypted card must not come back unencrypted.
    if (sealed() && _vault.chip().state() != SecureElement::State::Ready) return SW_INTERNAL;
    logOut();
    _haveExtra = false;
    _ready = _store.wipe(_progress) && provision();
    if (_ready) _haveExtra = loadRest();
    return _ready ? SW_OK : SW_MEMORY_FAILURE;
}

} // namespace hsm
