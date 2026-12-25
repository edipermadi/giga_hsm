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

PivCard::PivCard(Crypto &crypto, Store &store, Approver &approver)
    : _crypto(crypto), _store(store), _approver(approver),
      _secrets(crypto, store, approver), _progress(nullptr), _state(), _extra(),
      _haveExtra(false), _ready(false), _pinVerified(false), _pinFresh(false),
      _secretsPin(false), _chainLen(0), _respLen(0), _respPos(0) {}

bool PivCard::begin() {
    reset();
    _ready = false;
    if (!_store.load(_state) && !provision()) return false;
    // A mismatch means a factory reset was interrupted before these were replaced.
    _haveExtra = (_store.loadExtra(_extra) &&
                  memcmp(_extra.guid, _state.guid, sizeof(_state.guid)) == 0) ||
                 provisionExtra();
    _secrets.begin(_state.guid);
    _ready = true; // the original keys work even if the extra ones could not be made
    return true;
}

void PivCard::reset() {
    logOut();
    _chainLen = 0;
    _respLen = _respPos = 0;
}

void PivCard::logOut() {
    _pinVerified = _pinFresh = _secretsPin = false;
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
    return _store.save(_state);
}

bool PivCard::provisionExtra() {
    memset(&_extra, 0, sizeof(_extra));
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
    return rsa.certLen != 0 && _store.saveExtra(_extra);
}

size_t PivCard::slotCount() const { return _haveExtra ? kNumSlots : kNumKeys; }

PivCard::Key PivCard::key(size_t slot) const {
    if (slot < kNumKeys) {
        const KeySlot &k = _state.keys[slot];
        return {k.priv, k.pub, k.cert, k.certLen};
    }
    if (kSlots[slot].alg == Algorithm::Rsa2048) {
        const RsaSlot &k = _extra.rsa;
        return {k.primes, k.modulus, k.cert, k.certLen};
    }
    const P384Slot &k = kSlots[slot].use == Use::Sign ? _extra.sign384 : _extra.ecdh384;
    return {k.priv, k.pub, k.cert, k.certLen};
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

// The attempt is recorded in flash before the comparison, so cutting the power
// after a wrong guess does not give the attempt back. A failed PIN check ends
// every login.
uint16_t PivCard::checkSecret(uint8_t which, const uint8_t secret[8]) {
    uint8_t &retries = which == REF_PIN ? _state.pinRetries : _state.pukRetries;
    const uint8_t *expected = which == REF_PIN ? _state.pinHash : _state.pukHash;
    uint16_t sw = SW_OK;
    uint8_t actual[32];
    if (retries == 0) {
        sw = SW_BLOCKED;
    } else {
        retries--;
        if (!_store.save(_state)) {
            sw = SW_MEMORY_FAILURE;
        } else if (!hashSecret(which, secret, actual)) {
            sw = SW_INTERNAL;
        } else if (!equalConstantTime(actual, expected, sizeof(actual))) {
            sw = retries ? (0x63C0 | retries) : (uint16_t)SW_BLOCKED;
        } else {
            retries = kMaxRetries;
            if (!_store.save(_state)) sw = SW_MEMORY_FAILURE;
        }
    }
    if (sw != SW_OK && which == REF_PIN) logOut();
    return sw;
}

uint16_t PivCard::storeSecret(uint8_t which, const uint8_t secret[8]) {
    if (!hashSecret(which, secret, which == REF_PIN ? _state.pinHash : _state.pukHash)) {
        return SW_INTERNAL;
    }
    (which == REF_PIN ? _state.pinRetries : _state.pukRetries) = kMaxRetries;
    return _store.save(_state) ? SW_OK : SW_MEMORY_FAILURE;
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

    uint8_t result[kRsaLen];
    size_t resultLen = 0;
    const Key k = key(slot);
    switch (info.use) {
        case Use::Sign:
            if (!_crypto.sign(info.alg, k.priv, input, inputLen, result, &resultLen)) return SW_INTERNAL;
            break;
        case Use::Ecdh:
            if (!_crypto.ecdh(info.alg, k.priv, peer, result)) return SW_WRONG_DATA;
            resultLen = fieldLen;
            break;
        case Use::Rsa:
            if (!_crypto.rsaPrivate(k.priv, k.pub, input, result)) return SW_WRONG_DATA;
            resultLen = kRsaLen;
            break;
    }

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
    logOut();
    _haveExtra = false;
    _ready = _store.wipe(_progress) && provision();
    if (_ready) {
        _haveExtra = provisionExtra();
        _secrets.begin(_state.guid);
    }
    return _ready ? SW_OK : SW_MEMORY_FAILURE;
}

} // namespace hsm
