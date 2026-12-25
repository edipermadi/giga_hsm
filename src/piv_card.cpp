#include "piv_card.h"

#include <stdio.h>
#include <string.h>

#include "der_cert.h"

namespace hsm {
namespace {

enum : uint16_t {
    SW_OK = 0x9000,
    SW_WRONG_LENGTH = 0x6700,
    SW_CHAINING_UNSUPPORTED = 0x6884,
    SW_SECURITY_STATUS = 0x6982,
    SW_BLOCKED = 0x6983,
    SW_CONDITIONS = 0x6985,
    SW_WRONG_DATA = 0x6A80,
    SW_NOT_FOUND = 0x6A82,
    SW_WRONG_P1P2 = 0x6A86,
    SW_REF_NOT_FOUND = 0x6A88,
    SW_INS_UNSUPPORTED = 0x6D00,
    SW_CLA_UNSUPPORTED = 0x6E00,
    SW_MEMORY_FAILURE = 0x6581,
    SW_INTERNAL = 0x6F00,
};

enum : uint8_t { REF_PIN = 0x80, REF_PUK = 0x81, REF_ADMIN = 0x9B, ALG_P256 = 0x11 };

const uint8_t kPivAid[] = {0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00};
const uint8_t kDefaultPin[8] = {'1', '2', '3', '4', '5', '6', 0xFF, 0xFF};
const uint8_t kDefaultPuk[8] = {'1', '2', '3', '4', '5', '6', '7', '8'};

struct SlotInfo {
    uint8_t ref;
    const char *name;
    uint8_t certTag; // last byte of the 5FC1xx object tag
    bool canSign;
    bool pinAlways;
    KeyUsage usage;
};
const SlotInfo kSlots[kNumKeys] = {
    {0x9A, "Authentication", 0x05, true, false, {7, 0x80}},  // authentication: digitalSignature
    {0x9C, "Digital signature", 0x0A, true, true, {6, 0xC0}},   // signature: + nonRepudiation
    {0x9D, "Key management", 0x0B, false, false, {3, 0x08}}, // key management: keyAgreement
};

void secureZero(void *p, size_t n) {
    volatile uint8_t *v = static_cast<volatile uint8_t *>(p);
    while (n--) *v++ = 0;
}

bool equalConstantTime(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= a[i] ^ b[i];
    return diff == 0;
}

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
    } else if (len >= 0x80) {
        return false; // nothing longer fits in a short APDU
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

} // namespace

PivCard::PivCard(Crypto &crypto, Store &store, Approver &approver)
    : _crypto(crypto), _store(store), _approver(approver), _state(), _ready(false), _pinVerified(false),
      _pinFresh(false), _respLen(0), _respPos(0) {}

bool PivCard::begin() {
    reset();
    _ready = _store.load(_state) || provision();
    return _ready;
}

void PivCard::reset() {
    _pinVerified = false;
    _pinFresh = false;
    _respLen = _respPos = 0;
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
        if (!_crypto.generateKey(k.priv, k.pub)) return false;
        k.certLen = (uint16_t)buildSelfSignedCert(_crypto, k.priv, k.pub, tokenName, kSlots[i].usage,
                                                  k.cert, sizeof(k.cert));
        if (k.certLen == 0) return false;
    }
    if (!hashSecret(REF_PIN, kDefaultPin, _state.pinHash) ||
        !hashSecret(REF_PUK, kDefaultPuk, _state.pukHash)) {
        return false;
    }
    _state.pinRetries = _state.pukRetries = kMaxRetries;
    return _store.save(_state);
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
    } else if (a.cla == 0x10) {
        _pinFresh = false;
        sw = SW_CHAINING_UNSUPPORTED;
    } else if (a.cla != 0x00) {
        _pinFresh = false;
        sw = SW_CLA_UNSUPPORTED;
    } else if (isGetResponse) {
        sw = _respPos < _respLen ? SW_OK : SW_CONDITIONS;
    } else {
        sw = dispatch(a);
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
        case 0x20: return verify(a);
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

    for (size_t i = 0; i < kNumKeys; i++) {
        if (tagBytes[2] != kSlots[i].certTag) continue;
        const KeySlot &k = _state.keys[i];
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
// after a wrong guess does not give the attempt back.
uint16_t PivCard::checkSecret(uint8_t which, const uint8_t secret[8]) {
    uint8_t &retries = which == REF_PIN ? _state.pinRetries : _state.pukRetries;
    const uint8_t *expected = which == REF_PIN ? _state.pinHash : _state.pukHash;
    if (which == REF_PIN) _pinVerified = false;
    if (retries == 0) return SW_BLOCKED;

    retries--;
    if (!_store.save(_state)) return SW_MEMORY_FAILURE;

    uint8_t actual[32];
    if (!hashSecret(which, secret, actual)) return SW_INTERNAL;
    if (!equalConstantTime(actual, expected, sizeof(actual))) {
        return retries ? (0x63C0 | retries) : (uint16_t)SW_BLOCKED;
    }

    retries = kMaxRetries;
    return _store.save(_state) ? SW_OK : SW_MEMORY_FAILURE;
}

uint16_t PivCard::storeSecret(uint8_t which, const uint8_t secret[8]) {
    if (!hashSecret(which, secret, which == REF_PIN ? _state.pinHash : _state.pukHash)) {
        return SW_INTERNAL;
    }
    (which == REF_PIN ? _state.pinRetries : _state.pukRetries) = kMaxRetries;
    return _store.save(_state) ? SW_OK : SW_MEMORY_FAILURE;
}

uint16_t PivCard::verify(const Apdu &a) {
    if (a.p2 != REF_PIN) return SW_REF_NOT_FOUND;
    if (a.p1 == 0xFF) { // log out
        if (a.lc) return SW_WRONG_DATA;
        _pinVerified = false;
        return SW_OK;
    }
    if (a.p1 != 0x00) return SW_WRONG_P1P2;
    if (a.lc == 0) { // status query
        if (_pinVerified) return SW_OK;
        return _state.pinRetries ? (0x63C0 | _state.pinRetries) : (uint16_t)SW_BLOCKED;
    }
    if (a.lc != 8) return SW_WRONG_DATA;
    const uint16_t sw = checkSecret(REF_PIN, a.data);
    _pinVerified = _pinFresh = (sw == SW_OK);
    return sw;
}

uint16_t PivCard::changeReference(const Apdu &a) {
    if (a.p1 != 0x00) return SW_WRONG_P1P2;
    if (a.p2 != REF_PIN && a.p2 != REF_PUK) return SW_REF_NOT_FOUND;
    if (a.lc != 16 || !validNewSecret(a.p2, a.data + 8)) return SW_WRONG_DATA;
    uint16_t sw = checkSecret(a.p2, a.data);
    if (sw == SW_OK) sw = storeSecret(a.p2, a.data + 8);
    if (a.p2 == REF_PIN) _pinVerified = (sw == SW_OK);
    return sw;
}

uint16_t PivCard::resetRetryCounter(const Apdu &a) {
    if (a.p1 != 0x00) return SW_WRONG_P1P2;
    if (a.p2 != REF_PIN) return SW_REF_NOT_FOUND;
    if (a.lc != 16 || !validNewSecret(REF_PIN, a.data + 8)) return SW_WRONG_DATA;
    _pinVerified = false;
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
    while (slot < kNumKeys && kSlots[slot].ref != a.p2) slot++;
    if (slot == kNumKeys) return SW_REF_NOT_FOUND;
    if (a.p1 != ALG_P256) return SW_WRONG_P1P2;
    if (!_pinVerified || (kSlots[slot].pinAlways && !pinJustVerified)) return SW_SECURITY_STATUS;

    uint8_t result[kMaxSigLen];
    size_t resultLen = 0;
    const uint8_t *priv = _state.keys[slot].priv;
    const bool sign = kSlots[slot].canSign;
    if (sign ? (!input || inputLen == 0 || inputLen > 32) : (!peer || peerLen != kPubLen)) {
        return SW_WRONG_DATA;
    }
    const ApprovalRequest request = {(uint8_t)(slot + 1), kSlots[slot].name, !sign,
                                     sign ? input : peer, sign ? inputLen : peerLen};
    if (!_approver.approve(request)) return SW_CONDITIONS;

    if (sign) {
        if (!_crypto.sign(priv, input, inputLen, result, &resultLen)) return SW_INTERNAL;
    } else {
        if (!_crypto.ecdh(priv, peer, result)) return SW_WRONG_DATA;
        resultLen = 32;
    }

    uint8_t r[4 + kMaxSigLen] = {0x7C, (uint8_t)(resultLen + 2), 0x82, (uint8_t)resultLen};
    memcpy(r + 4, result, resultLen);
    respond(r, 4 + resultLen);
    secureZero(result, sizeof(result));
    secureZero(r, sizeof(r));
    return SW_OK;
}

// Same rule as YubiKeys: only possible once both the PIN and PUK are blocked.
uint16_t PivCard::factoryReset(const Apdu &a) {
    if (a.p1 || a.p2 || a.lc) return SW_WRONG_P1P2;
    if (_state.pinRetries || _state.pukRetries) return SW_CONDITIONS;
    _pinVerified = false;
    _ready = _store.wipe() && provision();
    return _ready ? SW_OK : SW_MEMORY_FAILURE;
}

} // namespace hsm
