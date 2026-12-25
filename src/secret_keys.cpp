#include "secret_keys.h"

#include <string.h>

#include "card_util.h"
#include "key_wrap.h"

namespace hsm {
namespace {

constexpr uint8_t kDomain = 0x01; // for KeyVault; PivCard uses its key references

enum : uint8_t { OP_MAC = 1, OP_CHECK = 2, OP_ENCRYPT = 3, OP_DECRYPT = 4 };

uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

bool validLength(uint8_t type, size_t len) {
    if (type == SecretKey::Hmac) return len >= 16 && len <= kMaxSecretLen;
    return type >= SecretKey::AesGcm && type <= SecretKey::AesWrap && (len == 16 || len == 24 || len == 32);
}

// Labels come from the PC, so show only what the font has.
void printable(const SecretKey &key, char out[kMaxLabelLen + 1]) {
    for (size_t i = 0; i < key.labelLen; i++) {
        out[i] = key.label[i] >= 0x20 && key.label[i] < 0x7F ? (char)key.label[i] : '?';
    }
    out[key.labelLen] = '\0';
}

} // namespace

SecretKeys::SecretKeys(Crypto &crypto, Store &store, Approver &approver, KeyVault &vault)
    : _crypto(crypto), _store(store), _approver(approver), _vault(vault), _table(), _seals(), _approved(0),
      _collecting(false), _dataLen(0), _resultPos(0), _resultLen(0), _data() {}

void SecretKeys::begin(const uint8_t guid[16], bool sealed) {
    endSession();
    // A mismatch means a factory reset was interrupted before these were erased.
    if (!_store.loadSecrets(_table, _seals) || memcmp(_table.guid, guid, sizeof(_table.guid)) != 0) {
        secureZero(&_table, sizeof(_table));
        memset(&_seals, 0, sizeof(_seals));
        memcpy(_table.guid, guid, sizeof(_table.guid));
    }
    bool empty = true;
    for (const SecretKey &k : _table.keys) empty = empty && k.serial == 0;
    if (empty) _seals.scheme = sealed ? kSchemeSealed : kSchemePlain;
}

// Everything about a key is authenticated, so its flags cannot be changed in flash.
bool SecretKeys::sealValue(SecretKey &key, Seal &seal) {
    return _vault.encrypt(_table.guid, kDomain, &key, offsetof(SecretKey, value), key.value,
                          sizeof(key.value), seal);
}

bool SecretKeys::getValue(const SecretKey &key, Value &out) {
    memcpy(out.bytes, key.value, sizeof(out.bytes));
    return !sealed() || _vault.decrypt(_table.guid, kDomain, &key, offsetof(SecretKey, value), out.bytes,
                                       sizeof(out.bytes), _seals.keys[&key - _table.keys]);
}

bool SecretKeys::seal(Progress progress) {
    if (sealed()) return true;
    bool empty = true;
    for (size_t i = 0; i < kNumSecrets; i++) {
        SecretKey &k = _table.keys[i];
        if (k.serial == 0) continue;
        empty = false;
        if (!sealValue(k, _seals.keys[i])) { // go back to the plain copies in flash
            _store.loadSecrets(_table, _seals);
            return false;
        }
    }
    _seals.scheme = kSchemeSealed;
    if (empty || _store.saveSecrets(_table, _seals, progress)) return true;
    _store.loadSecrets(_table, _seals); // for another attempt at the next login
    return false;
}

void SecretKeys::endSession() {
    _approved = 0;
    clearData();
}

void SecretKeys::clearData() {
    secureZero(_data, _dataLen > _resultPos + _resultLen ? _dataLen : _resultPos + _resultLen);
    _collecting = false;
    _dataLen = _resultPos = _resultLen = 0;
}

uint16_t SecretKeys::process(uint8_t ins, uint8_t p1, uint8_t p2, const uint8_t *data, size_t len,
                             bool loggedIn, Progress progress, uint8_t *resp, size_t *respLen) {
    if (ins == 0x10) {
        resp[0] = 2;
        resp[1] = kNumSecrets;
        put32(resp + 2, kMaxData);
        *respLen = 6;
        return SW_OK;
    }
    if (ins == 0x19) {
        if (p2 == 0) return SW_WRONG_P1P2;
        if (!_crypto.random(resp, p2)) return SW_INTERNAL;
        *respLen = p2;
        return SW_OK;
    }
    if (ins == 0x1A) {
        memcpy(resp, _table.guid, 8);
        *respLen = 8;
        return SW_OK;
    }
    if (ins < 0x11 || ins > 0x1C) return SW_INS_UNSUPPORTED;
    if (!loggedIn) return SW_SECURITY_STATUS;
    switch (ins) {
        case 0x11: return getKey(p1, resp, respLen);
        case 0x12: return create(data, len, Generate, progress, resp, respLen);
        case 0x13: return create(data, len, Import, progress, resp, respLen);
        case 0x14: return remove(data, len, progress);
        case 0x15:
            clearData();
            _collecting = true;
            return SW_OK;
        case 0x16:
            if (!_collecting) return SW_CONDITIONS;
            if (len > kMaxData - _dataLen) {
                clearData();
                return SW_WRONG_LENGTH;
            }
            if (len) memcpy(_data + _dataLen, data, len);
            _dataLen += len;
            return SW_OK;
        case 0x17: {
            if (!_collecting) return SW_CONDITIONS;
            _collecting = false;
            const uint16_t sw = compute(p1, p2, data, len, resp, respLen);
            if (_resultLen == 0) clearData();
            return sw;
        }
        case 0x1B: return wrap(data, len, resp, respLen);
        case 0x1C: return create(data, len, Unwrap, progress, resp, respLen);
        default: return read((size_t)p1 << 8 | p2, resp, respLen);
    }
}

SecretKey *SecretKeys::find(const uint8_t *serial) {
    const uint32_t s = get32(serial);
    for (SecretKey &k : _table.keys) {
        if (s != 0 && k.serial == s) return &k;
    }
    return nullptr;
}

bool SecretKeys::approve(const SecretKey &key, ApprovalRequest::Action action, const uint8_t *data,
                         size_t len, const SecretKey *other) {
    const size_t slot = (size_t)(&key - _table.keys);
    const bool alwaysAsk = action == ApprovalRequest::DeleteKey || action == ApprovalRequest::ExportKey;
    const bool wholeSession = (key.flags & SecretKey::TouchOncePerSession) && !alwaysAsk;
    if (wholeSession && (_approved >> slot & 1)) return true;

    char label[kMaxLabelLen + 1], otherLabel[kMaxLabelLen + 1] = "";
    printable(key, label);
    uint8_t digest[32];
    ApprovalRequest request = {(uint8_t)(slot + 1), label, action, digest, 0, true, wholeSession, 0, otherLabel};
    if (other) {
        printable(*other, otherLabel);
        request.otherKeyId = (uint8_t)(other - _table.keys + 1);
    }
    if (!alwaysAsk) {
        if (!_crypto.sha256(data, len, digest)) return false;
        request.dataLen = sizeof(digest);
    }
    if (!_approver.approve(request)) return false;
    if (wholeSession) _approved |= 1u << slot;
    return true;
}

uint16_t SecretKeys::getKey(uint8_t slot, uint8_t *resp, size_t *respLen) {
    if (slot >= kNumSecrets) return SW_WRONG_P1P2;
    const SecretKey &k = _table.keys[slot];
    if (k.serial == 0) return SW_REF_NOT_FOUND;
    uint8_t *w = resp;
    put32(w, k.serial);
    w += 4;
    *w++ = k.type;
    *w++ = k.valueLen;
    *w++ = k.flags;
    *w++ = k.idLen;
    memcpy(w, k.id, k.idLen);
    w += k.idLen;
    *w++ = k.labelLen;
    memcpy(w, k.label, k.labelLen);
    *respLen = (size_t)(w + k.labelLen - resp);
    return SW_OK;
}

uint16_t SecretKeys::create(const uint8_t *data, size_t len, Source source, Progress progress,
                            uint8_t *resp, size_t *respLen) {
    const SecretKey *wrapping = nullptr;
    if (source == Unwrap) {
        if (len < 4) return SW_WRONG_DATA;
        wrapping = find(data);
        if (!wrapping) return SW_REF_NOT_FOUND;
        if (wrapping->type != SecretKey::AesWrap) return SW_WRONG_DATA;
        data += 4;
        len -= 4;
    }
    SecretKey k = {};
    if (len < 5) return SW_WRONG_DATA;
    k.type = data[0];
    k.valueLen = data[1];
    k.flags = data[2];
    k.idLen = data[3];
    if (!validLength(k.type, k.valueLen) || (k.flags & ~(SecretKey::TouchOncePerSession | SecretKey::Exportable)) ||
        ((source == Unwrap || (k.flags & SecretKey::Exportable)) && k.valueLen % 8 != 0) ||
        k.idLen > kMaxIdLen || len < 5u + k.idLen) {
        return SW_WRONG_DATA;
    }
    memcpy(k.id, data + 4, k.idLen);
    k.labelLen = data[4 + k.idLen];
    const size_t head = 5u + k.idLen + k.labelLen;
    const size_t valueLen = source == Generate ? 0 : source == Import ? k.valueLen : k.valueLen + kWrapOverhead;
    if (k.labelLen > kMaxLabelLen || len != head + valueLen) return SW_WRONG_DATA;
    memcpy(k.label, data + 5 + k.idLen, k.labelLen);

    size_t slot = 0;
    while (slot < kNumSecrets && _table.keys[slot].serial != 0) slot++;
    if (slot == kNumSecrets) return SW_NO_SPACE;

    if (source != Generate) k.flags |= SecretKey::Imported;
    if (source == Import) {
        memcpy(k.value, data + head, k.valueLen);
    } else if (source == Unwrap) {
        if (!approve(*wrapping, ApprovalRequest::UnwrapKey, data + head, valueLen)) return SW_CONDITIONS;
        Value kek;
        if (!getValue(*wrapping, kek)) return SW_INTERNAL;
        if (!unwrapKey(_crypto, kek.bytes, wrapping->valueLen, data + head, k.valueLen, k.value)) {
            return SW_VERIFICATION_FAILED;
        }
    } else if (!_crypto.random(k.value, k.valueLen)) {
        return SW_INTERNAL;
    }
    // Serials start at random, so that one from before a factory reset does not
    // name a new key.
    uint8_t r[4];
    if (_table.lastSerial == 0) {
        if (!_crypto.random(r, sizeof(r))) return SW_INTERNAL;
        _table.lastSerial = get32(r) >> 1;
    }
    k.serial = ++_table.lastSerial;
    Seal seal = {};
    if (sealed() && !sealValue(k, seal)) {
        secureZero(&k, sizeof(k));
        return SW_INTERNAL;
    }
    _table.keys[slot] = k;
    _seals.keys[slot] = seal;
    _approved &= ~(1u << slot);
    const bool saved = _store.saveSecrets(_table, _seals, progress);
    if (!saved) secureZero(&_table.keys[slot], sizeof(k));
    put32(resp, k.serial);
    secureZero(&k, sizeof(k));
    if (!saved) return SW_MEMORY_FAILURE;
    *respLen = 4;
    return SW_OK;
}

uint16_t SecretKeys::remove(const uint8_t *data, size_t len, Progress progress) {
    if (len != 4) return SW_WRONG_DATA;
    SecretKey *k = find(data);
    if (!k) return SW_REF_NOT_FOUND;
    if (!approve(*k, ApprovalRequest::DeleteKey, nullptr, 0)) return SW_CONDITIONS;
    SecretKey old = *k;
    secureZero(k, sizeof(*k));
    Seal &seal = _seals.keys[k - _table.keys];
    const Seal oldSeal = seal;
    secureZero(&seal, sizeof(seal));
    const bool saved = _store.saveSecrets(_table, _seals, progress);
    if (!saved) *k = old, seal = oldSeal;
    secureZero(&old, sizeof(old));
    return saved ? SW_OK : SW_MEMORY_FAILURE;
}

uint16_t SecretKeys::wrap(const uint8_t *data, size_t len, uint8_t *resp, size_t *respLen) {
    if (len != 8) return SW_WRONG_DATA;
    const SecretKey *wrapping = find(data), *k = find(data + 4);
    if (!wrapping || !k) return SW_REF_NOT_FOUND;
    if (wrapping->type != SecretKey::AesWrap || !(k->flags & SecretKey::Exportable)) return SW_WRONG_DATA;
    if (!approve(*k, ApprovalRequest::ExportKey, nullptr, 0, wrapping)) return SW_CONDITIONS;
    Value kek, value;
    if (!getValue(*wrapping, kek) || !getValue(*k, value) ||
        !wrapKey(_crypto, kek.bytes, wrapping->valueLen, value.bytes, k->valueLen, resp)) {
        return SW_INTERNAL;
    }
    *respLen = k->valueLen + kWrapOverhead;
    return SW_OK;
}

uint16_t SecretKeys::mac(const SecretKey &key, bool check, uint8_t algorithm, const uint8_t *expected,
                         size_t expectedLen, uint8_t *resp, size_t *respLen) {
    const bool cmac = key.type == SecretKey::AesCmac;
    if (!cmac && key.type != SecretKey::Hmac) return SW_WRONG_DATA;
    if (algorithm > (cmac ? 0 : 2)) return SW_WRONG_P1P2;
    const Crypto::Hash hash = (Crypto::Hash)algorithm;
    const size_t macLen = cmac ? 16 : Crypto::hashLen(hash);
    if (expectedLen != (check ? macLen : 0)) return SW_WRONG_DATA;
    if (!approve(key, ApprovalRequest::Mac, _data, _dataLen)) return SW_CONDITIONS;
    uint8_t result[64];
    Value value;
    if (!getValue(key, value) ||
        !(cmac ? _crypto.cmac(value.bytes, key.valueLen, _data, _dataLen, result)
               : _crypto.hmac(hash, value.bytes, key.valueLen, _data, _dataLen, result))) {
        return SW_INTERNAL;
    }
    uint16_t sw = SW_OK;
    if (!check) {
        memcpy(resp, result, macLen);
        *respLen = macLen;
    } else if (!equalConstantTime(result, expected, macLen)) {
        sw = SW_VERIFICATION_FAILED;
    }
    secureZero(result, sizeof(result));
    return sw;
}

uint16_t SecretKeys::compute(uint8_t op, uint8_t algorithm, const uint8_t *data, size_t len,
                             uint8_t *resp, size_t *respLen) {
    if (len < 4) return SW_WRONG_DATA;
    const SecretKey *k = find(data);
    if (!k) return SW_REF_NOT_FOUND;
    const uint8_t *param = data + 4;
    len -= 4;

    if (op == OP_MAC || op == OP_CHECK) return mac(*k, op == OP_CHECK, algorithm, param, len, resp, respLen);
    if ((op != OP_ENCRYPT && op != OP_DECRYPT) || algorithm != 0) return SW_WRONG_P1P2;
    if (k->type != SecretKey::AesGcm || len != 6) return SW_WRONG_DATA;
    const size_t ivLen = param[0], aadLen = get32(param + 1), tagLen = param[5];
    const size_t fixed = ivLen + (op == OP_DECRYPT ? tagLen : 0);
    if (ivLen < 12 || ivLen > 64 || tagLen < 12 || tagLen > 16 || fixed > _dataLen ||
        aadLen > _dataLen - fixed) {
        return SW_WRONG_DATA;
    }
    uint8_t *text = _data + ivLen + aadLen;
    const size_t inputLen = _dataLen - ivLen - aadLen;
    if (!approve(*k, op == OP_ENCRYPT ? ApprovalRequest::Encrypt : ApprovalRequest::Decrypt, text, inputLen)) {
        return SW_CONDITIONS;
    }
    Value value;
    if (!getValue(*k, value)) return SW_INTERNAL;
    if (op == OP_ENCRYPT) {
        if (!_crypto.gcmEncrypt(value.bytes, k->valueLen, _data, ivLen, _data + ivLen, aadLen, text,
                                inputLen, text + inputLen, tagLen)) {
            return SW_INTERNAL;
        }
        _resultLen = inputLen + tagLen;
    } else {
        const size_t n = inputLen - tagLen;
        if (!_crypto.gcmDecrypt(value.bytes, k->valueLen, _data, ivLen, _data + ivLen, aadLen, text, n,
                                text + n, tagLen)) {
            return SW_VERIFICATION_FAILED; // nothing of the plaintext is released
        }
        _resultLen = n;
    }
    _resultPos = ivLen + aadLen;
    put32(resp, (uint32_t)_resultLen);
    *respLen = 4;
    return SW_OK;
}

uint16_t SecretKeys::read(size_t block, uint8_t *resp, size_t *respLen) {
    const size_t pos = block * kMaxResponse;
    if (pos >= _resultLen) return SW_WRONG_P1P2;
    const size_t left = _resultLen - pos;
    *respLen = left < kMaxResponse ? left : kMaxResponse;
    memcpy(resp, _data + _resultPos + pos, *respLen);
    if (left <= kMaxResponse) clearData(); // that was the last block
    return SW_OK;
}

} // namespace hsm
