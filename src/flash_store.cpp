#include "flash_store.h"

#include <string.h>

#include <initializer_list>

#include "card_util.h"

namespace hsm {
using namespace flash_layout;
namespace {

constexpr uint32_t kMagic = 0x4D534847;       // "GHSM"
constexpr uint32_t kExtraMagic = 0x58534847;  // "GHSX"
constexpr uint32_t kSecretMagic = 0x53534847; // "GHSS"

uint32_t crc32(const void *data, size_t len, uint32_t crc = 0) {
    const uint8_t *p = (const uint8_t *)data;
    crc = ~crc;
    while (len--) {
        crc ^= *p++;
        for (int b = 0; b < 8; b++) crc = (crc >> 1) ^ (0xEDB88320 & (0u - (crc & 1)));
    }
    return ~crc;
}

} // namespace

// Boards in use have version 1 records of exactly these sizes.
static_assert(sizeof(CardState) == 1936 && sizeof(ExtraKeys) == 2946 && sizeof(SecretTable) == 2004,
              "the layout of stored keys must not change");

uint32_t FlashStore::checksum(const Header &h, size_t len) {
    return crc32(&h + 1, len, crc32(&h.sequence, sizeof(h.sequence)));
}

bool FlashStore::valid(const Header &h, uint32_t magic, uint32_t version, size_t len) {
    return h.magic == magic && h.version == version && h.crc == checksum(h, len);
}

bool FlashStore::blank(uint32_t address, uint32_t len) {
    bool ok = true;
    for (uint32_t pos = 0; ok && pos < len; pos += Flash::kUnit) {
        ok = _flash.read(_check, address + pos, Flash::kUnit);
        for (size_t i = 0; ok && i < Flash::kUnit; i++) ok = _check[i] == 0xFF;
    }
    secureZero(_check, sizeof(_check));
    return ok;
}

// ---- Original keys, PIN and counters

bool FlashStore::readSlot(uint32_t sector, uint32_t slot) {
    return _flash.read(_raw, slotAddress(sector, slot), slotSize(_version)) &&
           valid(_record.h, kMagic, _version, stateLen(_version)) &&
           (_version == 1 || _record.seals.scheme == kSchemeSealed);
}

bool FlashStore::writeSlot(uint32_t sector, uint32_t slot) {
    const uint32_t address = slotAddress(sector, slot), len = slotSize(_version);
    return _flash.program(_raw, address, len) && _flash.read(_check, address, len) &&
           memcmp(_check, _raw, len) == 0;
}

bool FlashStore::load(CardState &state, CardSeals &seals) {
    bool found = false;
    uint32_t bestVersion = 1, bestSector = 1, bestSlot = 0, best = 0;
    for (_version = 1; _version <= 2; _version++) {
        for (uint32_t sector = 0; sector < 2; sector++) {
            for (uint32_t slot = 0; slot < kSectorSize / slotSize(_version); slot++) {
                if (!readSlot(sector, slot) || (found && _record.h.sequence <= best)) continue;
                found = true;
                best = _record.h.sequence;
                bestVersion = _version;
                bestSector = sector;
                bestSlot = slot;
            }
        }
    }
    _version = bestVersion;
    _sector = bestSector;
    _sequence = best;
    _nextSlot = found ? bestSlot + 1 : kSectorSize;
    found = found && readSlot(_sector, bestSlot);
    if (found && _version == 2) {
        // Finish a move to encrypted storage or a PIN change that was interrupted:
        // the other sector may only stay if it is of the same generation.
        _generation = _record.seals.generation;
        const uint32_t other = 1 - _sector;
        if ((!readSlot(other, 0) || _record.seals.generation != _generation) &&
            !blank(slotAddress(other, 0), kSectorSize)) {
            _flash.erase(slotAddress(other, 0));
        }
        found = readSlot(_sector, bestSlot);
    }
    if (found) {
        state = _record.state;
        memset(&seals, 0, sizeof(seals));
        if (_version == 2) seals = _record.seals;
    }
    secureZero(_raw, sizeof(_raw));
    return found;
}

bool FlashStore::save(const CardState &state, const CardSeals &seals) {
    const uint32_t oldVersion = _version;
    _version = seals.scheme == kSchemeSealed ? 2 : 1;
    // Nothing older may stay: it is unencrypted, or opens with a previous PIN or PUK.
    const bool replaceAll = _version == 2 && (oldVersion == 1 || seals.generation != _generation);
    if (_version != oldVersion || replaceAll) _nextSlot = kSectorSize;
    memset(_raw, 0, sizeof(_raw));
    _record.h.magic = kMagic;
    _record.h.version = _version;
    _record.h.sequence = ++_sequence;
    _record.state = state;
    if (_version == 2) _record.seals = seals;
    _record.h.crc = checksum(_record.h, stateLen(_version));

    bool ok = false;
    while (!ok && _nextSlot < kSectorSize / slotSize(_version)) {
        const uint32_t slot = _nextSlot++;
        ok = blank(slotAddress(_sector, slot), slotSize(_version)) && writeSlot(_sector, slot);
    }
    if (!ok) { // sector full: continue in the other one, keeping this one as backup
        const uint32_t old = _sector, other = 1 - old;
        if (_flash.erase(slotAddress(other, 0)) && writeSlot(other, 0)) {
            _sector = other;
            _nextSlot = 1;
            ok = true;
            _generation = seals.generation;
            // If this fails, the next start tries again.
            if (replaceAll) _flash.erase(slotAddress(old, 0));
        }
    }
    if (!ok) {
        _version = oldVersion;
        _nextSlot = kSectorSize; // the other sector may be half written
    }
    secureZero(_raw, sizeof(_raw));
    secureZero(_check, sizeof(_check));
    return ok;
}

bool FlashStore::wipe(Progress progress) {
    _version = 1;
    _sector = 1;
    _nextSlot = kSectorSize;
    for (uint32_t address = kSecretBase; address < kEnd; address += kSectorSize) {
        if (progress) progress();
        if (!_flash.erase(address)) return false;
    }
    return true;
}

// ---- P-384 and RSA keys

// Version 1 has a checksum without the (always zero) sequence number.
bool FlashStore::readExtra(uint32_t address) {
    return (_flash.read(_extraRaw, address, extraSize(1)) && _extra.h.magic == kExtraMagic &&
            _extra.h.version == 1 && _extra.h.crc == crc32(&_extra.keys, sizeof(_extra.keys))) ||
           (_flash.read(_extraRaw, address, extraSize(2)) && valid(_extra.h, kExtraMagic, 2, extraLen(2)));
}

// Writes the contents of _extra, which stay there.
bool FlashStore::writeExtra(uint32_t address, uint32_t version) {
    const uint32_t len = extraSize(version);
    bool ok = (blank(address, len) || _flash.erase(address)) && _flash.program(_extraRaw, address, len);
    for (uint32_t pos = 0; ok && pos < len; pos += Flash::kUnit) {
        ok = _flash.read(_check, address + pos, Flash::kUnit) && memcmp(_check, _extraRaw + pos, Flash::kUnit) == 0;
    }
    secureZero(_check, sizeof(_check));
    return ok;
}

bool FlashStore::loadExtra(ExtraKeys &keys, ExtraSeals &seals) {
    bool ok = readExtra(kExtraBase);
    if (!ok) { // saveExtra() was interrupted after it had erased the old copy
        for (uint32_t sector = 0; !ok && sector < 2; sector++) {
            ok = readExtra(secretAddress(sector));
            if (ok && writeExtra(kExtraBase, _extra.h.version)) clearSecrets(sector);
        }
    }
    if (ok) {
        keys = _extra.keys;
        memset(&seals, 0, sizeof(seals));
        if (_extra.h.version == 2) seals = _extra.seals;
    }
    secureZero(_extraRaw, sizeof(_extraRaw));
    return ok;
}

// These have only one sector. When it is in use, a second copy waits in the free
// sector of the AES and HMAC keys while it is erased and written.
bool FlashStore::saveExtra(const ExtraKeys &keys, const ExtraSeals &seals) {
    const uint32_t version = seals.scheme == kSchemeSealed ? 2 : 1;
    constexpr uint32_t kNone = 2;
    uint32_t spare = kNone;
    if (readExtra(kExtraBase)) {
        for (uint32_t sector : {1 - _secretSector, _secretSector}) {
            if (spare == kNone && !readSecrets(sector)) spare = sector;
        }
        secureZero(_secretRaw, sizeof(_secretRaw));
        if (spare == kNone) return false; // cannot happen after loadSecrets()
    }
    memset(_extraRaw, 0, sizeof(_extraRaw));
    _extra.h.magic = kExtraMagic;
    _extra.h.version = version;
    _extra.keys = keys;
    if (version == 2) _extra.seals = seals;
    _extra.h.crc = version == 2 ? checksum(_extra.h, extraLen(2))
                                : crc32(&_extra.keys, sizeof(_extra.keys));
    bool ok = spare == kNone || writeExtra(secretAddress(spare), version);
    ok = ok && writeExtra(kExtraBase, version);
    secureZero(_extraRaw, sizeof(_extraRaw));
    if (ok && spare != kNone) clearSecrets(spare); // if this fails, it is done before the next use
    return ok;
}

// ---- AES and HMAC keys

bool FlashStore::readSecrets(uint32_t sector) {
    for (uint32_t version = 1; version <= 2; version++) {
        if (_flash.read(_secretRaw, secretAddress(sector), secretSize(version)) &&
            valid(_secret.h, kSecretMagic, version, secretLen(version))) {
            return true;
        }
    }
    return false;
}

// Erases a sector unless the part that is ever used is blank already.
bool FlashStore::clearSecrets(uint32_t sector) {
    return blank(secretAddress(sector), kSecretUsed) || _flash.erase(secretAddress(sector));
}

bool FlashStore::loadSecrets(SecretTable &keys, SecretSeals &seals) {
    bool found = false;
    for (uint32_t sector = 0; sector < 2; sector++) {
        if (!readSecrets(sector) || (found && _secret.h.sequence <= _secretSequence)) continue;
        found = true;
        _secretSector = sector;
        _secretSequence = _secret.h.sequence;
        keys = _secret.keys;
        memset(&seals, 0, sizeof(seals));
        if (_secret.h.version == 2) seals = _secret.seals;
    }
    secureZero(_secretRaw, sizeof(_secretRaw));
    // Finish a save that was interrupted before it had erased the old copy.
    if (found) clearSecrets(1 - _secretSector);
    return found;
}

bool FlashStore::saveSecrets(const SecretTable &keys, const SecretSeals &seals, Progress progress) {
    const uint32_t old = _secretSector, target = 1 - old, version = seals.scheme == kSchemeSealed ? 2 : 1;
    if (progress) progress();
    if (!clearSecrets(target)) return false;
    if (progress) progress();
    memset(_secretRaw, 0, sizeof(_secretRaw));
    _secret.h.magic = kSecretMagic;
    _secret.h.version = version;
    _secret.h.sequence = _secretSequence + 1;
    _secret.keys = keys;
    if (version == 2) _secret.seals = seals;
    _secret.h.crc = checksum(_secret.h, secretLen(version));
    const uint32_t crc = _secret.h.crc;
    const bool ok = _flash.program(_secretRaw, secretAddress(target), secretSize(version)) &&
                    readSecrets(target) && _secret.h.crc == crc;
    secureZero(_secretRaw, sizeof(_secretRaw));
    if (!ok) {
        clearSecrets(target); // it must not win over the old copy later
        return false;
    }
    _secretSector = target;
    _secretSequence++;
    if (progress) progress();
    clearSecrets(old); // if this fails, the next start tries again
    return true;
}

} // namespace hsm
