#ifdef ARDUINO
#include "flash_store.h"

namespace {

constexpr uint32_t kMagic = 0x4D534847; // "GHSM"
constexpr uint32_t kVersion = 1;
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

// A write cut short by power loss can leave a flash word with an uncorrectable
// ECC error, and reading that raises a bus fault. Copies flash with precise bus
// faults ignored, and reports whether one happened.
bool readFlash(void *dst, uint32_t addr, size_t len) {
    SCB_InvalidateDCache_by_Addr((uint32_t *)addr, len);
    const uint32_t faultmask = __get_FAULTMASK();
    __set_FAULTMASK(1);
    const uint32_t ccr = SCB->CCR;
    SCB->CFSR = SCB_CFSR_BUSFAULTSR_Msk;
    SCB->CCR = ccr | SCB_CCR_BFHFNMIGN_Msk;
    __DSB();
    __ISB();
    const volatile uint32_t *src = (const volatile uint32_t *)addr;
    uint32_t *out = (uint32_t *)dst;
    for (size_t i = 0; i < len / 4; i++) out[i] = src[i];
    __DSB();
    const bool ok = (SCB->CFSR & SCB_CFSR_BUSFAULTSR_Msk) == 0;
    SCB->CFSR = SCB_CFSR_BUSFAULTSR_Msk;
    SCB->CCR = ccr;
    __DSB();
    __ISB();
    __set_FAULTMASK(faultmask);
    return ok;
}

} // namespace

bool FlashStore::begin() {
    return _flash.init() == 0 && _flash.get_sector_size(kBase) == kSectorSize &&
           _flash.get_flash_start() + _flash.get_flash_size() >= kBase + 2 * kSectorSize;
}

uint32_t FlashStore::checksum(const Record &r) {
    return crc32(&r.state, sizeof(r.state), crc32(&r.sequence, sizeof(r.sequence)));
}

bool FlashStore::readSlot(uint32_t sector, uint32_t slot) {
    return readFlash(_raw, slotAddress(sector, slot), kSlotSize) && _record.magic == kMagic &&
           _record.version == kVersion && _record.crc == checksum(_record);
}

bool FlashStore::slotBlank(uint32_t sector, uint32_t slot) {
    if (!readFlash(_check, slotAddress(sector, slot), kSlotSize)) return false;
    for (size_t i = 0; i < kSlotSize; i++) {
        if (_check[i] != 0xFF) return false;
    }
    return true;
}

bool FlashStore::writeSlot(uint32_t sector, uint32_t slot) {
    const uint32_t addr = slotAddress(sector, slot);
    return _flash.program(_raw, addr, kSlotSize) == 0 && readFlash(_check, addr, kSlotSize) &&
           memcmp(_check, _raw, kSlotSize) == 0;
}

bool FlashStore::load(hsm::CardState &state) {
    bool found = false;
    uint32_t bestSlot = 0;
    for (uint32_t sector = 0; sector < 2; sector++) {
        for (uint32_t slot = 0; slot < kSlotsPerSector; slot++) {
            if (!readSlot(sector, slot)) continue;
            if (found && _record.sequence <= _sequence) continue;
            found = true;
            _sequence = _record.sequence;
            _sector = sector;
            bestSlot = slot;
        }
    }
    if (!found) {
        _sector = 1; // makes the first save erase and use sector 0
        _nextSlot = kSlotsPerSector;
        return false;
    }
    _nextSlot = bestSlot + 1;
    if (!readSlot(_sector, bestSlot)) return false;
    state = _record.state;
    memset(_raw, 0, sizeof(_raw));
    return true;
}

bool FlashStore::save(const hsm::CardState &state) {
    memset(_raw, 0, sizeof(_raw));
    _record.magic = kMagic;
    _record.version = kVersion;
    _record.sequence = ++_sequence;
    _record.state = state;
    _record.crc = checksum(_record);

    bool ok = false;
    while (!ok && _nextSlot < kSlotsPerSector) {
        const uint32_t slot = _nextSlot++;
        ok = slotBlank(_sector, slot) && writeSlot(_sector, slot);
    }
    if (!ok) { // sector full: continue in the other one, keeping this one as backup
        const uint32_t other = 1 - _sector;
        if (_flash.erase(slotAddress(other, 0), kSectorSize) == 0 && writeSlot(other, 0)) {
            _sector = other;
            _nextSlot = 1;
            ok = true;
        }
    }
    memset(_raw, 0, sizeof(_raw));
    memset(_check, 0, sizeof(_check));
    return ok;
}

bool FlashStore::wipe(hsm::Progress progress) {
    _sector = 1;
    _nextSlot = kSlotsPerSector;
    for (uint32_t addr = kSecretBase; addr < kBase + 2 * kSectorSize; addr += kSectorSize) {
        if (progress) progress();
        if (_flash.erase(addr, kSectorSize) != 0) return false;
    }
    return true;
}

bool FlashStore::loadExtra(hsm::ExtraKeys &keys) {
    const bool ok = readFlash(_extraRaw, kExtraBase, kExtraSize) && _extra.magic == kExtraMagic &&
                    _extra.version == kVersion && _extra.crc == crc32(&_extra.keys, sizeof(_extra.keys));
    if (ok) keys = _extra.keys;
    memset(_extraRaw, 0, sizeof(_extraRaw));
    return ok;
}

bool FlashStore::saveExtra(const hsm::ExtraKeys &keys) {
    memset(_extraRaw, 0, sizeof(_extraRaw));
    _extra.magic = kExtraMagic;
    _extra.version = kVersion;
    _extra.keys = keys;
    _extra.crc = crc32(&_extra.keys, sizeof(_extra.keys));
    const uint32_t crc = _extra.crc;
    bool ok = _flash.erase(kExtraBase, kSectorSize) == 0 &&
              _flash.program(_extraRaw, kExtraBase, kExtraSize) == 0;
    ok = ok && readFlash(_extraRaw, kExtraBase, kExtraSize) && _extra.crc == crc &&
         crc32(&_extra.keys, sizeof(_extra.keys)) == crc;
    memset(_extraRaw, 0, sizeof(_extraRaw));
    return ok;
}

uint32_t FlashStore::checksum(const SecretRecord &r) {
    return crc32(&r.keys, sizeof(r.keys), crc32(&r.sequence, sizeof(r.sequence)));
}

bool FlashStore::readSecrets(uint32_t sector) {
    return readFlash(_secretRaw, kSecretBase + sector * kSectorSize, kSecretSize) &&
           _secret.magic == kSecretMagic && _secret.version == kVersion && _secret.crc == checksum(_secret);
}

// Erases a sector unless the part that is ever used is blank already.
bool FlashStore::clearSecrets(uint32_t sector) {
    const uint32_t addr = kSecretBase + sector * kSectorSize;
    bool blank = readFlash(_secretRaw, addr, kSecretSize);
    for (size_t i = 0; blank && i < kSecretSize; i++) blank = _secretRaw[i] == 0xFF;
    memset(_secretRaw, 0, sizeof(_secretRaw));
    return blank || _flash.erase(addr, kSectorSize) == 0;
}

bool FlashStore::loadSecrets(hsm::SecretTable &keys) {
    bool found = false;
    for (uint32_t sector = 0; sector < 2; sector++) {
        if (!readSecrets(sector) || (found && _secret.sequence <= _secretSequence)) continue;
        found = true;
        _secretSector = sector;
        _secretSequence = _secret.sequence;
        keys = _secret.keys;
    }
    memset(_secretRaw, 0, sizeof(_secretRaw));
    // Finish a save that was interrupted before it had erased the old copy.
    if (found) clearSecrets(1 - _secretSector);
    return found;
}

bool FlashStore::saveSecrets(const hsm::SecretTable &keys, hsm::Progress progress) {
    const uint32_t old = _secretSector, target = 1 - old;
    if (progress) progress();
    if (!clearSecrets(target)) return false;
    if (progress) progress();
    _secret.magic = kSecretMagic;
    _secret.version = kVersion;
    _secret.sequence = _secretSequence + 1;
    _secret.keys = keys;
    _secret.crc = checksum(_secret);
    const uint32_t crc = _secret.crc;
    const bool ok = _flash.program(_secretRaw, kSecretBase + target * kSectorSize, kSecretSize) == 0 &&
                    readSecrets(target) && _secret.crc == crc;
    memset(_secretRaw, 0, sizeof(_secretRaw));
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
#endif
