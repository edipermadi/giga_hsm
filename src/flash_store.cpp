#ifdef ARDUINO
#include "flash_store.h"

namespace {

constexpr uint32_t kMagic = 0x4D534847; // "GHSM"
constexpr uint32_t kVersion = 1;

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
    uint32_t crc = 0xFFFFFFFF;
    const uint8_t *p = (const uint8_t *)&r.sequence;
    for (size_t i = 0; i < sizeof(r.sequence) + sizeof(r.state); i++) {
        if (i == sizeof(r.sequence)) p = (const uint8_t *)&r.state - i;
        crc ^= p[i];
        for (int b = 0; b < 8; b++) crc = (crc >> 1) ^ (0xEDB88320 & (0u - (crc & 1)));
    }
    return ~crc;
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

bool FlashStore::wipe() {
    _sector = 1;
    _nextSlot = kSlotsPerSector;
    return _flash.erase(kBase, 2 * kSectorSize) == 0;
}
#endif
