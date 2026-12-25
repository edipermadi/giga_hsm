#ifdef ARDUINO
#include "board_io.h"

#include <Wire.h>

namespace {

constexpr uint8_t kAteccAddress = 0x60;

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

rtos::Mutex &wire1Lock() {
    static rtos::Mutex m;
    return m;
}

bool BoardFlash::begin() {
    using hsm::FlashStore;
    return _flash.init() == 0 && _flash.get_sector_size(FlashStore::kBase) == kSectorSize &&
           _flash.get_flash_start() + _flash.get_flash_size() >= FlashStore::kEnd;
}

bool BoardFlash::read(void *out, uint32_t address, size_t len) { return readFlash(out, address, len); }

bool BoardFlash::program(const void *data, uint32_t address, size_t len) {
    return _flash.program(data, address, len) == 0;
}

bool BoardFlash::erase(uint32_t sectorAddress) { return _flash.erase(sectorAddress, kSectorSize) == 0; }

// Addressing device 0 keeps SDA low for seven bits, which at 100 kHz is 70 us.
void BoardAteccBus::wake() {
    wire1Lock().lock();
    Wire1.beginTransmission(0);
    Wire1.endTransmission();
    wire1Lock().unlock();
    delay(2);
}

bool BoardAteccBus::write(const uint8_t *data, size_t len) {
    wire1Lock().lock();
    Wire1.beginTransmission(kAteccAddress);
    Wire1.write(data, len);
    const bool ok = Wire1.endTransmission() == 0;
    wire1Lock().unlock();
    return ok;
}

bool BoardAteccBus::read(uint8_t *data, size_t len) {
    wire1Lock().lock();
    while (Wire1.available()) Wire1.read();
    const bool ok = Wire1.requestFrom(kAteccAddress, len) == len;
    for (size_t i = 0; ok && i < len; i++) data[i] = (uint8_t)Wire1.read();
    wire1Lock().unlock();
    return ok;
}

void BoardAteccBus::wait(unsigned ms) { delay(ms); }
#endif
