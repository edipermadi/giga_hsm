// The board's flash and the bus of its security chip.
#pragma once
#ifdef ARDUINO
#include <Arduino.h>
#include <mbed.h>

#include "atecc.h"
#include "flash_store.h"

// The touch controller and the security chip share Wire1, and may be used from
// different threads.
rtos::Mutex &wire1Lock();

class BoardFlash : public hsm::Flash {
public:
    bool begin();
    bool read(void *out, uint32_t address, size_t len) override;
    bool program(const void *data, uint32_t address, size_t len) override;
    bool erase(uint32_t sectorAddress) override;

private:
    mbed::FlashIAP _flash;
};

// Uses Wire1 at its default 100 kHz, which wake() depends on. Something else has
// to have called Wire1.begin().
class BoardAteccBus : public hsm::AteccBus {
public:
    void wake() override;
    bool write(const uint8_t *data, size_t len) override;
    bool read(uint8_t *data, size_t len) override;
    void wait(unsigned ms) override;
};
#endif
