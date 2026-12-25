#ifdef ARDUINO
#include "crash_log.h"

#include <mbed.h>

#include "platform/mbed_error.h"

namespace {

// Backup registers survive a reset. The bootloader uses the lowest ones.
constexpr uint32_t kMagic = 0x47484C54;
volatile uint32_t *const kRegs = &RTC->BKP20R; // BKP20R..BKP24R

uint32_t faultStatus, faultAddress, faultValue;
bool haveFault = false;

void enableBackupAccess() {
    __HAL_RCC_RTC_CLK_ENABLE();
    PWR->CR1 |= PWR_CR1_DBP;
    __DSB();
}

} // namespace

// Called by mbed for every fatal error, including CPU faults. The default is
// to halt until someone presses reset; restarting is safe here, because the
// card forgets the PIN and any pending request.
extern "C" void mbed_error_hook(const mbed_error_ctx *ctx) {
    enableBackupAccess();
    kRegs[1] = (uint32_t)ctx->error_status;
    kRegs[2] = ctx->error_address;
    kRegs[3] = ctx->error_value;
    kRegs[0] = kMagic;
    __DSB();
    NVIC_SystemReset();
}

void crash_log::begin() {
    enableBackupAccess();
    if (kRegs[0] == kMagic) {
        haveFault = true;
        faultStatus = kRegs[1];
        faultAddress = kRegs[2];
        faultValue = kRegs[3];
        kRegs[0] = 0;
    }
}

void crash_log::print(Print &out) {
    char line[96];
    snprintf(line, sizeof(line), "up %lu s", millis() / 1000);
    out.println(line);
    if (haveFault) {
        snprintf(line, sizeof(line), "restarted after a fault: status %08lX at %08lX value %08lX",
                 faultStatus, faultAddress, faultValue);
        out.println(line);
    }
}
#endif
