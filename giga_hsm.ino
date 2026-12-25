// Arduino Giga R1 as a USB smart card reader with a built-in PIV card.
// See README.md for host setup and PKCS#11 usage.
#include <atomic>
#include <mbed.h>

#include "src/ccid.h"
#include "src/crash_log.h"
#include "src/flash_store.h"
#include "src/mbed_crypto.h"
#include "src/piv_card.h"
#include "src/touch_approver.h"
#include "src/usb_ccid.h"

MbedCrypto crypto;
FlashStore store;
TouchApprover approver;
hsm::PivCard card(crypto, store, approver);
hsm::CcidReader reader(card);
UsbCcid usbCcid(reader); // registers the USB interface before main() starts USB

const char *status = "starting";
bool displayStale = true;

void showStatus() {
    char name[hsm::PivCard::kNameLen] = "Giga HSM";
    if (card.ready()) card.name(name);
    approver.showIdle(name, status);
    displayStale = false;
}

// Keeps the host waiting during a factory reset or while keys are saved.
void onProgress() {
    static uint32_t last = 0;
    if (!displayStale) {
        approver.showIdle("Giga HSM", "updating keys, please wait");
        displayStale = true;
    }
    approver.poll();
    if (millis() - last < 200) return;
    last = millis();
    usbCcid.extendTime();
}

const char *startCard() {
    // Until card.begin() succeeds the reader reports an empty slot.
    if (!crypto.begin()) return "error: random number generator";
    if (!store.begin()) return "error: flash";
    if (!card.begin()) return "error: could not load or create keys";
    if (!card.hasExtraKeys()) return "error: could not create the P-384 and RSA keys";
    return "ready";
}

void setup() {
    crash_log::begin();
    Serial.begin(115200);
    const bool haveDisplay = approver.begin([] { return usbCcid.extendTime(); });
    showStatus();

    // Creating keys takes several seconds, but the host drops a reader that does not
    // answer within 100 ms, so it happens in the background.
    static rtos::Thread worker(osPriorityBelowNormal, 16 * 1024, nullptr, "keys");
    static std::atomic<const char *> result(nullptr);
    const uint32_t start = millis();
    if (worker.start([] { result = startCard(); }) != osOK) {
        status = "error: out of memory";
        showStatus();
        return;
    }
    while (!result) {
        usbCcid.poll();
        approver.poll();
        if (!displayStale && millis() - start > 500) {
            approver.showIdle("Giga HSM", "creating keys, please wait");
            displayStale = true;
        }
        delay(1);
    }
    worker.join();
    status = result;
    if (!haveDisplay) status = "error: display not found, signing is disabled";
    card.setProgress(onProgress);
    showStatus();
}

void loop() {
    usbCcid.poll();
    approver.poll();
    if (displayStale) showStatus();
    // Send any character over serial to get the status.
    if (Serial.available()) {
        while (Serial.available()) Serial.read();
        Serial.print("giga_hsm: ");
        Serial.println(status);
        approver.printStats(Serial);
        crash_log::print(Serial);
    }
}
