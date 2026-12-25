// Arduino Giga R1 as a USB smart card reader with a built-in PIV card.
// See README.md for host setup and PKCS#11 usage.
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

void setup() {
    crash_log::begin();
    Serial.begin(115200);
    const bool haveDisplay = approver.begin([] { return usbCcid.extendTime(); });
    // Until card.begin() succeeds the reader reports an empty slot.
    if (!crypto.begin()) {
        status = "error: random number generator";
    } else if (!store.begin()) {
        status = "error: flash";
    } else if (!card.begin()) {
        status = "error: could not load or create keys";
    } else if (!haveDisplay) {
        status = "error: display not found, signing is disabled";
    } else {
        status = "ready";
    }
    char name[hsm::PivCard::kNameLen] = "Giga HSM";
    if (card.ready()) card.name(name);
    approver.showIdle(name, status);
}

void loop() {
    usbCcid.poll();
    approver.poll();
    // Send any character over serial to get the status.
    if (Serial.available()) {
        while (Serial.available()) Serial.read();
        Serial.print("giga_hsm: ");
        Serial.println(status);
        approver.printStats(Serial);
        crash_log::print(Serial);
    }
}
