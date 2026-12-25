// CCID interface for the core's PluggableUSB stack. It sits next to the CDC
// serial port, so uploads and Serial keep working.
#pragma once
#ifdef ARDUINO
#include <Arduino.h>
#include <rtos.h>

#include "USB/PluggableUSBDevice.h"
#include "ccid.h"

class UsbCcid : public arduino::internal::PluggableUSBModule {
public:
    // Must be a global: interfaces have to be registered before main() starts USB.
    explicit UsbCcid(hsm::CcidReader &reader);

    // Processes a waiting request, if any. Call from loop().
    void poll();

    // Asks the host to keep waiting. Call at least once a second while a card
    // command is being processed. Returns false once the host has gone away.
    bool extendTime();

protected:
    void init(EndpointResolver &resolver) override;
    const uint8_t *configuration_desc(uint8_t index) override;
    const uint8_t *string_iinterface_desc() override { return nullptr; }
    uint8_t getProductVersion() override { return 0x10; }
    void callback_state_change(USBDevice::DeviceState state) override;
    uint32_t callback_request(const USBDevice::setup_packet_t *setup,
                              USBDevice::RequestResult *result, uint8_t **data) override;
    bool callback_request_xfer_done(const USBDevice::setup_packet_t *, bool) override { return false; }
    bool callback_set_configuration(uint8_t configuration) override;
    void callback_set_interface(uint16_t, uint8_t) override {}

private:
    static constexpr uint32_t kPacket = 64;
    enum : uint32_t { FLAG_SENT = 1, FLAG_DISCONNECT = 2 };

    void onReceive(); // interrupt context
    void onSent();    // interrupt context
    void armReceive();
    bool send(const uint8_t *data, size_t len);
    bool sendPacket(const uint8_t *data, size_t len);
    bool waitSent();

    hsm::CcidReader &_reader;
    usb_ep_t _in, _out;
    rtos::EventFlags _flags;
    volatile bool _configured;
    volatile bool _txOpen = false; // the last packet was full, so the transfer goes on
    uint8_t _txPacket[kPacket] __attribute__((aligned(4)));
    volatile bool _requestReady;
    volatile bool _cardResetPending;
    volatile size_t _rxLen;
    uint8_t _packet[kPacket] __attribute__((aligned(4)));
    uint8_t _rx[hsm::CcidReader::kMaxMessage];
    uint8_t _tx[hsm::CcidReader::kMaxMessage] __attribute__((aligned(4)));
    uint8_t _extension[hsm::CcidReader::kHeaderLen] __attribute__((aligned(4)));
    uint8_t _descriptor[9 + 9 + 54 + 7 + 7];
};
#endif
