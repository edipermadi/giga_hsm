#ifdef ARDUINO
#include "usb_ccid.h"

namespace {
constexpr uint32_t kSendTimeoutMs = 1000; // a host that waits for a reply reads it at once
}

UsbCcid::UsbCcid(hsm::CcidReader &reader)
    : PluggableUSBModule(1), _reader(reader), _in(0), _out(0), _configured(false),
      _requestReady(false), _cardResetPending(false), _rxLen(0) {
    PluggableUSBD().plug(this);
}

void UsbCcid::init(EndpointResolver &resolver) {
    _in = resolver.endpoint_in(USB_EP_TYPE_BULK, kPacket);
    _out = resolver.endpoint_out(USB_EP_TYPE_BULK, kPacket);
    MBED_ASSERT(resolver.valid());
}

const uint8_t *UsbCcid::configuration_desc(uint8_t) {
#define LE32(v) (uint8_t)(v), (uint8_t)((v) >> 8), (uint8_t)((v) >> 16), (uint8_t)((v) >> 24)
    const uint8_t desc[] = {
        // Configuration header; PluggableUSB only uses its total length.
        9, 0x02, sizeof(_descriptor), 0, 1, 1, 0, 0xC0, 50,
        // Interface: smart card class, two bulk endpoints. There is no interrupt
        // endpoint because the card is never inserted or removed.
        9, 0x04, pluggedInterface, 0, 2, 0x0B, 0x00, 0x00, 0,
        // CCID functional descriptor
        54, 0x21,
        0x10, 0x01,       // CCID 1.10
        0,                // highest slot index
        0x07,             // 5V, 3V, 1.8V
        LE32(0x00000002), // T=1
        LE32(4000), LE32(4000), 0,   // clock, kHz
        LE32(10753), LE32(10753), 0, // data rate, bps
        LE32(254),        // max IFSD
        LE32(0), LE32(0), // no synchronous protocols, no mechanics
        LE32(0x000204FE), // everything automatic, short APDU exchange
        LE32(hsm::CcidReader::kMaxMessage),
        0xFF, 0xFF,       // class bytes: echo the APDU's
        0, 0,             // no LCD
        0,                // no PIN pad
        1,                // one command at a time
        // Bulk endpoints
        7, 0x05, _out, 0x02, kPacket, 0, 0,
        7, 0x05, _in, 0x02, kPacket, 0, 0,
    };
#undef LE32
    static_assert(sizeof(desc) == sizeof(_descriptor), "CCID descriptor size");
    memcpy(_descriptor, desc, sizeof(desc));
    return _descriptor;
}

uint32_t UsbCcid::callback_request(const USBDevice::setup_packet_t *,
                                   USBDevice::RequestResult *result, uint8_t **) {
    *result = USBDevice::PassThrough;
    return 0;
}

void UsbCcid::callback_state_change(USBDevice::DeviceState state) {
    if (state == USBDevice::Configured) {
        _flags.clear(FLAG_DISCONNECT);
        _flags.set(FLAG_SENT); // nothing is queued
        _txOpen = false;
        _configured = true;
    } else {
        _configured = false;
        _cardResetPending = true; // never carry a verified PIN to another host session
        _flags.set(FLAG_DISCONNECT);
    }
}

bool UsbCcid::callback_set_configuration(uint8_t) {
    PluggableUSBD().endpoint_add(_in, kPacket, USB_EP_TYPE_BULK, mbed::callback(this, &UsbCcid::onSent));
    PluggableUSBD().endpoint_add(_out, kPacket, USB_EP_TYPE_BULK, mbed::callback(this, &UsbCcid::onReceive));
    armReceive();
    return true;
}

void UsbCcid::armReceive() {
    _rxLen = 0;
    _requestReady = false;
    read_start(_out, _packet, kPacket);
}

void UsbCcid::onReceive() {
    const uint32_t n = read_finish(_out);
    const size_t have = _rxLen;
    if (have < sizeof(_rx)) {
        const size_t room = sizeof(_rx) - have;
        memcpy(_rx + have, _packet, n < room ? n : room);
    }
    _rxLen = have + n;

    bool complete = n < kPacket;
    if (!complete && _rxLen >= hsm::CcidReader::kHeaderLen) {
        const uint32_t declared = (uint32_t)_rx[1] | (uint32_t)_rx[2] << 8 |
                                  (uint32_t)_rx[3] << 16 | (uint32_t)_rx[4] << 24;
        complete = _rxLen - hsm::CcidReader::kHeaderLen >= declared;
    }
    if (complete && _rxLen > 0) {
        _requestReady = true; // reception stays paused until poll() has replied
    } else {
        read_start(_out, _packet, kPacket);
    }
}

void UsbCcid::onSent() {
    write_finish(_in);
    _flags.set(FLAG_SENT);
}

// Waits until the host has read the last packet.
bool UsbCcid::waitSent() {
    const uint32_t f = _flags.wait_any(FLAG_SENT | FLAG_DISCONNECT, kSendTimeoutMs, false);
    return !(f & osFlagsError) && !(f & FLAG_DISCONNECT);
}

// If the host gives up on a reply, the packet stays queued and later replies are
// dropped until it is read. The host's driver skips outdated replies by their
// sequence number. Aborting the transfer instead makes the host's next read fail.
bool UsbCcid::sendPacket(const uint8_t *data, size_t len) {
    if (!waitSent()) return false;
    memcpy(_txPacket, data, len);
    lock();
    const bool up = _configured;
    if (up) {
        _flags.clear(FLAG_SENT);
        _txOpen = len == kPacket;
        write_start(_in, _txPacket, len);
    }
    unlock();
    return up && waitSent();
}

bool UsbCcid::send(const uint8_t *data, size_t len) {
    if (_txOpen && !sendPacket(data, 0)) return false; // end a transfer that was cut short
    size_t pos = 0, n;
    do { // a full last packet is followed by an empty one to end the transfer
        n = len - pos < kPacket ? len - pos : kPacket;
        if (!sendPacket(data + pos, n)) return false;
        pos += n;
    } while (n == kPacket);
    return true;
}

bool UsbCcid::extendTime() {
    if (!_configured || _cardResetPending) return false;
    memset(_extension, 0, sizeof(_extension));
    _extension[0] = 0x80;   // RDR_to_PC_DataBlock
    _extension[5] = _rx[5]; // slot and sequence of the pending command
    _extension[6] = _rx[6];
    _extension[7] = 0x80;   // time extension requested
    _extension[8] = 1;      // by one more normal timeout
    return send(_extension, sizeof(_extension));
}

void UsbCcid::poll() {
    if (_cardResetPending) {
        _cardResetPending = false;
        _reader.powerOff();
    }
    if (!_requestReady) return;

    const size_t len = _rxLen < sizeof(_rx) ? _rxLen : sizeof(_rx);
    const size_t n = _reader.handle(_rx, len, _tx);
    memset(_rx, 0, sizeof(_rx)); // may hold a PIN
    // Listen again before replying: the host may send its next command at once.
    lock();
    if (_configured && _requestReady) armReceive();
    unlock();
    if (n) send(_tx, n);
}
#endif
