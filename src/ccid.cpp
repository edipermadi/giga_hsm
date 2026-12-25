#include "ccid.h"

#include <string.h>

namespace hsm {
namespace {

enum : uint8_t {
    PC_SET_PARAMETERS = 0x61,
    PC_POWER_ON = 0x62,
    PC_POWER_OFF = 0x63,
    PC_GET_SLOT_STATUS = 0x65,
    PC_GET_PARAMETERS = 0x6C,
    PC_RESET_PARAMETERS = 0x6D,
    PC_XFR_BLOCK = 0x6F,

    RDR_DATA_BLOCK = 0x80,
    RDR_SLOT_STATUS = 0x81,
    RDR_PARAMETERS = 0x82,

    ERR_UNSUPPORTED = 0x00,
    ERR_BAD_LENGTH = 0x01,
    ERR_BAD_SLOT = 0x05,
    ERR_ICC_MUTE = 0xFE,
};

const uint8_t kT1Params[7] = {0x11, 0x10, 0x00, 0x4D, 0x00, 0xFE, 0x00};

uint8_t replyType(uint8_t request) {
    switch (request) {
        case PC_POWER_ON:
        case PC_XFR_BLOCK: return RDR_DATA_BLOCK;
        case PC_SET_PARAMETERS:
        case PC_GET_PARAMETERS:
        case PC_RESET_PARAMETERS: return RDR_PARAMETERS;
        default: return RDR_SLOT_STATUS;
    }
}

} // namespace

void CcidReader::powerOff() {
    _powered = false;
    _card.reset();
}

size_t CcidReader::handle(const uint8_t *msg, size_t len, uint8_t *out) {
    if (len < kHeaderLen) return 0;
    const size_t dataLen = len - kHeaderLen;
    const uint32_t declared = (uint32_t)msg[1] | (uint32_t)msg[2] << 8 | (uint32_t)msg[3] << 16 |
                              (uint32_t)msg[4] << 24;
    uint8_t *body = out + kHeaderLen;
    size_t bodyLen = 0;
    int error = -1;

    if (declared != dataLen) {
        error = ERR_BAD_LENGTH;
    } else if (msg[5] != 0) {
        error = ERR_BAD_SLOT;
    } else {
        switch (msg[0]) {
            case PC_POWER_ON:
                _card.reset();
                _powered = _card.ready();
                if (_powered) {
                    bodyLen = PivCard::atr(body, kMaxMessage - kHeaderLen);
                } else {
                    error = ERR_ICC_MUTE;
                }
                break;
            case PC_POWER_OFF:
                powerOff();
                break;
            case PC_GET_SLOT_STATUS:
                break;
            case PC_XFR_BLOCK:
                if (_powered) {
                    bodyLen = _card.transceive(msg + kHeaderLen, dataLen, body);
                } else {
                    error = ERR_ICC_MUTE;
                }
                break;
            case PC_SET_PARAMETERS: // nothing to tune on a virtual card
            case PC_GET_PARAMETERS:
            case PC_RESET_PARAMETERS:
                memcpy(body, kT1Params, sizeof(kT1Params));
                bodyLen = sizeof(kT1Params);
                break;
            default:
                error = ERR_UNSUPPORTED;
                break;
        }
    }

    const uint8_t icc = !_card.ready() ? 2 : _powered ? 0 : 1; // absent / active / inactive
    out[0] = replyType(msg[0]);
    out[1] = (uint8_t)bodyLen;
    out[2] = (uint8_t)(bodyLen >> 8);
    out[3] = out[4] = 0;
    out[5] = msg[5];
    out[6] = msg[6];
    out[7] = error < 0 ? icc : (0x40 | icc);
    out[8] = error < 0 ? 0 : (uint8_t)error;
    out[9] = out[0] == RDR_PARAMETERS ? 1 : 0; // T=1
    return kHeaderLen + bodyLen;
}

} // namespace hsm
