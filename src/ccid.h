// CCID (USB smart card reader class) message layer for one always-present card.
#pragma once
#include "piv_card.h"

namespace hsm {

class CcidReader {
public:
    static constexpr size_t kHeaderLen = 10;
    static constexpr size_t kMaxMessage = kHeaderLen + 261; // header + largest short APDU

    explicit CcidReader(PivCard &card) : _card(card), _powered(false) {}

    // Handles one complete PC_to_RDR message. `out` needs kMaxMessage bytes.
    size_t handle(const uint8_t *msg, size_t len, uint8_t *out);

    void powerOff();

private:
    PivCard &_card;
    bool _powered;
};

} // namespace hsm
