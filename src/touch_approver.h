// Asks for consent on the Giga Display Shield. Fails closed: without a working
// display and touch controller, nothing is approved.
#pragma once
#ifdef ARDUINO
#include <Arduino.h>

#include "hsm_types.h"

class TouchApprover : public hsm::Approver {
public:
    // Called regularly while waiting for a tap; returns false to give up.
    typedef bool (*KeepWaiting)();

    bool begin(KeepWaiting keepWaiting); // false when the display is missing
    void showIdle(const char *tokenName, const char *status);
    void poll(); // call from loop()
    void printStats(Print &out) const; // how prompts have ended since start

    bool approve(const hsm::ApprovalRequest &request) override;

private:
    static constexpr uint32_t kTimeoutMs = 30000;
    static constexpr uint32_t kKeepAliveMs = 500;

    KeepWaiting _keepWaiting = nullptr;
    bool _available = false;
    uint32_t _approved = 0, _denied = 0, _timedOut = 0, _hostGone = 0;
};
#endif
