#ifdef ARDUINO
#include "touch_approver.h"

#include <Arduino.h>
#include <Arduino_GigaDisplayTouch.h>
#include <Arduino_H7_Video.h>
#include <lvgl.h>
#include <string.h>

#include "board_io.h"
#include "ui_screens.h"

namespace {

constexpr int kWidth = 480, kHeight = 800; // the panel's native orientation
constexpr uint32_t kReleaseMs = 60;

Arduino_H7_Video display(kWidth, kHeight, GigaDisplayShield);
Arduino_GigaDisplayTouch touch;

// Replaces the video library's buffer, which ignores LVGL's alignment setting.
uint8_t drawBuffer[kWidth * 40 * 2] __attribute__((aligned(64)));

// The controller has no data between its own samples, which the touch library
// reports as "no contact". Only believe a release once it has lasted a while.
void readTouch(lv_indev_t *, lv_indev_data_t *data) {
    static lv_point_t last;
    static uint32_t lastContact;
    static bool pressed = false;
    GDTpoint_t points[15]; // the library trusts the controller's 4-bit count
    wire1Lock().lock();
    const bool contact = touch.getTouchPoints(points) > 0;
    wire1Lock().unlock();
    if (contact) {
        last.x = points[0].x;
        last.y = points[0].y;
        lastContact = millis();
        pressed = true;
    } else if (millis() - lastContact > kReleaseMs) {
        pressed = false;
    }
#ifdef GIGA_HSM_TEST_TAPS
    // Test builds only: 'A' or 'D' over serial taps Approve or Deny, 'X' crashes.
    if (Serial.peek() == 'X') __builtin_trap();
    static uint32_t fakeUntil = 0;
    if (Serial.peek() == 'A' || Serial.peek() == 'D') {
        last.x = Serial.read() == 'A' ? 350 : 130;
        last.y = 680;
        fakeUntil = millis() + 100;
    }
    if ((int32_t)(fakeUntil - millis()) > 0) pressed = true;
#endif
    data->point = last;
    data->state = pressed ? LV_INDEV_STATE_PRESSED : LV_INDEV_STATE_RELEASED;
}

} // namespace

bool TouchApprover::begin(KeepWaiting keepWaiting) {
    _keepWaiting = keepWaiting;
    if (display.begin() != 0) return false;
    lv_display_t *d = lv_display_get_default();
    if (!d) return false;
    lv_display_set_color_format(d, LV_COLOR_FORMAT_RGB565);
    lv_display_set_buffers(d, drawBuffer, nullptr, sizeof(drawBuffer), LV_DISPLAY_RENDER_MODE_PARTIAL);
    ui::create();

    // The shield cannot be detected directly, but its touch controller can.
    const bool touchOk = touch.begin();
    lv_indev_t *indev = lv_indev_get_next(nullptr);
    if (!touchOk || !indev) return false;
    lv_indev_set_read_cb(indev, readTouch);
    _available = true;
#ifdef GIGA_HSM_TEST_TAPS
#warning "Test build: taps can be faked over serial. Do not use it with real keys."
#endif
    return true;
}

void TouchApprover::showIdle(const char *tokenName, const char *status) {
    if (!lv_display_get_default()) return;
    ui::showIdle(tokenName, status, strcmp(status, "ready") == 0);
}

void TouchApprover::poll() {
    if (lv_display_get_default()) lv_timer_handler();
}

void TouchApprover::printStats(Print &out) const {
    char line[96];
    snprintf(line, sizeof(line), "prompts: %lu approved, %lu denied, %lu timed out, %lu disconnected",
             _approved, _denied, _timedOut, _hostGone);
    out.println(line);
}

bool TouchApprover::approve(const hsm::ApprovalRequest &request) {
    if (!_available) return false;

    ui::showPrompt(request, kTimeoutMs);
    const uint32_t start = millis();
    uint32_t lastKeepAlive = start, elapsed = 0, shownSecond = 0;
    bool hostPresent = true;
    while (ui::answer() == ui::Answer::None && hostPresent && elapsed < kTimeoutMs) {
        lv_timer_handler();
        delay(5);
        const uint32_t now = millis();
        elapsed = now - start;
        if (elapsed / 1000 != shownSecond && elapsed < kTimeoutMs) {
            shownSecond = elapsed / 1000;
            ui::setTimeLeft(kTimeoutMs - elapsed);
        }
        if (now - lastKeepAlive >= kKeepAliveMs) {
            lastKeepAlive = now;
            hostPresent = _keepWaiting();
        }
    }

    const ui::Answer answer = ui::answer();
    const bool approved = hostPresent && answer == ui::Answer::Approve;
    (approved                      ? _approved
     : !hostPresent                ? _hostGone
     : answer == ui::Answer::Deny  ? _denied
                                   : _timedOut)++;
    ui::showResult(approved                        ? "Approved"
                   : !hostPresent                  ? "PC disconnected"
                   : answer == ui::Answer::Deny    ? "Denied"
                                                   : "Timed out",
                   approved);
    lv_refr_now(nullptr);
    return approved;
}
#endif
