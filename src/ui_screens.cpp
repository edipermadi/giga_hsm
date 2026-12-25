#include "ui_screens.h"

#include <lvgl.h>
#include <stdio.h>

#ifndef GIGA_HSM_LV_CONF
#error "Build with ./build.sh, which selects src/giga_lv_conf.h for LVGL"
#endif

namespace ui {
namespace {

// Ignore taps this soon after a prompt appears: the user cannot have read it.
constexpr uint32_t kGuardMs = 500;
constexpr uint32_t kResultMs = 1500;

const lv_color_t kBackground = LV_COLOR_MAKE(0x10, 0x18, 0x20);
const lv_color_t kText = LV_COLOR_MAKE(0xF2, 0xF5, 0xF7);
const lv_color_t kMuted = LV_COLOR_MAKE(0xA0, 0xAE, 0xBA);
const lv_color_t kGreen = LV_COLOR_MAKE(0x1F, 0x8A, 0x4C);
const lv_color_t kRed = LV_COLOR_MAKE(0xB3, 0x36, 0x36);
const lv_color_t kWarning = LV_COLOR_MAKE(0xFF, 0x8A, 0x80);

lv_obj_t *idleScreen, *idleName, *idleStatus;
lv_obj_t *promptScreen, *promptTitle, *promptKey, *promptData, *promptNote, *promptBar, *promptTime;
lv_obj_t *resultScreen, *resultText;
lv_timer_t *resultTimer;
Answer currentAnswer = Answer::None;
uint32_t promptShownAt;

lv_obj_t *makeScreen() {
    lv_obj_t *s = lv_obj_create(nullptr);
    lv_obj_set_style_bg_color(s, kBackground, 0);
    lv_obj_remove_flag(s, LV_OBJ_FLAG_SCROLLABLE);
    return s;
}

lv_obj_t *makeLabel(lv_obj_t *parent, const lv_font_t *font, lv_color_t color, int32_t y) {
    lv_obj_t *l = lv_label_create(parent);
    lv_obj_set_width(l, 420);
    lv_obj_set_style_text_font(l, font, 0);
    lv_obj_set_style_text_color(l, color, 0);
    lv_obj_set_style_text_align(l, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_text(l, "");
    lv_obj_align(l, LV_ALIGN_TOP_MID, 0, y);
    return l;
}

void onButton(lv_event_t *e) {
    if (currentAnswer != Answer::None || lv_tick_elaps(promptShownAt) < kGuardMs) return;
    currentAnswer = lv_event_get_user_data(e) ? Answer::Approve : Answer::Deny;
}

void makeButton(const char *text, lv_color_t color, int32_t x, bool approve) {
    static char yes;
    lv_obj_t *b = lv_button_create(promptScreen);
    lv_obj_set_size(b, 200, 140);
    lv_obj_align(b, LV_ALIGN_BOTTOM_MID, x, -50);
    lv_obj_set_style_bg_color(b, color, 0);
    lv_obj_set_style_radius(b, 16, 0);
    lv_obj_add_event_cb(b, onButton, LV_EVENT_CLICKED, approve ? &yes : nullptr);
    lv_obj_t *l = lv_label_create(b);
    lv_obj_set_style_text_font(l, &lv_font_montserrat_28, 0);
    lv_obj_set_style_text_color(l, kText, 0);
    lv_label_set_text(l, text);
    lv_obj_center(l);
}

void onResultDone(lv_timer_t *t) {
    lv_timer_pause(t);
    if (lv_screen_active() == resultScreen) lv_screen_load(idleScreen);
}

} // namespace

void create() {
    idleScreen = makeScreen();
    idleName = makeLabel(idleScreen, &lv_font_montserrat_28, kText, 320);
    idleStatus = makeLabel(idleScreen, &lv_font_montserrat_18, kMuted, 380);

    promptScreen = makeScreen();
    promptTitle = makeLabel(promptScreen, &lv_font_montserrat_28, kText, 90);
    promptKey = makeLabel(promptScreen, &lv_font_montserrat_18, kText, 160);
    promptData = makeLabel(promptScreen, &lv_font_montserrat_18, kMuted, 250);
    promptNote = makeLabel(promptScreen, &lv_font_montserrat_18, kWarning, 350);
    promptBar = lv_bar_create(promptScreen);
    lv_obj_set_size(promptBar, 420, 10);
    lv_obj_align(promptBar, LV_ALIGN_TOP_MID, 0, 480);
    lv_obj_set_style_bg_color(promptBar, kMuted, LV_PART_INDICATOR);
    promptTime = makeLabel(promptScreen, &lv_font_montserrat_18, kMuted, 505);
    makeButton("Deny", kRed, -110, false);
    makeButton("Approve", kGreen, 110, true);

    resultScreen = makeScreen();
    resultText = makeLabel(resultScreen, &lv_font_montserrat_28, kText, 370);
    resultTimer = lv_timer_create(onResultDone, kResultMs, nullptr);
    lv_timer_pause(resultTimer);

    lv_screen_load(idleScreen);
}

void showIdle(const char *tokenName, const char *status, bool ok) {
    lv_label_set_text(idleName, tokenName);
    lv_label_set_text(idleStatus, status);
    lv_obj_set_style_text_color(idleStatus, ok ? kMuted : kWarning, 0);
    lv_screen_load(idleScreen);
}

void showPrompt(const hsm::ApprovalRequest &r, uint32_t timeoutMs) {
    using R = hsm::ApprovalRequest;
    const char *title = "", *data = "SHA-256 of data";
    switch (r.action) {
        case R::Sign: title = "Sign with key?", data = "Digest"; break;
        case R::KeyAgreement: title = "Use key for ECDH?", data = "Peer public key"; break;
        case R::RsaRaw: title = "Decrypt or sign with key?", data = "Input"; break;
        case R::Mac: title = "Use key for a MAC?"; break;
        case R::Encrypt: title = "Encrypt with key?"; break;
        case R::Decrypt: title = "Decrypt with key?"; break;
        case R::UnwrapKey: title = "Import using key?"; break;
        case R::DeleteKey: title = "Delete key?"; break;
        case R::ExportKey: title = "Export key?"; break;
        case R::EncryptStorage:
        case R::LockChipAndEncrypt: title = "Encrypt stored keys?"; break;
    }
    lv_label_set_text(promptTitle, title);
    if (r.action == R::EncryptStorage || r.action == R::LockChipAndEncrypt) {
        lv_label_set_text(promptKey, "Your keys, PIN and PUK stay the same.");
    } else {
        lv_label_set_text_fmt(promptKey, "%s %02u: %s", r.secretKey ? "Secret key" : "Key",
                              (unsigned)r.keyId, r.keyName);
    }
    lv_label_set_text(promptNote, r.action == R::DeleteKey ? "This cannot be undone."
                                  : r.action == R::ExportKey ? "Whoever has that key can read this one."
                                  : r.action == R::LockChipAndEncrypt ? "This locks the board's security chip\nPERMANENTLY. It cannot be undone."
                                  : r.action == R::EncryptStorage ? "Older firmware will not be able to read them."
                                  : r.wholeSession ? "Approving allows every use of this key\nuntil the PC logs out."
                                                   : "");

    // The first 8 bytes, enough to compare with what the PC shows. Skip the
    // fixed 04 prefix of a public key.
    const size_t skip = r.action == R::KeyAgreement ? 1 : 0;
    char hex[8 * 3 + 1] = "";
    for (size_t i = 0; i < 8 && i + skip < r.dataLen; i++) {
        snprintf(hex + i * 3, 4, "%02X ", r.data[i + skip]);
    }
    if (r.dataLen) {
        lv_label_set_text_fmt(promptData, "%s starts with\n%s", data, hex);
    } else if (r.action == R::ExportKey) {
        lv_label_set_text_fmt(promptData, "Encrypted with\nSecret key %02u: %s", (unsigned)r.otherKeyId,
                              r.otherKeyName);
    } else {
        lv_label_set_text(promptData, "");
    }

    lv_bar_set_range(promptBar, 0, (int32_t)timeoutMs);
    setTimeLeft(timeoutMs);
    currentAnswer = Answer::None;
    promptShownAt = lv_tick_get();
    lv_timer_pause(resultTimer);
    lv_screen_load(promptScreen);

    // A finger that is already down must be lifted before it counts.
    for (lv_indev_t *i = lv_indev_get_next(nullptr); i; i = lv_indev_get_next(i)) {
        lv_indev_wait_release(i);
    }
}

void setTimeLeft(uint32_t ms) {
    lv_bar_set_value(promptBar, (int32_t)ms, LV_ANIM_OFF);
    lv_label_set_text_fmt(promptTime, "Denied automatically in %u s", (unsigned)((ms + 999) / 1000));
}

Answer answer() { return currentAnswer; }

void showResult(const char *text, bool ok) {
    lv_label_set_text(resultText, text);
    lv_obj_set_style_bg_color(resultScreen, ok ? kGreen : kRed, 0);
    lv_screen_load(resultScreen);
    lv_timer_reset(resultTimer);
    lv_timer_resume(resultTimer);
}

} // namespace ui
