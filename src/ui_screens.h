// LVGL screens. No board dependencies, so they can also be rendered on a PC.
#pragma once
#include "hsm_types.h"

namespace ui {

enum class Answer { None, Approve, Deny };

// Call after lv_init() and creating a 480x800 display.
void create();
void showIdle(const char *tokenName, const char *status, bool ok);
void showPrompt(const hsm::ApprovalRequest &request, uint32_t timeoutMs);
void setTimeLeft(uint32_t ms);
Answer answer(); // for the current prompt
// Shows the outcome briefly, then the idle screen returns by itself.
void showResult(const char *text, bool ok);

} // namespace ui
