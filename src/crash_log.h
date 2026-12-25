// Remembers a firmware fault across the restart it causes.
#pragma once
#ifdef ARDUINO
#include <Arduino.h>

namespace crash_log {

void begin();             // call first in setup()
void print(Print &out);   // uptime, and the fault that caused the restart, if any

} // namespace crash_log
#endif
