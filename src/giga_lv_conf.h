// LVGL settings for this project; everything else keeps LVGL's defaults.
// build.sh passes this file to LVGL, so neither a shared lv_conf.h in the
// Arduino libraries folder nor the one in the Giga core is used.
#ifndef LV_CONF_H
#define LV_CONF_H

#define GIGA_HSM_LV_CONF 1

#define LV_USE_STDLIB_MALLOC LV_STDLIB_CLIB
#define LV_DRAW_BUF_ALIGN 4

#define LV_FONT_MONTSERRAT_18 1
#define LV_FONT_MONTSERRAT_28 1

#define LV_BUILD_EXAMPLES 0
#define LV_BUILD_DEMOS 0

#endif
