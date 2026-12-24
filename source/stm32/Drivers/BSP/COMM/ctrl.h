/**
 * ctrl.h - parsing of the LLM's first-line control directive (M3).
 * Pure C, no STM32 HAL dependency.
 */
#ifndef __CTRL_H
#define __CTRL_H

#include <stdint.h>

#define CTRL_SCREEN_MAX       95u     /* UTF-8 bytes, + NUL in ctrl_action_t */

#define CTRL_RESULT_BAD      (-1)     /* not CTRL:, malformed, or bad value -> treat as none */
#define CTRL_RESULT_NONE      0       /* valid CTRL:none / empty object */
#define CTRL_RESULT_ACTION    1       /* at least one recognised field */

typedef struct
{
    uint8_t  has_level;
    uint8_t  level;                   /* 0..100 */
    uint8_t  has_screen;
    uint8_t  screen_len;              /* decoded UTF-8 bytes, screen[0..len-1] */
    uint8_t  has_off;
    uint8_t  off;
    uint8_t  has_inverse;
    uint8_t  inverse;
    uint8_t  has_volume;
    uint8_t  volume;                  /* M6 TTS volume 0..100 */
    uint8_t  has_speed;
    uint8_t  speed;                   /* M6 TTS speed 30..80 */
    char     screen[CTRL_SCREEN_MAX + 1u];
} ctrl_action_t;

/* Parse one complete line. line need not be NUL terminated; only the first
 * len bytes are inspected. out is always cleared first. */
int ctrl_parse(const char *line, uint16_t len, ctrl_action_t *out);

#endif /* __CTRL_H */
