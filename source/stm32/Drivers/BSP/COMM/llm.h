/**
 * llm.h - M3 DeepSeek request builder, RAM context and device state.
 *
 * The STM32 owns the prompt, the last three completed rounds, the rendered
 * device state and JSON escaping.  The ESP only receives the finished UTF-8
 * JSON body (fragmented over the 512-byte frame transport) and POSTs it.
 * Pure C, no HAL dependency: host-tested with a normal C compiler.
 */
#ifndef __LLM_H
#define __LLM_H

#include <stdint.h>
#include "ctrl.h"

#define LLM_MAX_ROUNDS       3u
#define LLM_USER_MAX         192u     /* stored bytes, UTF-8 boundary */
#define LLM_ASSIST_MAX       240u     /* stored bytes, UTF-8 boundary */
#define LLM_REQ_BUF_SIZE     4096u    /* includes trailing NUL */
#define LLM_REQ_MAX_BODY     (LLM_REQ_BUF_SIZE - 1u)

typedef struct
{
    char     user[LLM_USER_MAX + 1u];
    uint16_t user_len;
    char     assistant[LLM_ASSIST_MAX + 1u];
    uint16_t assistant_len;
} llm_round_t;

typedef struct
{
    llm_round_t rounds[LLM_MAX_ROUNDS];  /* chronological, oldest at [0] */
    uint8_t      count;
    uint8_t      level;                  /* 0..100 */
    uint8_t      screen_on;              /* 1 = on */
    uint8_t      inverse;                /* 1 = inverse video */
    uint8_t      tts_volume;             /* M6 0..100 */
    uint8_t      tts_speed;              /* M6 30..80 */
    char         screen[CTRL_SCREEN_MAX + 1u]; /* last software-rendered action text */
    uint8_t      screen_len;
} llm_context_t;

void llm_context_init(llm_context_t *ctx);

/* Copies at most maxbytes, cutting only on a UTF-8 code-point boundary.
 * Returns bytes written (NUL terminated, cap includes NUL). */
uint16_t llm_utf8_prefix(const char *s, uint32_t maxbytes, char *dst, uint16_t cap);

/* Build a full OpenAI-compatible chat-completions JSON body:
 * system + up to the newest 3 stored rounds + the current user message.
 * If the 4096-byte cap cannot hold all history, the OLDEST rounds are dropped
 * one at a time.  Returns body length, or 0 when even system+user do not fit. */
uint16_t llm_build_request(llm_context_t *ctx, const char *user,
                           char *out, uint16_t outcap);

/* Append one successfully completed round; keeps only the newest 3. */
void llm_commit_round(llm_context_t *ctx, const char *user, const char *assistant);

/* Mirror a parsed CTRL action into the context's device state. */
void llm_apply_action(llm_context_t *ctx, const ctrl_action_t *act);

#endif /* __LLM_H */
