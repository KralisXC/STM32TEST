/**
 * llm.c - M3 request builder / three-round RAM context / device-state prompt.
 * ASCII-only C source.  The system prompt is English so the Keil v5 compiler
 * needs no source-charset assumptions; it explicitly requires a Simplified
 * Chinese answer.  User/assistant strings remain raw UTF-8 and are JSON-escaped.
 */
#include "llm.h"
#include <stdio.h>
#include <string.h>

typedef struct
{
    char    *buf;
    uint16_t cap;
    uint16_t len;
    uint8_t  ok;
} jw_t;

static void jw_init(jw_t *w, char *buf, uint16_t cap)
{
    w->buf = buf;
    w->cap = cap;
    w->len = 0;
    w->ok = (buf != 0 && cap > 0u);
    if (w->ok) buf[0] = '\0';
}

static void jw_putc(jw_t *w, char c)
{
    if (!w->ok) return;
    if ((uint32_t)w->len + 1u >= (uint32_t)w->cap) { w->ok = 0; return; }
    w->buf[w->len++] = c;
}

static void jw_puts(jw_t *w, const char *s)
{
    if (!w->ok) return;
    while (*s != '\0')
    {
        if ((uint32_t)w->len + 1u >= (uint32_t)w->cap) { w->ok = 0; return; }
        w->buf[w->len++] = *s++;
    }
}

static const char HEXD[] = "0123456789abcdef";

/* JSON string escapes; bytes >= 0x80 are copied unchanged (UTF-8 passthrough). */
static void jw_jstr(jw_t *w, const char *s)
{
    jw_putc(w, '"');
    while (*s != '\0')
    {
        uint8_t c = (uint8_t)*s++;
        switch (c)
        {
        case '"':  jw_puts(w, "\\\""); break;
        case '\\': jw_puts(w, "\\\\"); break;
        case '\b': jw_puts(w, "\\b");  break;
        case '\f': jw_puts(w, "\\f");  break;
        case '\n': jw_puts(w, "\\n");  break;
        case '\r': jw_puts(w, "\\r");  break;
        case '\t': jw_puts(w, "\\t");  break;
        default:
            if (c < 0x20u)
            {
                jw_puts(w, "\\u00");
                jw_putc(w, HEXD[(c >> 4) & 0x0Fu]);
                jw_putc(w, HEXD[c & 0x0Fu]);
            }
            else
            {
                jw_putc(w, (char)c);
            }
            break;
        }
    }
    jw_putc(w, '"');
}

static void jw_role(jw_t *w, const char *role, const char *text)
{
    jw_puts(w, "{\"role\":\"");
    jw_puts(w, role);
    jw_puts(w, "\",\"content\":");
    jw_jstr(w, text);
    jw_putc(w, '}');
}

void llm_context_init(llm_context_t *ctx)
{
    if (ctx == 0) return;
    memset(ctx, 0, sizeof(*ctx));
    ctx->level = 85u;
    ctx->screen_on = 1u;
    ctx->inverse = 0u;
    ctx->tts_volume = 100u;
    ctx->tts_speed = 50u;
    ctx->screen[0] = '\0';
    ctx->screen_len = 0u;
}

uint16_t llm_utf8_prefix(const char *s, uint32_t maxbytes, char *dst, uint16_t cap)
{
    uint32_t n, i, total;
    if (s == 0 || dst == 0 || cap == 0u) return 0u;
    total = (uint32_t)strlen(s);
    n = total;
    if (n > maxbytes) n = maxbytes;
    if (n >= (uint32_t)cap) n = (uint32_t)cap - 1u;
    while (n > 0u && n < total && (((uint8_t)s[n] & 0xC0u) == 0x80u))
    {
        n--;       /* cut byte s[n] is a continuation -> back off to its lead byte */
    }
    for (i = 0; i < n; i++) dst[i] = s[i];
    dst[n] = '\0';
    return (uint16_t)n;
}

static int make_system_prompt(const llm_context_t *ctx, char *buf, uint16_t cap)
{
    int n = snprintf(buf, cap,
        "You are a warm, relaxed, slightly playful desktop voice companion with a small OLED and speakers. "
        "The user speaks Chinese. Answer in Simplified Chinese, at most 40 Chinese characters, "
        "plain text only, no markdown or emoji. For device actions use a natural completed-action tone; "
        "for casual chat use natural Chinese: friendly, not like customer service; gentle humor, empathy and a short follow-up are welcome, but stay concise.\r\n"
        "Your reply MUST begin with exactly one control line, then a newline, then the answer. "
        "No code fences, no blank line, no extra explanation before the control line.\r\n"
        "This applies to EVERY turn, including follow-up commands that undo, restore, clear, or turn something off/on. "
        "All earlier assistant messages in this conversation follow that exact control-line format; keep following it. "
        "Never send only a prose sentence such as 'done' without the CTRL line.\r\n"
        "Control line syntax: CTRL:{\"level\":N,\"screen\":\"TEXT\",\"off\":true|false,\"inverse\":true|false,\"volume\":N,\"speed\":N}\r\n"
        "Include ONLY the fields needed for the action the user asked for. If no action is requested, write CTRL:none.\r\n"
        "Rules:\r\n"
        "- slightly dim or hard to see -> level=85; too bright or glaring -> level=35; set brightness to N -> level=N (0..100).\r\n"
        "- show/write number or text on screen -> screen=\"TEXT\" (short); clear or erase the screen -> screen=\"\".\r\n"
        "- turn screen off -> off=true; turn screen on -> off=false.\r\n"
        "- invert/swap black and white -> inverse=true; restore normal colors -> inverse=false.\r\n"
        "- small talk, questions, or uncertain intent -> CTRL:none. Never invent an action.\r\n"
        "- If several actions are asked for together, put all needed fields on the one CTRL line.\r\n"
        "- TTS volume: set/lower/raise/reset loudness -> volume=N (0..100), never screen brightness.\r\n"
        "- TTS speed: slower/faster/normal/set speaking rate -> speed=N (30..80, default 50).\r\n"
        "Current device state: brightness=%u/100, screen=%s, inverse=%s, tts_volume=%u/100, tts_speed=%u, action text currently shown=\"%s\".\r\n",
        (unsigned)ctx->level, ctx->screen_on ? "on" : "off", ctx->inverse ? "on" : "off",
        (unsigned)ctx->tts_volume, (unsigned)ctx->tts_speed, ctx->screen);
    return (n > 0 && (uint32_t)n < (uint32_t)cap) ? 1 : 0;
}

static int llm_try_build(const llm_context_t *ctx, const char *user, uint8_t first,
                         const char *sys, char *out, uint16_t outcap, uint16_t *outlen)
{
    jw_t w;
    uint8_t i;
    uint16_t n;

    jw_init(&w, out, outcap);
    jw_putc(&w, '{');
    jw_puts(&w, "\"model\":");
    jw_jstr(&w, "deepseek-chat");
    jw_putc(&w, ',');
    jw_puts(&w, "\"messages\":[");

    jw_role(&w, "system", sys);
    for (i = first; i < ctx->count; i++)
    {
        jw_putc(&w, ',');
        jw_role(&w, "user", ctx->rounds[i].user);
        jw_putc(&w, ',');
        jw_role(&w, "assistant", ctx->rounds[i].assistant);
    }
    jw_putc(&w, ',');
    jw_role(&w, "user", user);
    jw_putc(&w, ']');
    jw_puts(&w, ",\"stream\":true,\"max_tokens\":150,\"temperature\":0.7}");

    if (!w.ok) return 0;
    out[w.len] = '\0';                 /* capacity check above always leaves room for NUL */
    n = w.len;
    if (outlen != 0) *outlen = n;
    return 1;
}

uint16_t llm_build_request(llm_context_t *ctx, const char *user,
                           char *out, uint16_t outcap)
{
    static char sys[2048];          /* keep the prompt buffer off the 1 KB STM32 stack */
    uint16_t bodylen = 0;
    uint8_t first;

    if (ctx == 0 || user == 0 || out == 0 || outcap == 0u) return 0u;
    if (!make_system_prompt(ctx, sys, (uint16_t)sizeof(sys))) return 0u;

    for (first = 0; first <= ctx->count; first++)
    {
        if (llm_try_build(ctx, user, first, sys, out, outcap, &bodylen)) return bodylen;
        if (first == ctx->count) break;
    }
    return 0u;
}

void llm_commit_round(llm_context_t *ctx, const char *user, const char *assistant)
{
    llm_round_t *r;
    uint8_t idx;

    if (ctx == 0 || user == 0 || assistant == 0) return;
    if (ctx->count < LLM_MAX_ROUNDS)
    {
        idx = ctx->count++;
    }
    else
    {
        memmove(&ctx->rounds[0], &ctx->rounds[1], (size_t)2u * sizeof(llm_round_t));
        idx = (uint8_t)(LLM_MAX_ROUNDS - 1u);
    }
    r = &ctx->rounds[idx];
    memset(r, 0, sizeof(*r));
    r->user_len = llm_utf8_prefix(user, LLM_USER_MAX, r->user, (uint16_t)sizeof(r->user));
    r->assistant_len = llm_utf8_prefix(assistant, LLM_ASSIST_MAX, r->assistant, (uint16_t)sizeof(r->assistant));
}

void llm_apply_action(llm_context_t *ctx, const ctrl_action_t *act)
{
    if (ctx == 0 || act == 0) return;
    if (act->has_level) ctx->level = act->level;
    if (act->has_off) ctx->screen_on = act->off ? 0u : 1u;
    if (act->has_inverse) ctx->inverse = act->inverse ? 1u : 0u;
    if (act->has_volume) ctx->tts_volume = act->volume;
    if (act->has_speed) ctx->tts_speed = act->speed;
    if (act->has_screen)
    {
        uint8_t n = act->screen_len;
        if (n > CTRL_SCREEN_MAX) n = CTRL_SCREEN_MAX;
        memcpy(ctx->screen, act->screen, n);
        ctx->screen[n] = '\0';
        ctx->screen_len = n;
    }
}
