#include "tts_text.h"
#include <stdio.h>
#include <string.h>
#include "b64.h"

static uint8_t utf8_len(uint8_t c)
{
    if (c < 0x80u) return 1u;
    if ((c & 0xE0u) == 0xC0u) return 2u;
    if ((c & 0xF0u) == 0xE0u) return 3u;
    if ((c & 0xF8u) == 0xF0u) return 4u;
    return 1u;
}

static int is_space(uint8_t c)
{
    return c == ' ' || c == '\r' || c == '\n' || c == '\t';
}

static int is_end_punct(const char *p, uint16_t rem)
{
    uint8_t c = (uint8_t)p[0];
    if (c == '.' || c == '!' || c == '?' || c == ';' || c == '\n') return 1;
    if (rem >= 3u)
    {
        if ((uint8_t)p[0] == 0xE3u && (uint8_t)p[1] == 0x80u && (uint8_t)p[2] == 0x82u)
            return 1; /* Chinese full stop */
        if ((uint8_t)p[0] == 0xEFu && (uint8_t)p[1] == 0xBCu &&
            ((uint8_t)p[2] == 0x81u || (uint8_t)p[2] == 0x9Fu || (uint8_t)p[2] == 0x9Bu))
            return 1; /* ! ? ; fullwidth */
    }
    return 0;
}

void tts_sentence_init(tts_sentence_iter_t *it, const char *text, uint16_t len)
{
    it->text = text;
    it->len = len;
    it->pos = 0;
}

uint16_t tts_sentence_next(tts_sentence_iter_t *it, char *out, uint16_t outcap)
{
    uint16_t n = 0;
    if (it == 0 || out == 0 || outcap < 8u) return 0;

    while (it->pos < it->len && is_space((uint8_t)it->text[it->pos])) it->pos++;
    while (it->pos < it->len)
    {
        uint8_t c = (uint8_t)it->text[it->pos];
        uint16_t clen = (uint8_t)utf8_len(c);
        if ((uint32_t)it->pos + clen > it->len) clen = 1u;

        /* Stop before another code point would exceed either the short
         * sentence limit or the caller's output buffer. */
        if (n + clen >= outcap || n + clen > TTS_TEXT_MAX) break;
        memcpy(&out[n], &it->text[it->pos], clen);
        n = (uint16_t)(n + clen);
        it->pos = (uint16_t)(it->pos + clen);
        if (is_end_punct(&out[n - clen], (uint16_t)(n >= clen ? clen : 0u)))
        {
            /* Consume trailing ASCII spaces and common quotes after punctuation. */
            while (it->pos < it->len)
            {
                uint8_t q = (uint8_t)it->text[it->pos];
                if (is_space(q) && q != '\n') { it->pos++; continue; }
                if ((q == '"' || q == '\'') && n + 1u < outcap && n + 1u <= TTS_TEXT_MAX)
                {
                    out[n++] = (char)q; it->pos++; continue;
                }
                break;
            }
            break;
        }
    }
    out[n] = '\0';
    return n;
}

uint16_t tts_build_request(const char *appid, const char *utf8_text,
                           uint16_t text_len, uint8_t volume, uint8_t speed,
                           char *out, uint16_t outcap)
{
    char b64[192];
    int blen;
    int n;
    if (appid == 0 || utf8_text == 0 || out == 0 || text_len == 0u || text_len > TTS_TEXT_MAX)
        return 0;
    blen = b64_encode((const uint8_t *)utf8_text, text_len, b64, sizeof(b64), 1);
    if (blen <= 0) return 0;
    n = snprintf(out, outcap,
        "{\"common\":{\"app_id\":\"%s\"},\"business\":{\"aue\":\"raw\","
        "\"auf\":\"audio/L16;rate=8000\",\"vcn\":\"xiaoyan\",\"tte\":\"UTF8\","
        "\"speed\":%u,\"volume\":%u,\"pitch\":50},\"data\":{\"status\":2,\"text\":\"%s\"}}",
        appid, (unsigned)speed, (unsigned)volume, b64);
    if (n <= 0 || n >= (int)outcap) return 0;
    return (uint16_t)n;
}
