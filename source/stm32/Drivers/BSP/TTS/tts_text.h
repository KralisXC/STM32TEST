/**
 * tts_text.h - M4 sentence splitting and iFlytek online TTS request builder.
 * Pure C so the splitter and JSON framing can be host-tested without audio.
 */
#ifndef __TTS_TEXT_H
#define __TTS_TEXT_H

#include <stdint.h>

#define TTS_TEXT_MAX 120u      /* <=120 UTF-8 bytes per sentence, including punctuation */

typedef struct
{
    const char *text;
    uint16_t len;
    uint16_t pos;
} tts_sentence_iter_t;

void tts_sentence_init(tts_sentence_iter_t *it, const char *text, uint16_t len);

/* Copies the next sentence (including its final punctuation) to out and
 * returns its byte length, or 0 when the text has been exhausted. */
uint16_t tts_sentence_next(tts_sentence_iter_t *it, char *out, uint16_t outcap);

/* Builds compact JSON, with data.text = base64(UTF-8 sentence).  Returns the
 * JSON byte length, or 0 if it does not fit or base64 fails. */
uint16_t tts_build_request(const char *appid, const char *utf8_text,
                           uint16_t text_len, uint8_t volume, uint8_t speed,
                           char *out, uint16_t outcap);

#endif
