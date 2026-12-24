#include "./SYSTEM/sys/sys.h"
#include "./SYSTEM/usart/usart.h"
#include "./SYSTEM/delay/delay.h"
#include "./BSP/LED/led.h"
#include "./BSP/OLED/oled.h"
#include "./BSP/KEY/key.h"
#include "./BSP/USART2/usart2.h"
#include "./BSP/COMM/frame.h"
#include "./BSP/CRYPTO/sha1.h"
#include "./BSP/CRYPTO/b64.h"
#include "./BSP/CRYPTO/rfc1123.h"
#include "./BSP/COMM/auth.h"
#include "./BSP/AUDIO/audio.h"
#include "./BSP/AUDIO/spk_stream.h"
#include "./BSP/TEXT/ui_text.h"
#include "./BSP/COMM/ctrl.h"
#include "./BSP/COMM/llm.h"
#include "./BSP/TTS/tts_text.h"
#include <stdio.h>
#include <string.h>

#define ECHO_LEN              512u              /* M1 self-test payload size */
#define LINK_TIMEOUT_MS       3000u
#define LINK_PING_PERIOD_MS   1000u

/* ---- M2 ASR tuning ---- */
#define ASR_FRAME_SAMPLES     160u              /* 160 samples x 16bit = 320 B = 10 ms @16 kHz */
#define ASR_AUTH_BUF          400u
#define ASR_WAIT_READY_MS     25000u            /* TLS connect + ws handshake can take several seconds */
#define ASR_MAX_LISTEN_MS     15000u            /* auto-stop while KEY0 still held */
#define ASR_WAIT_FINAL_MS     12000u            /* wait for final after ASR_STOP */
#define ASR_PARTIAL_UI_MS     200u              /* throttle partial refreshes while recording */
#define ASR_DRAIN_TIMEOUT_MS  10000u            /* flush credit-throttled tail after KEY0 release */
#define ASR_CREDIT_CAP        32u

/* ---- M3 LLM / CTRL tuning ---- */
#define LLM_AUTH_BUF          400u              /* also holds the 303 B TTS AUTH_HDR (auth_build_tts requires >=400 cap) */
#define LLM_FIRST_TIMEOUT_MS  40000u            /* WiFi/TLS/DeepSeek first content */
#define LLM_STALL_TIMEOUT_MS  20000u            /* max silence between LLM_DELTA frames */
#define LLM_TOTAL_TIMEOUT_MS  65000u            /* hard ceiling for one answer, including CTRL */
#define LLM_UI_REFRESH_MS     100u              /* throttle OLED redraws while tokens stream */
#define LLM_CTRL_LINE_MAX     255u
#define LLM_ANSWER_MAX        767u

/* ---- M4 TTS playback tuning ---- */
#define TTS_AUTH_BUF          400u
#define TTS_FIRST_AUDIO_MS    15000u           /* TLS + TTS first PCM/TTS_END */
#define TTS_STALL_MS          7000u            /* no downlink progress while mid-answer */
#define TTS_SENTENCE_MS       40000u           /* hard ceiling for one sentence */
#define TTS_DRAIN_QUIET_MS    55u              /* last DMA half deadline after ring empty */
#define TTS_START_PREBUFFER   6144u            /* 384 ms of 8 kHz/16-bit PCM before starting I2S DMA */
#define TTS_CREDIT_BATCH      1024u            /* 64 ms audio per credit batch (UART needs ~23 ms) */
#define M6_STM_BUILD          "M6-STM-2026-12-24-C-MUSIC"

/* ================================================================================================
 * Self test
 * ============================================================================================== */

static int s_st_pass = 0;
static int s_st_fail = 0;

static void hex_encode(const uint8_t *in, uint32_t len, char *out)
{
    static const char hx[] = "0123456789abcdef";
    uint32_t i;

    for (i = 0; i < len; i++)
    {
        out[i * 2]     = hx[(in[i] >> 4) & 0x0Fu];
        out[i * 2 + 1] = hx[in[i] & 0x0Fu];
    }
    out[len * 2] = '\0';
}

static void st_report(const char *name, int ok, const char *detail)
{
    if (ok)
    {
        s_st_pass++;
        printf("[SELF] %-22s OK\r\n", name);
    }
    else
    {
        s_st_fail++;
        printf("[SELF] %-22s FAIL  got: %s\r\n", name, (detail != 0) ? detail : "-");
    }
}

static void st_sha1(const char *name, const uint8_t *msg, uint32_t len, const char *expect)
{
    uint8_t dig[20];
    char hex[41];

    sha1(msg, len, dig);
    hex_encode(dig, 20, hex);
    st_report(name, strcmp(hex, expect) == 0, hex);
}

static void st_hmac(const char *name, const uint8_t *key, uint32_t klen,
                    const uint8_t *msg, uint32_t mlen, const char *expect)
{
    uint8_t mac[20];
    char hex[41];

    hmac_sha1(key, klen, msg, mlen, mac);
    hex_encode(mac, 20, hex);
    st_report(name, strcmp(hex, expect) == 0, hex);
}

static void st_rfc1123(const char *name, uint32_t epoch, const char *expect)
{
    char buf[32];

    rfc1123_format(epoch, buf, sizeof(buf));
    st_report(name, strcmp(buf, expect) == 0, buf);
}

static void self_test(void)
{
    static const uint8_t m_abc[]  = "abc";
    static const uint8_t m_long[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    static const uint8_t m_fox[]  = "The quick brown fox jumps over the lazy dog";
    static const uint8_t m_hi[]   = "Hi There";
    static const uint8_t k_jefe[] = "Jefe";                   /* RFC2202 #2 key (4 bytes) */
    static const uint8_t m_jefe[] = "what do ya want for nothing?";
    static const uint8_t m_c5[]   = "Test With Truncation";
    static const uint8_t m_c6[]   = "Test Using Larger Than Block-Size Key - Hash Key First";
    static const uint8_t m_c7[]   = "Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data";
    uint8_t k1[20], k3[20], k5[20], k6[80];
    uint8_t k4[25], d3[50], d4[50];
    uint8_t buf[FRAME_BUF_SIZE];
    uint8_t dig[20];
    uint8_t dec[32];
    char b[64], hex[41];
    int i, n;

    for (i = 0; i < 20; i++) { k1[i] = 0x0B; k3[i] = 0xAA; k5[i] = 0x0C; }
    for (i = 0; i < 80; i++) k6[i] = 0xAA;
    for (i = 0; i < 25; i++) k4[i] = (uint8_t)(i + 1);      /* 0x01..0x19 */
    for (i = 0; i < 50; i++) { d3[i] = 0xDD; d4[i] = 0xCD; }

    /* ---- SHA-1 (RFC 3174 / FIPS 180-1) ---- */
    st_sha1("SHA1(\"\")",        (const uint8_t *)"", 0, "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    st_sha1("SHA1(\"abc\")",     m_abc,  3, "a9993e364706816aba3e25717850c26c9cd0d89d");
    st_sha1("SHA1(2-block)",     m_long, 56, "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
    st_sha1("SHA1(fox)",         m_fox, 43, "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12");

    /* ---- HMAC-SHA1 (RFC 2202 #1..#7) ---- */
    st_hmac("HMAC-SHA1 RFC2202 #1", k1, 20, m_hi, 8, "b617318655057264e28bc0b6fb378c8ef146be00");
    st_hmac("HMAC-SHA1 RFC2202 #2", k_jefe, 4, m_jefe, 28, "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    st_hmac("HMAC-SHA1 RFC2202 #3", k3, 20, d3, 50, "125d7342b9ac11cd91a39af48aa17b4f63f175d3");
    st_hmac("HMAC-SHA1 RFC2202 #4", k4, 25, d4, 50, "4c9007f4026250c6bc8414f9bf50c86c2d7235da");
    st_hmac("HMAC-SHA1 RFC2202 #5", k5, 20, m_c5, 20, "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04");
    st_hmac("HMAC-SHA1 RFC2202 #6", k6, 80, m_c6, 54, "aa4ae5e15272d00e95705637ce8a3b55ed402112");
    st_hmac("HMAC-SHA1 RFC2202 #7", k6, 80, m_c7, 73, "e8e99d0f45237d786d6bbaa7965c7808bbff1a91");

    /* ---- Base64 ---- */
    n = b64_encode((const uint8_t *)"f", 1, b, sizeof(b), 1);
    st_report("B64 enc \"f\" padded", (n == 4 && strcmp(b, "Zg==") == 0), b);
    n = b64_encode((const uint8_t *)"f", 1, b, sizeof(b), 0);
    st_report("B64 enc \"f\" unpadded", (n == 2 && strcmp(b, "Zg") == 0), b);
    n = b64_encode((const uint8_t *)"foobar", 6, b, sizeof(b), 1);
    st_report("B64 enc \"foobar\"", (n == 8 && strcmp(b, "Zm9vYmFy") == 0), b);
    n = b64_decode("Zm9vYmFy", 8, dec, sizeof(dec));
    st_report("B64 dec \"foobar\"", (n == 6 && memcmp(dec, "foobar", 6) == 0), "decode");
    n = b64_decode("Zg==", 4, dec, sizeof(dec));
    st_report("B64 dec padded \"f\"", (n == 1 && dec[0] == 'f'), "decode");
    n = b64_decode("Zg", 2, dec, sizeof(dec));
    st_report("B64 dec unpadded \"f\"", (n == 1 && dec[0] == 'f'), "decode");

    /* RFC2202 #2 digest -> Base64, the exact form sent in an iFlytek authorization */
    hmac_sha1(k_jefe, 4, m_jefe, 28, dig);
    hex_encode(dig, 20, hex);
    b64_encode(dig, 20, b, sizeof(b), 1);
    st_report("HMAC#2 -> Base64", strcmp(b, "7/zfauXrL6LSdBbV8YTfnCWafHk=") == 0, b);

    /* ---- RFC1123 UTC date ---- */
    st_rfc1123("DATE epoch 0",       0u,          "Thu, 01 Jan 1970 00:00:00 GMT");
    st_rfc1123("DATE 784111777",     784111777u,  "Sun, 06 Nov 1994 08:49:37 GMT");
    st_rfc1123("DATE leap 2000",     951782400u,  "Tue, 29 Feb 2000 00:00:00 GMT");
    st_rfc1123("DATE 1700000000",    1700000000u, "Tue, 14 Nov 2023 22:13:20 GMT");
    st_rfc1123("DATE year 2100",     4102444800u, "Fri, 01 Jan 2100 00:00:00 GMT");

    /* ---- Frame protocol ---- */
    {
        static const uint8_t pat[] = "123456789";
        uint8_t crc = frame_crc8(pat, 9);
        sprintf(b, "%02x", (unsigned)crc);
        st_report("CRC8 check 0xF4", crc == 0xF4u, b);
    }
    {
        static const uint8_t ping_expect[] = { 0xA5, 0x5A, 0x51, 0x00, 0x00, 0x4F };
        n = frame_encode(FRAME_TYPE_PING, 0, 0, buf, sizeof(buf));
        st_report("FRAME encode PING", (n == 6 && memcmp(buf, ping_expect, 6) == 0),
                  (n > 0) ? hex_encode(buf, (uint32_t)n, hex), hex : "err");
    }
    {
        frame_parser_t p;
        frame_t f;
        uint8_t out[FRAME_BUF_SIZE];
        int total, k, got = 0;

        frame_parser_reset(&p);
        total = frame_encode(FRAME_TYPE_PING, 0, 0, buf, sizeof(buf));
        for (k = 0; k < total; k++) got = frame_parser_feed(&p, buf[k], &f);
        st_report("FRAME parse PING", (got == 1 && f.type == FRAME_TYPE_PING && f.len == 0), "parse");

        /* 512-byte payload round-trip */
        for (k = 0; k < (int)ECHO_LEN; k++) out[k] = (uint8_t)((k * 7 + 3) & 0xFF);
        total = frame_encode(FRAME_TYPE_ECHO_REQ, out, ECHO_LEN, buf, sizeof(buf));
        got = 0;
        for (k = 0; k < total; k++) got = frame_parser_feed(&p, buf[k], &f);
        st_report("FRAME roundtrip 512B",
                  (total == 518 && got == 1 && f.type == FRAME_TYPE_ECHO_REQ && f.len == ECHO_LEN &&
                   memcmp(f.data, out, ECHO_LEN) == 0), "roundtrip");

        /* corrupted CRC must be rejected, then the next good frame still parsed */
        buf[7] ^= 0xFFu;
        got = 0;
        for (k = 0; k < total; k++) got |= frame_parser_feed(&p, buf[k], &f);
        st_report("FRAME reject bad CRC", (got == 0 && p.err_count == 1), "reject");
    }
}

/* ================================================================================================
 * Link state (same protocol as M1)
 * ============================================================================================== */

typedef enum { LINK_WAIT_READY = 0, LINK_UP } link_state_t;

static link_state_t     s_link = LINK_WAIT_READY;
static frame_parser_t   s_parser;
static frame_t          s_frame;
static uint8_t          s_tx[FRAME_BUF_SIZE];

static uint32_t s_last_rx_tick = 0;
static uint32_t s_last_time_req = 0;
static uint32_t s_time_req_tries = 0;
static uint32_t s_next_ping = 0;
static uint32_t s_ping_tick = 0;
static uint32_t s_last_rtt = 0;
static uint8_t  s_ping_pending = 0;
static uint32_t s_last_wait_print = 0;
static uint32_t s_last_stats = 0;

static uint32_t s_frames_rx = 0;
static uint32_t s_ping_tx = 0;
static uint32_t s_pong_rx = 0;
static uint32_t s_status_rx = 0;
static uint32_t s_time_syncs = 0;
static uint32_t s_epoch = 0;
static uint32_t s_epoch_tick = 0;
static uint8_t  s_epoch_valid = 0;
static uint32_t s_boot_tick = 0;
static uint32_t s_down_events = 0;
static uint32_t s_up_events = 0;

static uint32_t current_epoch(void)
{
    if (!s_epoch_valid) return 0;
    return s_epoch + ((HAL_GetTick() - s_epoch_tick) / 1000u);
}

static int link_send(uint8_t type, const uint8_t *payload, uint16_t len)
{
    int n = frame_encode(type, payload, len, s_tx, sizeof(s_tx));
    if (n < 0) return 0;
    usart2_send(s_tx, (uint16_t)n);
    return 1;
}

/* ================================================================================================
 * ASR state machine + OLED UI
 * ============================================================================================== */

typedef enum { ASR_IDLE = 0, ASR_WAIT_READY, ASR_LISTEN, ASR_DRAIN, ASR_WAIT_FINAL } asr_state_t;

static asr_state_t s_asr = ASR_IDLE;
static uint8_t     s_auth_req[ASR_AUTH_BUF];
static int16_t     s_pcm_acc[ASR_FRAME_SAMPLES];
static uint16_t    s_pcm_fill = 0;
static uint32_t    s_t_state = 0;
static uint32_t    s_sent_frames = 0;
static uint32_t    s_sent_samples = 0;
static uint16_t    s_audio_credits = 0;  /* E->S AUDIO_CREDIT tokens: allowed in-flight AUDIO_UP frames */
static uint32_t    s_pcm_peak = 0;       /* mic diagnostics: peak |sample| since LISTEN */
static uint64_t    s_pcm_sq = 0;         /* mic diagnostics: sum of x^2 since LISTEN */
static char        s_asr_text[FRAME_MAX_PAYLOAD + 1u];
static uint8_t     s_text_dirty = 0;
static uint32_t    s_last_partial_ui = 0;

/* events raised by handle_frame(), consumed in the main loop */
static uint8_t     s_ev_ready = 0;
static uint8_t     s_ev_final = 0;
static uint8_t     s_ev_err = 0;
static uint8_t     s_err_code = 0;
static char        s_err_msg[100];
static uint32_t    s_err_events = 0;

/* UI titles (all glyphs verified present in zhfont.c) */
static const char UI_TITLE_IDLE[]     = "\345\276\205\346\234\272";
static const char UI_TITLE_CONNECT[]  = "\346\255\243\345\234\250\350\277\236\346\216\245\342\200\246";
static const char UI_TITLE_LISTEN[]   = "\345\275\225\351\237\263\344\270\255\342\200\246";
static const char UI_TITLE_RECOG[]    = "\350\257\206\345\210\253\344\270\255\342\200\246";
static const char UI_TITLE_EMPTY[]    = "\346\234\252\350\257\206\345\210\253\345\210\260\350\257\255\351\237\263";
static const char UI_TITLE_CANCEL[]   = "\345\267\262\345\217\226\346\266\210";
static const char UI_TITLE_WAIT_TIME[] = "\347\255\211\345\276\205\346\240\241\346\227\266";
static const char UI_TITLE_WAIT_GW[]  = "\347\255\211\345\276\205\347\275\221\345\205\263";
static const char UI_TITLE_CONNFAIL[] = "\350\277\236\346\216\245\345\244\261\350\264\245";
static const char UI_TITLE_NOWIFI[]   = "\346\227\240\347\275\221\347\273\234";
static const char UI_TITLE_AUTHFAIL[] = "\351\211\264\346\235\203\345\244\261\350\264\245";
static const char UI_TITLE_NOQUOTA[]  = "\351\242\235\345\272\246\344\270\215\350\266\263";
static const char UI_TITLE_REQFAIL[]  = "\350\257\267\346\261\202\345\244\261\350\264\245";
static const char UI_TITLE_TIMEOUT[]  = "\350\257\206\345\210\253\350\266\205\346\227\266";
static const char UI_BODY_HOLD[]      = "\346\214\211\344\275\217KEY0\350\257\264\350\257\235";
static const char UI_BODY_PLEASE[]    = "\350\257\267\347\250\215\345\200\231\342\200\246";
static const char UI_BODY_RELEASE[]   = "\346\235\276\345\274\200\345\217\221\351\200\201";

/* ---- M3 LLM titles ---- */
static const char UI_TITLE_THINK[]    = "\346\200\235\350\200\203\344\270\255\342\200\246";       /* 思考中... */
static const char UI_TITLE_ANSWER[]   = "\345\233\236\347\255\224\344\270\255\342\200\246";       /* 回答中... */
static const char UI_TITLE_DONE[]     = "\345\233\236\347\255\224\345\256\214\346\210\220";       /* 回答完成 */
static const char UI_TITLE_NETTIME[]  = "\350\257\267\346\261\202\350\266\205\346\227\266";       /* 请求超时 */

static void llm_chat_begin(void);
static uint8_t music_voice_command(const char *text);
static void music_stop(const char *why);
static void music_tick(void);

static char s_ui_title[40];
static char s_ui_body[FRAME_MAX_PAYLOAD + 1u];
static char s_ui_drawn_title[40];
static char s_ui_drawn_body[FRAME_MAX_PAYLOAD + 1u];
static uint8_t s_ui_drawn_valid = 0;
static uint8_t s_display_blank = 0;            /* CTRL screen="" cleared until next user turn */
static uint8_t s_overlay_active = 0;            /* CTRL screen="TEXT" occupies row 3 */
static char s_overlay[CTRL_SCREEN_MAX + 1u];
static uint8_t s_temp_wake = 0;                 /* physically awake only for this interaction/turn */
static uint32_t s_temp_wake_min_until = 0;      /* keep an invalid-key hint visible briefly */
static uint8_t s_toast_active = 0;              /* transient title, does not change semantic UI/context */
static char s_toast_title[40];
static uint32_t s_toast_until = 0;

/* M5 transient title: visible feedback without destroying the saved answer/title. */
static const char UI_TOAST_WAIT[]     = "\350\257\267\345\205\210\345\220\254\345\256\214";       /* 请先听完 */
static const char UI_TOAST_REPLAY[]   = "\346\255\243\345\234\250\351\207\215\346\222\255";       /* 正在重播 */
static const char UI_TOAST_NOREPLAY[] = "\346\232\202\346\227\240\345\217\257\351\207\215\346\222\255\345\233\236\347\255\224"; /* 暂无可重播回答 */

/* M3: s_ui_title/s_ui_body hold the semantic UI state; the physical OLED is
 * redrawn only when those change.  A screen action can reserve the bottom row. */
static void ui_render(void)
{
    if (s_display_blank) return;
    const char *shown_title = s_toast_active ? s_toast_title : s_ui_title;
    if (!s_ui_drawn_valid || strcmp(s_ui_drawn_title, shown_title) != 0)
    {
        ui_text_draw_wrapped(0u, 1u, shown_title, 0u);
        oled_refresh_gram_area(0u, 127u, 0u, 1u);
        strcpy(s_ui_drawn_title, shown_title);
        s_ui_drawn_valid = 0;
    }
    if (!s_ui_drawn_valid || strcmp(s_ui_drawn_body, s_ui_body) != 0)
    {
        uint8_t rows = s_overlay_active ? 2u : 3u;
        ui_text_draw_wrapped(1u, rows, s_ui_body, 1u);
        if (s_overlay_active) ui_text_draw_wrapped(3u, 1u, s_overlay, 0u);
        oled_refresh_gram_area(0u, 127u, 2u, 7u);
        strcpy(s_ui_drawn_body, s_ui_body);
    }
    s_ui_drawn_valid = 1;
}

static void ui_invalidate(void)
{
    s_ui_drawn_valid = 0;
    ui_render();
}

static void ui_restore_after_clear(void)
{
    if (s_display_blank)
    {
        s_display_blank = 0;
        ui_invalidate();
    }
}

static void ui_show(const char *title, const char *body)
{
    if (title == 0) title = "";
    if (body == 0) body = "";

    strncpy(s_ui_title, title, sizeof(s_ui_title) - 1u);
    s_ui_title[sizeof(s_ui_title) - 1u] = '\0';
    strncpy(s_ui_body, body, sizeof(s_ui_body) - 1u);
    s_ui_body[sizeof(s_ui_body) - 1u] = '\0';
    ui_render();
}

static void ui_body(const char *body)
{
    if (body == 0) body = "";
    strncpy(s_ui_body, body, sizeof(s_ui_body) - 1u);
    s_ui_body[sizeof(s_ui_body) - 1u] = '\0';
    ui_render();
}

static void ui_toast_show(const char *title, uint32_t ms)
{
    if (title == 0) return;
    strncpy(s_toast_title, title, sizeof(s_toast_title) - 1u);
    s_toast_title[sizeof(s_toast_title) - 1u] = '\0';
    s_toast_active = 1u;
    s_toast_until = HAL_GetTick() + ms;
    ui_invalidate();
}

static void ui_toast_clear(void)
{
    if (!s_toast_active) return;
    s_toast_active = 0u;
    ui_invalidate();
}

static void ui_toast_poll(void)
{
    if (s_toast_active && (int32_t)(HAL_GetTick() - s_toast_until) >= 0) ui_toast_clear();
}

/* Logical screen-off stays off across turns.  A KEY0/WK_UP interaction may
 * wake the panel temporarily; it is switched off again only when the whole
 * interaction (including TTS/toast) is idle, unless the user asked to turn on. */
static void ui_temp_wake_enable(void)
{
    if (s_temp_wake) return;
    s_temp_wake = 1u;
    s_temp_wake_min_until = HAL_GetTick() + 1500u;
    oled_display_on();
    LED0(1);
    s_ui_drawn_valid = 0u;
    ui_invalidate();
}

static void ui_temp_wake_finish(uint8_t logical_screen_on)
{
    if (!s_temp_wake) return;
    s_temp_wake = 0u;
    if (!logical_screen_on)
    {
        oled_display_off();
        LED0(0);
    }
}

static const char *err_title(uint8_t code)
{
    switch (code)
    {
    case FRAME_STATUS_WIFI_DOWN: return UI_TITLE_NOWIFI;
    case FRAME_STATUS_AUTH_FAIL: return UI_TITLE_AUTHFAIL;
    case FRAME_STATUS_NO_QUOTA:  return UI_TITLE_NOQUOTA;
    case FRAME_STATUS_TIMEOUT:   return UI_TITLE_TIMEOUT;
    default:                     return UI_TITLE_REQFAIL;
    }
}

static void asr_sync_events_clear(void)
{
    s_ev_ready = 0;
    s_ev_final = 0;
    s_ev_err = 0;
}

static void asr_begin(void)
{
    uint32_t now = HAL_GetTick();
    int n = auth_build_asr(current_epoch(), s_auth_req, sizeof(s_auth_req));
    if (n <= 0)
    {
        printf("[ASR] auth_build_asr failed\r\n");
        ui_show(UI_TITLE_REQFAIL, UI_BODY_PLEASE);
        return;
    }

    asr_sync_events_clear();
    s_asr_text[0] = '\0';
    s_text_dirty = 0;
    s_pcm_fill = 0;
    s_audio_credits = 0;                           /* credits belong to one ASR session */

    printf("[ASR] session start: AUTH_HDR=%d B (svc=%u) epoch=%lu + ASR_START\r\n",
           n, (unsigned)s_auth_req[0], (unsigned long)current_epoch());
    if (!link_send(FRAME_TYPE_AUTH_HDR, s_auth_req, (uint16_t)n) ||
        !link_send(FRAME_TYPE_ASR_START, 0, 0))
    {
        printf("[ASR] send AUTH/ASR_START failed\r\n");
        ui_show(UI_TITLE_REQFAIL, UI_BODY_PLEASE);
        return;
    }
    s_asr = ASR_WAIT_READY;
    s_t_state = now;
    /* Keep this explicit while TLS/WS connects: the microphone only starts at
     * ASR_READY.  Releasing during this state makes the first LISTEN poll see
     * KEY0 already up and produces an empty 0 ms recording. */
    ui_show(UI_TITLE_CONNECT, UI_BODY_HOLD);
}

static void asr_enter_listen(void)
{
    uint32_t now = HAL_GetTick();
    if (KEY0 != 0)
    {
        /* The user let go during TLS/WS connect, before the microphone existed.
         * Do not open a 0 ms recording (old behaviour: frames=1 -> empty FINAL). */
        printf("[ASR] READY but KEY0 already released -> cancel empty turn (hold until OLED shows recording)\r\n");
        link_send(FRAME_TYPE_ASR_STOP, 0, 0);
        s_asr = ASR_IDLE;
        ui_show(UI_TITLE_CANCEL, UI_BODY_HOLD);
        return;
    }
    /* M6 turn-taking cue: beep first, let it finish, then open microphone so
     * the cue itself is not captured. Frequency 1000Hz=start. */
    printf("[M6] cue start tone 1000Hz/96ms, then mic_start\r\n");
    spk_cue_tone(1000u, 96u);
    mic_start();                                   /* resets ring + starts circular DMA */
    s_pcm_fill = 0;
    s_sent_frames = 0;
    s_sent_samples = 0;
    s_audio_credits = 0;                           /* gateway sends a fresh window with ASR_READY */
    s_pcm_peak = 0;
    s_pcm_sq = 0;
    s_last_partial_ui = now;
    s_asr = ASR_LISTEN;
    s_t_state = now;
    printf("[ASR] gateway READY -> mic_start, LISTEN (PCM 16k/16bit mono, 320 B / 10 ms)\r\n");
    ui_show(UI_TITLE_LISTEN, UI_BODY_RELEASE);
}

static uint32_t isqrt32(uint32_t x)
{
    uint32_t r = 0;
    uint32_t b = 1u << 30;
    while (b > x) b >>= 2;
    while (b != 0)
    {
        if (x >= r + b)
        {
            x -= r + b;
            r = (r >> 1) + b;
        }
        else
        {
            r >>= 1;
        }
        b >>= 2;
    }
    return r;
}

/* KEY0 released (or max duration): stop the microphone now, but keep draining
 * already captured PCM from the 512 ms ring while credits allow.  ASR_STOP is
 * sent only after every full 160-sample frame has been handed to the gateway. */
static void asr_stop_capture(void)
{
    uint32_t now = HAL_GetTick();
    if (s_asr != ASR_LISTEN) return;
    mic_stop();
    /* M6 cue after the microphone is off: lower 500Hz tone distinguishes the
     * release from the start beep and cannot contaminate the recording. */
    spk_cue_tone(500u, 96u);
    now = HAL_GetTick();
    s_asr = ASR_DRAIN;
    s_t_state = now;
    printf("[ASR] capture stopped: draining PCM ring (credits=%u, pending=%u samples, ring overflow=%lu)\r\n",
           (unsigned)s_audio_credits, (unsigned)s_pcm_fill, (unsigned long)mic_pcm_dropped());
    ui_show(UI_TITLE_RECOG, (s_asr_text[0] != '\0') ? s_asr_text : UI_BODY_PLEASE);
}

static void asr_finish_sending(void)
{
    uint32_t now = HAL_GetTick();
    uint32_t rms = 0;
    if (s_sent_samples > 0u) rms = isqrt32((uint32_t)(s_pcm_sq / (uint64_t)s_sent_samples));
    printf("[ASR] stop: frames=%lu samples=%lu dropped=%lu peak=%lu rms=%lu credits=%u -> ASR_STOP\r\n",
           (unsigned long)s_sent_frames, (unsigned long)s_sent_samples,
           (unsigned long)mic_pcm_dropped(), (unsigned long)s_pcm_peak, (unsigned long)rms,
           (unsigned)s_audio_credits);
    s_pcm_fill = 0;                    /* a final <160-sample remainder is not a complete frame */
    s_audio_credits = 0;
    link_send(FRAME_TYPE_ASR_STOP, 0, 0);
    s_asr = ASR_WAIT_FINAL;
    s_t_state = now;
    ui_show(UI_TITLE_RECOG, (s_asr_text[0] != '\0') ? s_asr_text : UI_BODY_PLEASE);
}

/* WK_UP / failure: drop back to IDLE. Sends ASR_STOP so the gateway closes its session. */
static void asr_cancel(void)
{
    uint8_t was = (uint8_t)s_asr;
    if (s_asr == ASR_LISTEN)
    {
        mic_stop();
    }
    if (s_asr != ASR_IDLE)
    {
        link_send(FRAME_TYPE_ASR_STOP, 0, 0);
    }
    s_asr = ASR_IDLE;
    s_pcm_fill = 0;
    s_audio_credits = 0;
    s_text_dirty = 0;
    s_asr_text[0] = '\0';
    asr_sync_events_clear();
    printf("[ASR] cancel/fail: state %u -> IDLE\r\n", (unsigned)was);
    ui_show(UI_TITLE_CANCEL, UI_BODY_HOLD);
}

/* Pull live partial text into the OLED (throttled during LISTEN, immediate in WAIT_FINAL). */
static void asr_refresh_partial(uint32_t now)
{
    if (s_text_dirty == 0 || s_asr_text[0] == '\0') return;
    if (s_asr == ASR_WAIT_FINAL)
    {
        s_text_dirty = 0;
        ui_body(s_asr_text);
    }
    else if (s_asr == ASR_LISTEN && (now - s_last_partial_ui) >= ASR_PARTIAL_UI_MS)
    {
        s_text_dirty = 0;
        s_last_partial_ui = now;
        ui_body(s_asr_text);
    }
}

/* Consume the flags raised by handle_frame(). Runs in the main loop, never from an ISR. */
static void asr_process_events(void)
{
    uint32_t now = HAL_GetTick();

    if (s_ev_ready)
    {
        s_ev_ready = 0;
        if (s_asr == ASR_WAIT_READY)
        {
            asr_enter_listen();
        }
        else
        {
            printf("[ASR] stale ASR_READY ignored (state=%u)\r\n", (unsigned)s_asr);
        }
    }

    if (s_ev_err)
    {
        s_ev_err = 0;
        s_err_events++;
        printf("[ASR] gateway error: code=%u msg=%s\r\n", (unsigned)s_err_code, s_err_msg);
        if (s_asr != ASR_IDLE)
        {
            if (s_asr == ASR_LISTEN) mic_stop();
            s_asr = ASR_IDLE;
            s_pcm_fill = 0;
            s_audio_credits = 0;
            s_text_dirty = 0;
            s_ev_final = 0;
            ui_show(err_title(s_err_code), s_err_msg);
        }
    }

    if (s_ev_final)
    {
        s_ev_final = 0;
        if (s_asr == ASR_LISTEN)
        {
            mic_stop();
            s_pcm_fill = 0;
        }
        if (s_asr == ASR_LISTEN || s_asr == ASR_DRAIN || s_asr == ASR_WAIT_FINAL)
        {
            s_asr = ASR_IDLE;
            s_audio_credits = 0;
            s_text_dirty = 0;
            if (s_asr_text[0] != '\0')
            {
                printf("[ASR] FINAL text=%s\r\n", s_asr_text);
                if (!music_voice_command(s_asr_text))
                    llm_chat_begin();            /* M3: ASR final feeds the LLM turn */
            }
            else
            {
                printf("[ASR] FINAL empty\r\n");
                ui_show(UI_TITLE_EMPTY, UI_BODY_HOLD);
            }
        }
        else
        {
            printf("[ASR] stale ASR_FINAL ignored (state=%u) len=%u\r\n", (unsigned)s_asr, (unsigned)s_frame.len);
        }
    }

    asr_refresh_partial(now);
}

/* Stream one 10 ms PCM frame per credit.  Credits come from the gateway only
 * after it consumed the previous frame from its UART ring.  Keeping at most a
 * small window in flight stops the blocking BearSSL writes from overflowing
 * the 4096-byte ESP RX buffer (the cause of earlier lost audio/ASR errors). */
static void asr_pump_audio(void)
{
    if (s_asr != ASR_LISTEN && s_asr != ASR_DRAIN) return;

    if (s_pcm_fill < ASR_FRAME_SAMPLES)
    {
        uint16_t got = mic_pcm_read(&s_pcm_acc[s_pcm_fill], (uint16_t)(ASR_FRAME_SAMPLES - s_pcm_fill));
        s_pcm_fill = (uint16_t)(s_pcm_fill + got);
    }
    if (s_pcm_fill == ASR_FRAME_SAMPLES)
    {
        uint16_t i;
        uint32_t peak = 0;
        if (s_audio_credits == 0u) return;          /* hold this full frame until the ESP has room */
        for (i = 0; i < ASR_FRAME_SAMPLES; i++)
        {
            int32_t v = s_pcm_acc[i];
            if (v < 0) v = -v;
            if ((uint32_t)v > peak) peak = (uint32_t)v;
            s_pcm_sq += (uint64_t)((int64_t)s_pcm_acc[i] * (int64_t)s_pcm_acc[i]);
        }
        if (peak > s_pcm_peak) s_pcm_peak = peak;
        /* Raw 16 kHz / signed 16-bit little-endian mono PCM, exactly the
         * original M2 uplink quality.  Transport now has a larger TCP send
         * window on the ESP side so the full 32 KB/s payload can stream. */
        if (link_send(FRAME_TYPE_AUDIO_UP, (const uint8_t *)s_pcm_acc,
                      (uint16_t)(ASR_FRAME_SAMPLES * 2u)))
        {
            s_audio_credits--;
            s_sent_frames++;
            s_sent_samples += ASR_FRAME_SAMPLES;
        }
        s_pcm_fill = 0;
        return;
    }
    /* ASR_DRAIN only: mic DMA is stopped and the ring returned fewer samples
     * than needed to complete a frame, so every captured full frame was sent. */
    if (s_asr == ASR_DRAIN) asr_finish_sending();
}

/* ================================================================================================
 * M3 LLM state: request -> streaming DELTA -> CTRL first line -> answer/context
 *
 * The ESP only proxies HTTPS.  All prompt/context building, control parsing,
 * display actions and state transitions happen here on the STM32.
 * ============================================================================================== */

typedef enum { CHAT_IDLE = 0, CHAT_WAIT_LLM, CHAT_STREAM_LLM } chat_state_t;

static chat_state_t s_chat = CHAT_IDLE;
static llm_context_t s_llm_ctx;                  /* three completed rounds + device state */
/* LLM request/control-history scratch and TTS playback are strictly
 * sequential (TTS only starts after LLM_DONE committed the round).  Alias
 * them into one 8 KB scratch union so playback gets 8192 B (512 ms at
 * 8k/16) instead of only the 4096 B request buffer, without increasing RAM
 * to 12 KB.  LLM fields survive until commit; TTS overwrites them only after
 * llm_process_events has finished the turn. */
#define TTS_RING_BYTES 8192u
static union {
    uint8_t tts_ring[TTS_RING_BYTES];
    struct {
        char req[LLM_REQ_BUF_SIZE];
        char ctrl_history[LLM_CTRL_LINE_MAX + 1u];
        char assistant_history[LLM_ASSIST_MAX + 1u];
    } llm;
} s_scratch;
#define s_llm_req             (s_scratch.llm.req)
#define s_llm_ctrl_history    (s_scratch.llm.ctrl_history)
#define s_llm_assistant_history (s_scratch.llm.assistant_history)
#define s_tts_ring            (s_scratch.tts_ring)

/* ---- M6 music box: tiny monophonic triangle-wave synth, 8 kHz / 16-bit.
 * Only pitch/duration bytes live in Flash and it reuses the existing 8 KB
 * playback ring + I2S DMA.  It runs only while ASR/LLM/TTS are idle. */
#define MUSIC_Q_SAMPLES 3600u   /* 450 ms quarter note at 8 kHz */
typedef struct { uint8_t song, idx, active; uint16_t freq, remain, total; uint32_t phase; } music_state_t;
static music_state_t s_mus;
static int16_t s_mus_pcm[64];  /* 8 ms synthesis chunk */
static const uint16_t s_mus_freq[10] = {262,294,330,349,392,440,494,523,587,659};
#define MU(units,note) ((uint16_t)(((units)<<8) | (note)))
static const uint16_t s_song_twinkle[] = {
    MU(1,60),MU(1,60),MU(1,67),MU(1,67),MU(1,69),MU(1,69),MU(2,67),
    MU(1,65),MU(1,65),MU(1,64),MU(1,64),MU(1,62),MU(1,62),MU(2,60),
    MU(1,67),MU(1,67),MU(1,65),MU(1,65),MU(1,64),MU(1,64),MU(2,62),
    MU(1,67),MU(1,67),MU(1,65),MU(1,65),MU(1,64),MU(1,64),MU(2,62),
    MU(1,60),MU(1,60),MU(1,67),MU(1,67),MU(1,69),MU(1,69),MU(2,67),
    MU(1,65),MU(1,65),MU(1,64),MU(1,64),MU(1,62),MU(1,62),MU(2,60)
};
static const uint16_t s_song_ode[] = {
    MU(1,64),MU(1,64),MU(1,65),MU(1,67),MU(1,67),MU(1,65),MU(1,64),MU(1,62),
    MU(1,60),MU(1,60),MU(1,62),MU(1,64),MU(1,64),MU(2,62),MU(1,62),
    MU(1,64),MU(1,64),MU(1,65),MU(1,67),MU(1,67),MU(1,65),MU(1,64),MU(1,62),
    MU(1,60),MU(1,60),MU(1,62),MU(1,64),MU(2,62),MU(2,60)
};
static const char *const s_song_names[2] = {"TWINKLE", "ODE TO JOY"};
static void music_load_note(void)
{
    const uint16_t *song = (s_mus.song == 0u) ? s_song_twinkle : s_song_ode;
    uint16_t cnt = (s_mus.song == 0u) ? (uint16_t)(sizeof(s_song_twinkle)/2u) : (uint16_t)(sizeof(s_song_ode)/2u);
    uint16_t e;
    if (s_mus.idx >= cnt) s_mus.idx = 0u;
    e = song[s_mus.idx++];
    s_mus.freq = s_mus_freq[(e & 0xFFu) - 60u];
    s_mus.total = (uint16_t)((e >> 8) * MUSIC_Q_SAMPLES);
    s_mus.remain = s_mus.total;
    s_mus.phase = 0u;
}
static uint8_t music_fill(void)
{
    uint8_t n = 0u;
    if (!s_mus.active) return 0u;
    while (spk_stream_queued() < 6144u)
    {
        uint8_t i;
        for (i = 0u; i < 64u; i++)
        {
            int32_t tri, amp = 6000;
            uint16_t elapsed;
            uint8_t p;
            if (s_mus.remain == 0u) music_load_note();
            elapsed = (uint16_t)(s_mus.total - s_mus.remain);
            p = (uint8_t)(s_mus.phase >> 24);
            tri = (p < 128u) ? (-6000 + (int32_t)p * 12000 / 127) : (6000 - (int32_t)(p - 128u) * 12000 / 127);
            /* Soft attack/release removes clicks at note boundaries. */
            if (elapsed < 64u) amp = amp * elapsed / 64;
            if (s_mus.remain < 128u) amp = amp * s_mus.remain / 128;
            s_mus_pcm[i] = (int16_t)(tri * amp / 6000);
            s_mus.phase += (uint32_t)s_mus.freq * 536871u;
            s_mus.remain--;
        }
        if (spk_stream_write((const uint8_t *)s_mus_pcm, (uint16_t)sizeof(s_mus_pcm)) != sizeof(s_mus_pcm)) break;
        n++;
    }
    return n;
}
static void music_start(uint8_t song)
{
    if (s_asr != ASR_IDLE || s_chat != CHAT_IDLE) return;
    if (song > 1u) song = 0u;
    spk_stream_stop();
    if (spk_stream_init(s_tts_ring, (uint16_t)sizeof(s_tts_ring)) == 0u) return;
    memset(&s_mus, 0, sizeof(s_mus));
    s_mus.song = song;
    s_mus.active = 1u;
    music_load_note();
    music_fill();
    spk_stream_start();
    ui_show("MUSIC BOX", s_song_names[song]);
    printf("[M6] music start: %s, low-pass style triangle 8k mono, loop=1\r\n", s_song_names[song]);
}
static void music_stop(const char *why)
{
    if (!s_mus.active) return;
    s_mus.active = 0u;
    spk_stream_stop();
    ui_show("MUSIC BOX", "STOPPED");
    printf("[M6] music stop (%s)\r\n", why ? why : "cmd");
}
static void music_tick(void)
{
    if (s_mus.active) (void)music_fill();
}
/* Local spoken commands bypass LLM and start immediately after ASR FINAL. */
static uint8_t music_voice_command(const char *text)
{
    if (text == 0) return 0u;
    if (strstr(text, "\xE5\xB0\x8F\xE6\x98\x9F\xE6\x98\x9F")) { music_start(0u); return 1u; }
    if (strstr(text, "\xE6\xAC\xA2\xE4\xB9\x90\xE9\xA2\x82")) { music_start(1u); return 1u; }
    if (strstr(text, "\xE4\xB8\x8B\xE4\xB8\x80\xE9\xA6\x96") || strstr(text, "\xE6\x8D\xA2\xE4\xB8\x80\xE9\xA6\x96"))
    {
        if (!s_mus.active) music_start(0u); else music_start((uint8_t)(s_mus.song == 0u ? 1u : 0u));
        return 1u;
    }
    if (strstr(text, "\xE6\x94\xBE\xE9\x9F\xB3\xE4\xB9\x90") || strstr(text, "\xE6\x9D\xA5\xE7\x82\xB9\xE9\x9F\xB3\xE4\xB9\x90") || strstr(text, "\xE6\x92\xAD\xE6\x94\xBE\xE9\x9F\xB3\xE4\xB9\x90"))
    { music_start(s_mus.active ? s_mus.song : 0u); return 1u; }
    if (strstr(text, "\xE5\x81\x9C\xE6\xAD\xA2\xE9\x9F\xB3\xE4\xB9\x90") || strstr(text, "\xE5\x88\xAB\xE6\x94\xBE\xE4\xBA\x86") || strstr(text, "\xE5\x85\xB3\xE6\x8E\x89\xE9\x9F\xB3\xE4\xB9\x90"))
    { music_stop("voice"); return 1u; }
    return 0u;
}
static uint8_t  s_llm_auth[LLM_AUTH_BUF];
static char     s_llm_user[FRAME_MAX_PAYLOAD + 1u];
static char     s_llm_answer[LLM_ANSWER_MAX + 1u];
static uint16_t s_llm_answer_len = 0;
static uint8_t  s_llm_answer_started = 0;
static char     s_llm_line[LLM_CTRL_LINE_MAX + 1u];
static uint16_t s_llm_line_len = 0;
static uint8_t  s_llm_line_overflow = 0;
static uint8_t  s_llm_in_answer = 0;
static uint8_t  s_llm_text_dirty = 0;
static uint32_t s_t_chat = 0;
static uint32_t s_t_llm_activity = 0;
static uint32_t s_last_llm_ui = 0;
static uint32_t s_llm_deltas = 0;
static uint32_t s_llm_delta_bytes = 0;

/* LLM events are kept separate from ASR events because the ASR state machine
 * consumes its own flags even while s_asr == ASR_IDLE. */
static uint8_t  s_ev_llm_done = 0;
static uint8_t  s_ev_llm_err = 0;
static uint8_t  s_llm_err_code = 0;
static char     s_llm_err_msg[100];

/* ---- M4 TTS: one sentence at a time, playback ring reuses s_llm_req ---- */
typedef enum { TTS_IDLE = 0, TTS_WAIT_AUDIO, TTS_SPEAKING } tts_state_t;
static tts_state_t s_tts = TTS_IDLE;
static tts_sentence_iter_t s_tts_iter;
static uint16_t s_tts_sentence_no = 0;
static uint8_t  s_tts_audio_seen = 0;
static uint8_t  s_tts_end_rx = 0;
static uint8_t  s_tts_end_stamped = 0;
static uint32_t s_tts_t_sent = 0;
static uint32_t s_tts_t_progress = 0;
static uint32_t s_tts_t_play_start = 0;
static uint32_t s_tts_t_empty = 0;
static uint32_t s_tts_total_bytes = 0;
static uint32_t s_tts_total_frames = 0;
static uint32_t s_tts_sentence_bytes = 0;
static uint32_t s_tts_credit_returned = 0;
static uint16_t s_tts_credit_pending = 0;
static uint8_t  s_has_replay = 0;              /* s_llm_user holds the last fully played answer */
/* M5 diagnostics: retained after playback so opening the PC COM port later
 * can still reveal how the just-finished (possibly unlogged) run behaved. */
static uint8_t  s_tts_last_valid = 0;
static uint32_t s_tts_last_pcm = 0;
static uint32_t s_tts_last_elapsed = 0;
static uint32_t s_tts_last_expected = 0;
static uint32_t s_tts_last_under = 0;
static uint32_t s_tts_last_dropped = 0;
static char     s_tts_last_gw[120];
static uint8_t  s_ev_tts_err = 0;
static uint8_t  s_tts_err_code = 0;
static char     s_tts_err_msg[100];
static void tts_begin_answer(const char *text);
static void tts_process_events(void);
static void tts_on_audio_down(const uint8_t *pcm, uint16_t len);
static void tts_on_end(void);

static const char *llm_err_title(uint8_t code)
{
    switch (code)
    {
    case FRAME_STATUS_WIFI_DOWN: return UI_TITLE_NOWIFI;
    case FRAME_STATUS_AUTH_FAIL: return UI_TITLE_AUTHFAIL;
    case FRAME_STATUS_NO_QUOTA:  return UI_TITLE_NOQUOTA;
    case FRAME_STATUS_TIMEOUT:   return UI_TITLE_NETTIME;
    default:                     return UI_TITLE_REQFAIL;
    }
}

static void llm_answer_put(const char *data, uint16_t len)
{
    uint16_t i;
    uint8_t changed = 0;

    for (i = 0; i < len && s_llm_answer_len < LLM_ANSWER_MAX; i++)
    {
        s_llm_answer[s_llm_answer_len++] = data[i];
        changed = 1;
    }
    if (changed)
    {
        s_llm_answer[s_llm_answer_len] = '\0';
        s_llm_answer_started = 1;
        s_llm_text_dirty = 1;
    }
}

/* Parse and execute the first line immediately (before the rest of the answer). */
static void llm_finish_first_line(void)
{
    ctrl_action_t act;
    int r = CTRL_RESULT_BAD;
    uint16_t len = s_llm_line_len;

    if (len == 0u && !s_llm_line_overflow) return;   /* ignore leading blank lines */
    s_llm_line[len] = '\0';
    if (!s_llm_line_overflow) r = ctrl_parse(s_llm_line, len, &act);

    s_llm_in_answer = 1;
    /* History must teach the model the required wire format.  Store the
     * original control line for valid replies; for malformed/missing control
     * store CTRL:none so the next request never contains a prose-only
     * assistant example (which made later actions stop being emitted). */
    if (r == CTRL_RESULT_ACTION || r == CTRL_RESULT_NONE)
    {
        llm_utf8_prefix(s_llm_line, LLM_ASSIST_MAX - 1u, s_llm_ctrl_history,
                        (uint16_t)sizeof(s_llm_ctrl_history));
    }
    else
    {
        strcpy(s_llm_ctrl_history, "CTRL:none");
    }

    if (r == CTRL_RESULT_ACTION)
    {
        printf("[LLM] CTRL line (%u B): %s\r\n", (unsigned)len, s_llm_line);
        printf("[CTRL] parsed:");
        if (act.has_level)   printf(" level=%u", (unsigned)act.level);
        if (act.has_screen)  printf(" screen=\"%s\"", act.screen);
        if (act.has_off)     printf(" off=%u", (unsigned)act.off);
        if (act.has_inverse) printf(" inverse=%u", (unsigned)act.inverse);
        if (act.has_volume)  printf(" volume=%u", (unsigned)act.volume);
        if (act.has_speed)   printf(" speed=%u", (unsigned)act.speed);
        printf("\r\n");

        llm_apply_action(&s_llm_ctx, &act);
        if (act.has_level)
        {
            oled_set_brightness(act.level);
            printf("[CTRL] OLED brightness=%u/100\r\n", (unsigned)act.level);
        }
        if (act.has_inverse)
        {
            oled_set_inverse(act.inverse);
            printf("[CTRL] OLED inverse=%s\r\n", act.inverse ? "on" : "off");
        }
        if (act.has_screen)
        {
            if (act.screen_len == 0u)
            {
                s_overlay_active = 0;
                s_overlay[0] = '\0';
                s_display_blank = 1;                 /* keep blank until next user turn */
                s_ui_drawn_valid = 0;
                oled_clear();
                printf("[CTRL] OLED cleared\r\n");
            }
            else
            {
                strcpy(s_overlay, act.screen);
                s_overlay_active = 1;
                s_display_blank = 0;
                ui_invalidate();
                printf("[CTRL] OLED screen text=\"%s\" (bottom row)\r\n", s_overlay);
            }
        }
        if (act.has_off)
        {
            /* This is an explicit logical screen action, so it supersedes a
             * temporary KEY0/WK_UP wake. */
            s_temp_wake = 0u;
            if (act.off)
            {
                oled_display_off();
                LED0(0);
            }
            else
            {
                oled_display_on();
                LED0(1);
            }
            printf("[CTRL] OLED power=%s (LED0 synced)\r\n", act.off ? "off" : "on");
        }
        if (act.has_volume)
            printf("[M6] TTS volume=%u/100 (applies to this answer)\r\n", (unsigned)act.volume);
        if (act.has_speed)
            printf("[M6] TTS speed=%u (30..80, default50; applies to this answer)\r\n", (unsigned)act.speed);
    }
    else if (r == CTRL_RESULT_NONE)
    {
        printf("[LLM] CTRL none\r\n");
    }
    else if (len >= 5u && memcmp(s_llm_line, "CTRL:", 5) == 0)
    {
        printf("[LLM] CTRL parse BAD -> ignored as none: %s\r\n", s_llm_line);
    }
    else
    {
        /* The model ignored the directive format.  Never execute anything from
         * it, but do not throw away a useful answer: show the line as text. */
        printf("[LLM] WARN first line has no CTRL prefix -> shown as answer\r\n");
        llm_answer_put(s_llm_line, len);
    }
    s_llm_line_len = 0;
    s_llm_line_overflow = 0;
}

/* Consume one LLM_DELTA payload.  Deltas may split the CTRL line or a UTF-8
 * code point anywhere, so bytes are parsed incrementally, never as strings. */
static void llm_feed_delta(const uint8_t *data, uint16_t len)
{
    uint16_t i;

    if (s_chat == CHAT_IDLE) return;
    if (s_chat == CHAT_WAIT_LLM) s_chat = CHAT_STREAM_LLM;
    s_llm_deltas++;
    s_llm_delta_bytes += len;
    s_t_llm_activity = HAL_GetTick();

    for (i = 0; i < len; i++)
    {
        char c = (char)data[i];
        if (!s_llm_in_answer)
        {
            if (c == '\n')
            {
                llm_finish_first_line();
            }
            else if (s_llm_line_len < LLM_CTRL_LINE_MAX)
            {
                s_llm_line[s_llm_line_len++] = c;
            }
            else
            {
                s_llm_line_overflow = 1;
            }
        }
        else
        {
            if (!s_llm_answer_started && (c == '\r' || c == '\n')) continue;
            llm_answer_put(&c, 1u);
        }
    }
}

/* Called on LLM_DONE: a final line without a trailing newline still counts. */
static void llm_finalize_pending_line(void)
{
    if (!s_llm_in_answer && (s_llm_line_len > 0u || s_llm_line_overflow))
    {
        llm_finish_first_line();
    }
    while (s_llm_answer_len > 0u)
    {
        char c = s_llm_answer[s_llm_answer_len - 1u];
        if (c != '\r' && c != '\n' && c != ' ' && c != '\t') break;
        s_llm_answer_len--;
    }
    s_llm_answer[s_llm_answer_len] = '\0';
}

/* Build the assistant message saved in RAM history.  It always starts with a
 * valid control line followed by the visible answer, so later rounds see
 * conforming few-shot examples instead of prose-only replies. */
static void llm_build_assistant_history(void)
{
    const char *ctrl = (s_llm_ctrl_history[0] != '\0') ? s_llm_ctrl_history : "CTRL:none";
    uint16_t pos = llm_utf8_prefix(ctrl, LLM_ASSIST_MAX - 1u,
                                   s_llm_assistant_history,
                                   (uint16_t)sizeof(s_llm_assistant_history));
    if (pos < LLM_ASSIST_MAX)
    {
        s_llm_assistant_history[pos++] = '\n';
        s_llm_assistant_history[pos] = '\0';
        if (pos < LLM_ASSIST_MAX)
        {
            llm_utf8_prefix(s_llm_answer, (uint32_t)(LLM_ASSIST_MAX - pos),
                            &s_llm_assistant_history[pos],
                            (uint16_t)(sizeof(s_llm_assistant_history) - pos));
        }
    }
}

static int llm_send_body(uint16_t bodylen)
{
    uint16_t off = 0;
    uint8_t first = 1;

    while (off < bodylen)
    {
        uint16_t n = (uint16_t)(bodylen - off);
        if (n > FRAME_MAX_PAYLOAD) n = FRAME_MAX_PAYLOAD;
        if (!link_send(first ? FRAME_TYPE_LLM_REQ : FRAME_TYPE_LLM_REQ_MORE,
                       (const uint8_t *)&s_llm_req[off], n)) return 0;
        off = (uint16_t)(off + n);
        first = 0;
    }
    /* A zero-length continuation is the commit marker; it also handles a
     * single-chunk body without needing a length in the first frame. */
    return link_send(FRAME_TYPE_LLM_REQ_MORE, 0, 0);
}

/* Called after ASR_FINAL with non-empty s_asr_text; s_asr is already IDLE. */
static void llm_chat_begin(void)
{
    uint32_t now = HAL_GetTick();
    uint16_t ulen, blen;
    int alen;

    if (s_chat != CHAT_IDLE) return;
    s_ev_llm_done = 0;
    s_ev_llm_err = 0;
    s_llm_err_msg[0] = '\0';
    s_llm_answer[0] = '\0';
    s_llm_answer_len = 0;
    s_has_replay = 0;                  /* s_llm_user will be overwritten by the new user text */
    s_llm_answer_started = 0;
    s_llm_line[0] = '\0';
    s_llm_line_len = 0;
    s_llm_line_overflow = 0;
    s_llm_in_answer = 0;
    s_llm_ctrl_history[0] = '\0';
    s_llm_assistant_history[0] = '\0';
    s_llm_text_dirty = 0;
    s_llm_deltas = 0;
    s_llm_delta_bytes = 0;

    ulen = (uint16_t)strlen(s_asr_text);
    if (ulen > FRAME_MAX_PAYLOAD) ulen = FRAME_MAX_PAYLOAD;
    memcpy(s_llm_user, s_asr_text, ulen);
    s_llm_user[ulen] = '\0';

    alen = auth_build_llm(s_llm_auth, sizeof(s_llm_auth));
    if (alen <= 0)
    {
        printf("[LLM] DeepSeek API key not configured in Drivers/BSP/COMM/auth.c\r\n");
        ui_show(UI_TITLE_AUTHFAIL, "KEY NOT SET");
        return;
    }
    blen = llm_build_request(&s_llm_ctx, s_llm_user, s_llm_req, (uint16_t)sizeof(s_llm_req));
    if (blen == 0u)
    {
        printf("[LLM] request JSON does not fit %u B\r\n", (unsigned)sizeof(s_llm_req));
        ui_show(UI_TITLE_REQFAIL, "REQ TOO LONG");
        return;
    }
    printf("[LLM] request body=%u B history=%u round(s) auth=%d B\r\n",
           (unsigned)blen, (unsigned)s_llm_ctx.count, alen);
    printf("[LLM] user=%s\r\n", s_llm_user);

    if (!link_send(FRAME_TYPE_AUTH_HDR, s_llm_auth, (uint16_t)alen) || !llm_send_body(blen))
    {
        link_send(FRAME_TYPE_LLM_CANCEL, 0, 0);
        printf("[LLM] send AUTH_HDR/LLM_REQ failed\r\n");
        ui_show(UI_TITLE_REQFAIL, "SEND FAIL");
        return;
    }

    s_chat = CHAT_WAIT_LLM;
    s_t_chat = now;
    s_t_llm_activity = now;
    s_last_llm_ui = now;
    ui_show(UI_TITLE_THINK, s_llm_user);
    printf("[LLM] sent, waiting for LLM_DELTA (first timeout %lu ms)\r\n",
           (unsigned long)LLM_FIRST_TIMEOUT_MS);
}

static void llm_fail_active(const char *why, const char *title, const char *body)
{
    link_send(FRAME_TYPE_LLM_CANCEL, 0, 0);
    s_chat = CHAT_IDLE;
    s_llm_text_dirty = 0;
    s_ev_llm_done = 0;
    s_ev_llm_err = 0;
    printf("[LLM] %s\r\n", why);
    ui_show(title, body);
}

static void llm_user_cancel(void)
{
    uint8_t was = (uint8_t)s_chat;
    if (s_chat == CHAT_IDLE) return;
    printf("[LLM] WK_UP cancel (state=%u, deltas=%lu)\r\n", (unsigned)was, (unsigned long)s_llm_deltas);
    llm_fail_active("cancelled, LLM_CANCEL sent", UI_TITLE_CANCEL, UI_BODY_HOLD);
}

/* Consume LLM_DONE/errors and enforce timeouts.  Called from the main loop. */
static void llm_process_events(void)
{
    uint32_t now = HAL_GetTick();

    if (s_ev_llm_err)
    {
        s_ev_llm_err = 0;
        if (s_chat != CHAT_IDLE)
        {
            printf("[LLM] gateway error: code=%u msg=%s (state=%u)\r\n",
                   (unsigned)s_llm_err_code, s_llm_err_msg, (unsigned)s_chat);
            s_chat = CHAT_IDLE;
            s_llm_text_dirty = 0;
            s_ev_llm_done = 0;
            ui_show(llm_err_title(s_llm_err_code), s_llm_err_msg[0] ? s_llm_err_msg : UI_BODY_PLEASE);
        }
        else
        {
            printf("[LLM] stale error ignored (code=%u msg=%s)\r\n",
                   (unsigned)s_llm_err_code, s_llm_err_msg);
        }
    }

    if (s_ev_llm_done)
    {
        s_ev_llm_done = 0;
        if (s_chat == CHAT_WAIT_LLM || s_chat == CHAT_STREAM_LLM)
        {
            llm_finalize_pending_line();
            s_chat = CHAT_IDLE;
            s_llm_text_dirty = 0;
            if (s_llm_answer_len > 0u)
            {
                printf("[LLM] DONE answer (%u B): %s\r\n", (unsigned)s_llm_answer_len, s_llm_answer);
                llm_build_assistant_history();
                printf("[LLM] history assistant: %s\r\n", s_llm_assistant_history);
                llm_commit_round(&s_llm_ctx, s_llm_user, s_llm_assistant_history);
                printf("[CTX] saved round with CTRL history, history=%u/3\r\n", (unsigned)s_llm_ctx.count);
                ui_show(UI_TITLE_DONE, s_llm_answer);
                tts_begin_answer(s_llm_answer);
            }
            else
            {
                printf("[LLM] DONE with empty answer\r\n");
                ui_show(UI_TITLE_DONE, "");
            }
        }
        else
        {
            printf("[LLM] stale LLM_DONE ignored (state=%u)\r\n", (unsigned)s_chat);
        }
    }

    if (s_chat == CHAT_WAIT_LLM)
    {
        if ((now - s_t_chat) >= LLM_FIRST_TIMEOUT_MS)
        {
            char why[64];
            sprintf(why, "first delta timeout after %lu ms", (unsigned long)(now - s_t_chat));
            llm_fail_active(why, UI_TITLE_NETTIME, "LLM TIMEOUT");
        }
    }
    else if (s_chat == CHAT_STREAM_LLM)
    {
        uint32_t idle = now - s_t_llm_activity;
        uint32_t total = now - s_t_chat;
        if (idle >= LLM_STALL_TIMEOUT_MS || total >= LLM_TOTAL_TIMEOUT_MS)
        {
            char why[72];
            sprintf(why, "stream timeout (idle=%lu ms total=%lu ms)",
                    (unsigned long)idle, (unsigned long)total);
            llm_fail_active(why, UI_TITLE_NETTIME, "LLM TIMEOUT");
        }
        else if (s_llm_text_dirty && s_llm_answer_len > 0u &&
                 (now - s_last_llm_ui) >= LLM_UI_REFRESH_MS)
        {
            s_llm_text_dirty = 0;
            s_last_llm_ui = now;
            ui_show(UI_TITLE_ANSWER, s_llm_answer);
        }
    }
}

/* ---- M4 TTS transport and streaming playback ---- */

static int tts_send_body(uint16_t bodylen)
{
    uint16_t off = 0;
    uint8_t first = 1;
    while (off < bodylen)
    {
        uint16_t n = (uint16_t)(bodylen - off);
        if (n > FRAME_MAX_PAYLOAD) n = FRAME_MAX_PAYLOAD;
        if (!link_send(first ? FRAME_TYPE_TTS_REQ : FRAME_TYPE_TTS_REQ_MORE,
                       (const uint8_t *)&s_llm_req[off], n)) return 0;
        off = (uint16_t)(off + n);
        first = 0;
    }
    return link_send(FRAME_TYPE_TTS_REQ_MORE, 0, 0);
}

static void tts_send_credit(uint16_t bytes)
{
    uint8_t p[2];
    if (bytes == 0u) return;
    p[0] = (uint8_t)(bytes & 0xFFu);
    p[1] = (uint8_t)(bytes >> 8);
    link_send(FRAME_TYPE_AUDIO_DOWN_CREDIT, p, 2u);
}

static void tts_local_fail(const char *reason, uint8_t code)
{
    printf("[TTS] local error: %s\r\n", reason);
    link_send(FRAME_TYPE_TTS_CANCEL, 0, 0);
    if (spk_stream_running()) spk_stream_stop();
    s_tts = TTS_IDLE;
    s_ev_tts_err = 0;
    s_tts_end_rx = 0;
    ui_show(llm_err_title(code), reason);
}

/* Build/send one sentence request and reset the 4 KB ring.  The ring reuses
 * s_llm_req only after the last TTS_REQ transport frame has been queued. */
static void tts_start_next_sentence(void)
{
    uint32_t now = HAL_GetTick();
    uint16_t n = tts_sentence_next(&s_tts_iter, s_llm_line, (uint16_t)sizeof(s_llm_line));
    uint16_t cap;
    int alen, blen;
    if (n == 0u)
    {
        s_tts = TTS_IDLE;
        /* Reuse the no-longer-needed LLM user buffer to remember the last
         * answer only after every sentence actually played.  A new LLM turn
         * clears this flag before overwriting s_llm_user. */
        if (s_llm_answer_len > 0u && s_llm_answer_len < sizeof(s_llm_user))
        {
            memcpy(s_llm_user, s_llm_answer, (size_t)s_llm_answer_len + 1u);
            s_has_replay = 1u;
        }
        else s_has_replay = 0u;
        printf("[TTS] all %u sentence(s) played, back to IDLE (pcm=%lu B)\r\n",
               (unsigned)s_tts_sentence_no, (unsigned long)s_tts_total_bytes);
        return;
    }
    s_tts_sentence_no++;
    alen = auth_build_tts(current_epoch(), s_llm_auth, sizeof(s_llm_auth));
    blen = tts_build_request(AUTH_ASR_APPID, s_llm_line, n,
                             s_llm_ctx.tts_volume, s_llm_ctx.tts_speed,
                             s_llm_req, (uint16_t)sizeof(s_llm_req));
    printf("[TTS] builders: auth=%d json=%d (sentence bytes=%u)\r\n", alen, blen, (unsigned)n);
    if (alen <= 0 || blen <= 0)
    {
        tts_local_fail("TTS request build error", FRAME_STATUS_AUTH_FAIL);
        return;
    }
    printf("[TTS] sentence %u/%uB: %s\r\n", (unsigned)s_tts_sentence_no, (unsigned)n, s_llm_line);
    printf("[TTS] request json=%d B, AUTH_HDR=%d B, volume=%u speed=%u\r\n",
           blen, alen, (unsigned)s_llm_ctx.tts_volume, (unsigned)s_llm_ctx.tts_speed);
    if (!link_send(FRAME_TYPE_AUTH_HDR, s_llm_auth, (uint16_t)alen) || !tts_send_body((uint16_t)blen))
    {
        tts_local_fail("TTS request link send failed", FRAME_STATUS_TIMEOUT);
        return;
    }
    /* Request is now in the UART TX ring; the LLM scratch union is free and
     * provides an 8 KB playback ring (512 ms at 8k/16, 7680 B advertised). */
    cap = spk_stream_init(s_tts_ring, (uint16_t)sizeof(s_tts_ring));
    if (cap == 0u)
    {
        tts_local_fail("TTS ring init failed", FRAME_STATUS_TIMEOUT);
        return;
    }
    s_tts_audio_seen = 0;
    s_tts_sentence_bytes = 0;
    s_tts_end_rx = 0;
    s_tts_end_stamped = 0;
    s_tts_t_empty = 0;
    s_tts_t_sent = now;
    s_tts_t_progress = now;
    s_tts = TTS_WAIT_AUDIO;
    s_tts_t_play_start = 0;
    s_tts_credit_pending = 0;
    s_tts_credit_returned = cap;          /* total advertised, including the initial window */
    tts_send_credit(cap);                 /* initial downlink window */
    printf("[TTS] request sent, ring=%u B, waiting first PCM\r\n", (unsigned)cap);
}

static void tts_begin_answer(const char *text)
{
    uint16_t len;
    if (s_tts != TTS_IDLE) return;
    if (text == 0) return;
    len = (uint16_t)strlen(text);
    if (len == 0u) return;
    s_tts_sentence_no = 0;
    s_tts_total_bytes = 0;
    s_tts_total_frames = 0;
    s_tts_last_valid = 0u;
    s_tts_last_gw[0] = '\0';
    s_ev_tts_err = 0;
    tts_sentence_init(&s_tts_iter, text, len);
    printf("[TTS] start answer (%u B), splitting at Chinese/ASCII punctuation\r\n", (unsigned)len);
    tts_start_next_sentence();
}

static uint8_t tts_replay_last(void)
{
    if (s_tts != TTS_IDLE || !s_has_replay || s_llm_user[0] == '\0') return 0u;
    printf("[M5] WK_UP replay last answer (%u B)\r\n", (unsigned)strlen(s_llm_user));
    tts_begin_answer(s_llm_user);
    return (s_tts != TTS_IDLE) ? 1u : 0u;
}

static void tts_on_audio_down(const uint8_t *pcm, uint16_t len)
{
    uint32_t now = HAL_GetTick();
    uint16_t accepted;
    if (s_tts == TTS_IDLE)
    {
        printf("[TTS] stale AUDIO_DOWN ignored len=%u\r\n", (unsigned)len);
        return;
    }
    if (len == 0u || len > FRAME_MAX_PAYLOAD)
    {
        printf("[TTS] bad AUDIO_DOWN len=%u\r\n", (unsigned)len);
        return;
    }
    accepted = spk_stream_write(pcm, len);
    if (!s_tts_audio_seen)
    {
        printf("[TTS] first PCM len=%u\r\n", (unsigned)len);
        s_tts_audio_seen = 1;
    }
    if (accepted > 0u)
    {
        s_tts_total_frames++;
        s_tts_total_bytes += accepted;
        s_tts_sentence_bytes += accepted;
        s_tts_t_progress = now;
        /* Prebuffer 96 ms before the first DMA start.  The old 32 ms lead was
         * too tight: TLS + UART credit handshakes could deliver a gap just as
         * the ISR needed the next half, inserting zeros (choppy playback).
         * Initial gateway credit is 3584 B, so 3072 B arrives before any
         * credit return is needed.  Prefill then consumes only 512 B (both
         * stereo-frame halves, 256 real samples); ~80 ms lead remains. */
        if (!spk_stream_running() && spk_stream_queued() >= TTS_START_PREBUFFER)
        {
            spk_stream_start();
            s_tts_t_play_start = now;
            if (s_tts == TTS_WAIT_AUDIO) s_tts = TTS_SPEAKING;
        }
        else if (spk_stream_running() && s_tts == TTS_WAIT_AUDIO)
        {
            s_tts = TTS_SPEAKING;
        }
    }
    if (accepted < len)
        printf("[TTS] ring full: dropped %u/%u B (underruns=%lu)\r\n",
               (unsigned)(len - accepted), (unsigned)len, (unsigned long)spk_stream_underruns());
}

static void tts_on_end(void)
{
    if (s_tts == TTS_IDLE)
    {
        printf("[TTS] stale TTS_END ignored\r\n");
        return;
    }
    if (!s_tts_end_rx)
    {
        s_tts_end_rx = 1;
        s_tts_end_stamped = 0;
        printf("[TTS] TTS_END rx: sentence %u total pcm=%lu B; draining ring (%u B queued)\r\n",
               (unsigned)s_tts_sentence_no, (unsigned long)s_tts_total_bytes,
               (unsigned)spk_stream_queued());
    }
    if (!spk_stream_running() && spk_stream_queued() > 0u)
    {
        spk_stream_start();
        s_tts_t_play_start = HAL_GetTick();
    }
    if (s_tts == TTS_WAIT_AUDIO) s_tts = TTS_SPEAKING;
}

static void tts_process_events(void)
{
    uint32_t now = HAL_GetTick();
    uint16_t consumed;

    if (s_ev_tts_err)
    {
        s_ev_tts_err = 0;
        if (s_tts != TTS_IDLE)
        {
            printf("[TTS] gateway error: code=%u msg=%s\r\n",
                   (unsigned)s_tts_err_code, s_tts_err_msg);
            if (spk_stream_running()) spk_stream_stop();
            s_tts = TTS_IDLE;
            s_tts_end_rx = 0;
            ui_show(llm_err_title(s_tts_err_code),
                    s_tts_err_msg[0] ? s_tts_err_msg : UI_BODY_PLEASE);
        }
        else printf("[TTS] stale error ignored: %s\r\n", s_tts_err_msg);
    }
    if (s_tts == TTS_IDLE) return;

    /* Return credits in ~1 KB batches (64 ms of 8 kHz/16-bit audio) instead
     * of one 256 B credit every DMA half.  Per-half feedback left little slack
     * after UART wire time; any ESP jitter made the next half late and zeros
     * were inserted.  Flush smaller pending amounts when the ring is low so
     * the tail cannot deadlock. */
    consumed = spk_stream_take_consumed();
    if (!s_tts_end_rx)
    {
        if (consumed > 0u) s_tts_credit_pending = (uint16_t)(s_tts_credit_pending + consumed);
        if (s_tts_credit_pending > 0u &&
            (s_tts_credit_pending >= TTS_CREDIT_BATCH || spk_stream_queued() < 512u))
        {
            uint16_t grant = s_tts_credit_pending;
            s_tts_credit_pending = 0;
            s_tts_credit_returned += grant;
            tts_send_credit(grant);
        }
    }
    else s_tts_credit_pending = 0;

    if (s_tts == TTS_WAIT_AUDIO && !s_tts_audio_seen &&
        (uint32_t)(now - s_tts_t_sent) >= TTS_FIRST_AUDIO_MS)
    {
        tts_local_fail("TTS first audio timeout", FRAME_STATUS_TIMEOUT);
        return;
    }
    if (!s_tts_end_rx && s_tts_audio_seen &&
        (uint32_t)(now - s_tts_t_progress) >= TTS_STALL_MS)
    {
        tts_local_fail("TTS stream stalled", FRAME_STATUS_TIMEOUT);
        return;
    }
    if ((uint32_t)(now - s_tts_t_sent) >= TTS_SENTENCE_MS)
    {
        tts_local_fail("TTS sentence timeout", FRAME_STATUS_TIMEOUT);
        return;
    }

    if (s_tts_end_rx)
    {
        if (spk_stream_queued() == 0u)
        {
            if (!s_tts_end_stamped)
            {
                s_tts_end_stamped = 1;
                s_tts_t_empty = now;
            }
            else if ((uint32_t)(now - s_tts_t_empty) >= TTS_DRAIN_QUIET_MS)
            {
                (void)spk_stream_take_consumed();  /* gateway already sent TTS_END; no more credit needed */
                s_tts_last_pcm = s_tts_sentence_bytes;
                s_tts_last_elapsed = s_tts_t_play_start ? (now - s_tts_t_play_start) : 0u;
                s_tts_last_expected = (s_tts_sentence_bytes * 1000u) / 16000u;
                s_tts_last_under = spk_stream_underruns();
                s_tts_last_dropped = spk_stream_dropped();
                s_tts_last_valid = 1u;
                printf("[TTS] sentence %u played: pcm=%lu B, dropped=%lu, underruns=%lu, elapsed=%lu ms, expected=%lu ms, credit_ret=%lu B\r\n",
                       (unsigned)s_tts_sentence_no, (unsigned long)s_tts_sentence_bytes,
                       (unsigned long)spk_stream_dropped(), (unsigned long)spk_stream_underruns(),
                       (unsigned long)(s_tts_t_play_start ? (now - s_tts_t_play_start) : 0u),
                       (unsigned long)((s_tts_sentence_bytes * 1000u) / 16000u),
                       (unsigned long)s_tts_credit_returned);
                spk_stream_stop();
                s_tts = TTS_IDLE;
                s_tts_end_rx = 0;
                tts_start_next_sentence();
            }
        }
        else s_tts_end_stamped = 0;
    }
}

static void print_stats(const char *tag)
{
    uint32_t up_s = (HAL_GetTick() - s_boot_tick) / 1000u;

    printf("[%s] up=%lus frames_rx=%lu ping_tx=%lu pong_rx=%lu rtt=%lums crc_err=%lu rx_drop=%lu rx_err=%lu dma_err=%lu idle_isr=%lu dma_isr=%lu up/down=%lu/%lu\r\n",
           tag, (unsigned long)up_s, (unsigned long)s_frames_rx, (unsigned long)s_ping_tx,
           (unsigned long)s_pong_rx, (unsigned long)s_last_rtt, (unsigned long)s_parser.err_count,
           (unsigned long)usart2_rx_dropped(), (unsigned long)usart2_rx_errors(),
           (unsigned long)usart2_dma_errors(), (unsigned long)usart2_irq_events(),
           (unsigned long)usart2_dma_events(), (unsigned long)s_up_events,
           (unsigned long)s_down_events);
}

static void link_up_from_ready(void)
{
    uint32_t now = HAL_GetTick();

    s_link = LINK_UP;
    usart2_tx_enable();
    s_last_rx_tick = now;
    s_next_ping = now;
    s_ping_pending = 0;
    s_up_events++;
    printf("[LINK] first valid frame from ESP -> PA2 TX enabled, link UP (frame type=0x%02X len=%u)\r\n",
           (unsigned)s_frame.type, (unsigned)s_frame.len);

    /* The ESP may already have a valid clock from before an STM32-only reset.
     * Its unsolicited TIME_SYNC can also have been sent while we were still
     * booting.  Ask explicitly on every link-up; retry from the main loop
     * until s_epoch_valid becomes 1. */
    s_last_time_req = now;
    s_time_req_tries = 1;
    link_send(FRAME_TYPE_TIME_REQ, 0, 0);
    printf("[TIME] TIME_REQ sent after link UP, waiting gateway TIME_SYNC ...\r\n");

    if (s_asr == ASR_IDLE && s_chat == CHAT_IDLE && s_tts == TTS_IDLE)
    {
        if (s_epoch_valid) ui_show(UI_TITLE_IDLE, UI_BODY_HOLD);
        else               ui_show(UI_TITLE_WAIT_TIME, UI_BODY_PLEASE);
    }
}

static void link_mark_down(const char *why)
{
    if (s_asr == ASR_LISTEN)
    {
        mic_stop();
    }
    if (s_tts != TTS_IDLE)
    {
        if (spk_stream_running()) spk_stream_stop();
        s_tts = TTS_IDLE;
        s_tts_end_rx = 0;
    }
    s_asr = ASR_IDLE;
    s_pcm_fill = 0;
    s_text_dirty = 0;
    s_asr_text[0] = '\0';
    asr_sync_events_clear();

    s_link = LINK_WAIT_READY;
    usart2_tx_disable();
    s_ping_pending = 0;
    s_down_events++;
    s_boot_tick = HAL_GetTick();        /* restart the 10-minute no-drop window */
    s_last_wait_print = HAL_GetTick();
    printf("[LINK] DOWN (%s) -> PA2 parked high-Z, waiting ESP PING... (downs=%lu)\r\n",
           why, (unsigned long)s_down_events);
    ui_show(UI_TITLE_WAIT_GW, UI_BODY_PLEASE);
}

/* Dispatch one validated incoming frame. */
static void handle_frame(const frame_t *f)
{
    uint32_t now = HAL_GetTick();

    s_frames_rx++;
    s_last_rx_tick = now;

    if (s_link == LINK_WAIT_READY)
    {
        link_up_from_ready();
    }

    switch (f->type)
    {
    case FRAME_TYPE_PING:
        link_send(FRAME_TYPE_PONG, 0, 0);
        break;

    case FRAME_TYPE_PONG:
        s_pong_rx++;
        if (s_ping_pending)
        {
            s_last_rtt = now - s_ping_tick;
            s_ping_pending = 0;
        }
        break;

    case FRAME_TYPE_AUDIO_CREDIT:
        /* Only the active capture/drain consumes credits; stale ACKs arriving
         * while WAIT_READY or IDLE belong to an older session and are ignored. */
        if (f->len == 1u && (s_asr == ASR_LISTEN || s_asr == ASR_DRAIN))
        {
            uint16_t credits = (uint16_t)(s_audio_credits + (uint16_t)f->data[0]);
            s_audio_credits = (credits > ASR_CREDIT_CAP) ? (uint16_t)ASR_CREDIT_CAP : credits;
        }
        break;

    case FRAME_TYPE_TIME_SYNC:
        if (f->len == 4)
        {
            char ts[32];
            s_epoch = (uint32_t)f->data[0] | ((uint32_t)f->data[1] << 8) |
                      ((uint32_t)f->data[2] << 16) | ((uint32_t)f->data[3] << 24);
            s_epoch_tick = now;
            s_epoch_valid = 1;
            s_time_syncs++;
            rfc1123_format(current_epoch(), ts, sizeof(ts));
            printf("[TIME] sync epoch=%lu -> %s\r\n", (unsigned long)s_epoch, ts);
            if (s_link == LINK_UP && s_asr == ASR_IDLE && s_chat == CHAT_IDLE && s_tts == TTS_IDLE)
            {
                ui_show(UI_TITLE_IDLE, UI_BODY_HOLD);
            }
        }
        else
        {
            printf("[TIME] bad TIME_SYNC len=%u\r\n", (unsigned)f->len);
        }
        break;

    case FRAME_TYPE_STATUS:
        s_status_rx++;
        if (f->len >= 1)
        {
            char msg[100];
            uint16_t n = (uint16_t)(f->len - 1u);
            uint8_t code = f->data[0];
            if (n > sizeof(msg) - 1u) n = (uint16_t)(sizeof(msg) - 1u);
            memcpy(msg, &f->data[1], n);
            msg[n] = '\0';
            printf("[STATUS] code=%u msg=%s\r\n", (unsigned)code, msg);

            if (code == FRAME_STATUS_OK && strcmp(msg, "ASR_READY") == 0)
            {
                s_ev_ready = 1;
            }
            else if (code == FRAME_STATUS_OK && strncmp(msg, "tts done", 8u) == 0)
            {
                strncpy(s_tts_last_gw, msg, sizeof(s_tts_last_gw) - 1u);
                s_tts_last_gw[sizeof(s_tts_last_gw) - 1u] = '\0';
            }
            else if (code != FRAME_STATUS_OK)
            {
                uint8_t is_llm_msg = (strncmp(msg, "llm", 3u) == 0) ? 1u : 0u;
                uint8_t is_tts_msg = (strncmp(msg, "tts", 3u) == 0) ? 1u : 0u;
                if (is_tts_msg)
                {
                    if (s_tts != TTS_IDLE)
                    {
                        s_tts_err_code = code;
                        strncpy(s_tts_err_msg, msg, sizeof(s_tts_err_msg) - 1u);
                        s_tts_err_msg[sizeof(s_tts_err_msg) - 1u] = '\0';
                        s_ev_tts_err = 1;
                    }
                    else printf("[TTS] stale error ignored in IDLE (code=%u)\r\n", (unsigned)code);
                }
                else if (!is_llm_msg && s_asr != ASR_IDLE)
                {
                    s_err_code = code;
                    strncpy(s_err_msg, msg, sizeof(s_err_msg) - 1u);
                    s_err_msg[sizeof(s_err_msg) - 1u] = '\0';
                    s_ev_err = 1;
                }
                else if (s_chat != CHAT_IDLE)
                {
                    s_llm_err_code = code;
                    strncpy(s_llm_err_msg, msg, sizeof(s_llm_err_msg) - 1u);
                    s_llm_err_msg[sizeof(s_llm_err_msg) - 1u] = '\0';
                    s_ev_llm_err = 1;
                }
                else
                {
                    printf("[STATUS] stale error ignored in IDLE (code=%u)\r\n", (unsigned)code);
                }
            }
        }
        break;

    case FRAME_TYPE_ASR_PARTIAL:
        if (s_asr == ASR_LISTEN || s_asr == ASR_DRAIN || s_asr == ASR_WAIT_FINAL)
        {
            uint16_t n = (f->len > FRAME_MAX_PAYLOAD) ? (uint16_t)FRAME_MAX_PAYLOAD : f->len;
            memcpy(s_asr_text, f->data, n);
            s_asr_text[n] = '\0';
            s_text_dirty = 1;
            printf("[ASR] PARTIAL (%u B) %s\r\n", (unsigned)n, s_asr_text);
        }
        else
        {
            printf("[ASR] stale PARTIAL ignored (state=%u) len=%u\r\n", (unsigned)s_asr, (unsigned)f->len);
        }
        break;

    case FRAME_TYPE_ASR_FINAL:
        if (s_asr == ASR_LISTEN || s_asr == ASR_DRAIN || s_asr == ASR_WAIT_FINAL)
        {
            uint16_t n = (f->len > FRAME_MAX_PAYLOAD) ? (uint16_t)FRAME_MAX_PAYLOAD : f->len;
            memcpy(s_asr_text, f->data, n);
            s_asr_text[n] = '\0';
            s_text_dirty = 1;
            s_ev_final = 1;
            printf("[ASR] FINAL (%u B)\r\n", (unsigned)n);
        }
        else
        {
            printf("[ASR] stale FINAL ignored (state=%u) len=%u\r\n", (unsigned)s_asr, (unsigned)f->len);
        }
        break;

    case FRAME_TYPE_LLM_DELTA:
        if (s_chat == CHAT_WAIT_LLM || s_chat == CHAT_STREAM_LLM)
        {
            llm_feed_delta(f->data, f->len);
        }
        else
        {
            static uint32_t stale_delta = 0;
            if (stale_delta == 0u) printf("[LLM] stale DELTA ignored (state=%u)\r\n", (unsigned)s_chat);
            stale_delta++;
        }
        break;

    case FRAME_TYPE_AUDIO_DOWN:
        tts_on_audio_down(f->data, f->len);
        break;

    case FRAME_TYPE_TTS_END:
        tts_on_end();
        break;

    case FRAME_TYPE_LLM_DONE:
        if (s_chat == CHAT_WAIT_LLM || s_chat == CHAT_STREAM_LLM)
        {
            s_ev_llm_done = 1;
            printf("[LLM] DONE marker (%u deltas, %lu B)\r\n",
                   (unsigned)s_llm_deltas, (unsigned long)s_llm_delta_bytes);
        }
        else
        {
            printf("[LLM] stale DONE ignored (state=%u)\r\n", (unsigned)s_chat);
        }
        break;

    default:
        break;
    }
}

/* Pull bytes from the USART2 ring; consumes one validated frame per call. */
static int poll_frame(void)
{
    int c;

    while ((c = usart2_getc()) >= 0)
    {
        if (frame_parser_feed(&s_parser, (uint8_t)c, &s_frame)) return 1;
    }
    return 0;
}

/* ================================================================================================
 * Main
 * ============================================================================================== */

int main(void)
{
    uint8_t key;

    HAL_Init();
    sys_stm32_clock_init(RCC_PLL_MUL9);                /* 72MHz */
    delay_init(72);
    usart_init(115200);                                /* USART1 -> CH340 debug */
    led_init();
    oled_init();
    llm_context_init(&s_llm_ctx);
    oled_set_brightness(s_llm_ctx.level);              /* state and hardware agree from boot */
    LED0(1);                                           /* M3: LED0 mirrors OLED power */
    key_init();
    audio_init();                                      /* I2S mic/speaker pins; mic idle until mic_start() */

    printf("\r\n========================================================\r\n");
    printf("  M6 voice companion: ASR -> DeepSeek/CTRL -> TTS; voice settings + natural chat\r\n");
    printf("  M6 STM build: " M6_STM_BUILD "\r\n");
    printf("  STM32 USART2 460800 8N1 PA2(TX)/PA3(RX) <-> ESP8266 UART0\r\n");
    printf("  HOLD KEY0 to talk; WK_UP cancels while busy, replays last answer in IDLE\r\n");
    printf("  STM32 debug USART1 115200 (this port)\r\n");
    printf("========================================================\r\n");

    ui_show("M6 ASR+LLM+TTS", "SELF TEST...");
    oled_refresh_gram();

    printf("[SELF] running SHA1/HMAC/Base64/DATE/FRAME vectors...\r\n");
    self_test();
    printf("[SELF] RESULT: %d passed, %d failed\r\n", s_st_pass, s_st_fail);

    if (s_st_fail != 0)
    {
        oled_clear();
        ui_show("SELF TEST FAIL", "HALT");
        printf("[SELF] FAILED -> halted (LED fast blink)\r\n");
        while (1)
        {
            LED0_TOGGLE();
            delay_ms(100);
        }
    }
    printf("[SELF] ALL PASS -> starting M6 ASR+LLM+TTS\r\n");

    usart2_init(USART2_BAUDRATE);                      /* RX DMA circular + IDLE; PA2 still high-Z */
    frame_parser_reset(&s_parser);

    s_last_stats = HAL_GetTick();
    s_last_wait_print = s_last_stats;
    s_boot_tick = s_last_stats;
    s_link = LINK_WAIT_READY;

    ui_show(UI_TITLE_WAIT_GW, UI_BODY_PLEASE);

    while (1)
    {
        uint32_t now = HAL_GetTick();

        if (poll_frame())
        {
            handle_frame(&s_frame);
            now = HAL_GetTick();
        }

        asr_process_events();
        asr_pump_audio();
        llm_process_events();
        tts_process_events();
        music_tick();
        ui_toast_poll();
        if (s_temp_wake && s_asr == ASR_IDLE && s_chat == CHAT_IDLE &&
            s_tts == TTS_IDLE && !s_toast_active &&
            (int32_t)(HAL_GetTick() - s_temp_wake_min_until) >= 0)
        {
            printf("[M5] interaction idle -> restore logical screen %s\r\n",
                   s_llm_ctx.screen_on ? "on" : "off");
            ui_temp_wake_finish(s_llm_ctx.screen_on);
        }

        if (s_link == LINK_UP)
        {
            if (s_ping_pending == 0 && (int32_t)(now - s_next_ping) >= 0)
            {
                if (link_send(FRAME_TYPE_PING, 0, 0))
                {
                    s_ping_tx++;
                    s_ping_pending = 1;
                    s_ping_tick = now;
                    s_next_ping = now + LINK_PING_PERIOD_MS;
                }
            }
            else if (s_ping_pending != 0 && (int32_t)(now - s_next_ping) >= 0)
            {
                /* do not queue PINGs; try a fresh one next second */
                s_next_ping = now + LINK_PING_PERIOD_MS;
            }

            /* While an ASR session is active the single-threaded ESP is busy with blocking
             * TLS writes / reads and can stop answering PING for several seconds (observed
             * 1-2 s RTT during audio upload).  Do NOT tear the session down here: every
             * active state has its own watchdog (WAIT_READY 25 s, LISTEN 15 s, WAIT_FINAL
             * 12 s).  Once the state machine falls back to IDLE the normal 3 s link rule
             * applies again and detects a really dead gateway. */
            if ((now - s_last_rx_tick) > LINK_TIMEOUT_MS && s_asr == ASR_IDLE &&
                s_chat == CHAT_IDLE && s_tts == TTS_IDLE)
            {
                link_mark_down("3s no valid frame");
                s_last_stats = now;
            }
        }
        else
        {
            if ((now - s_last_wait_print) >= 1000u)
            {
                s_last_wait_print = now;
                printf("[WAIT] waiting ESP PING (PA2 high-Z) rx_bytes=%u crc_err=%lu\r\n",
                       (unsigned)usart2_available(), (unsigned long)s_parser.err_count);
            }
        }

        /* Time-sync request/retry: an STM32-only reset must not wait for the
         * ESP's 10-minute broadcast timer.  Keep asking once a second until a
         * valid TIME_SYNC arrives (e.g. while the ESP is still waiting for NTP). */
        if (s_link == LINK_UP && !s_epoch_valid && (now - s_last_time_req) >= 1000u)
        {
            s_last_time_req = now;
            s_time_req_tries++;
            link_send(FRAME_TYPE_TIME_REQ, 0, 0);
            printf("[TIME] still no TIME_SYNC -> TIME_REQ retry #%lu\r\n",
                   (unsigned long)s_time_req_tries);
        }

        /* ASR watchdogs */
        if (s_asr == ASR_WAIT_READY)
        {
            if ((now - s_t_state) >= ASR_WAIT_READY_MS)
            {
                printf("[ASR] connect timeout (%lums)\r\n", (unsigned long)(now - s_t_state));
                asr_cancel();
                ui_show(UI_TITLE_CONNFAIL, UI_BODY_HOLD);
            }
        }
        else if (s_asr == ASR_LISTEN)
        {
            if ((now - s_t_state) >= ASR_MAX_LISTEN_MS)
            {
                printf("[ASR] max listen time reached -> auto stop\r\n");
                asr_stop_capture();
            }
            else if (KEY0 != 0)                       /* KEY0 released -> send */
            {
                printf("[ASR] KEY0 released after %lums\r\n", (unsigned long)(now - s_t_state));
                asr_stop_capture();
            }
        }
        else if (s_asr == ASR_DRAIN)
        {
            if ((now - s_t_state) >= ASR_DRAIN_TIMEOUT_MS)
            {
                printf("[ASR] drain timeout (%lums, credits=%u, pending=%u samples)\r\n",
                       (unsigned long)(now - s_t_state), (unsigned)s_audio_credits, (unsigned)s_pcm_fill);
                asr_cancel();
                ui_show(UI_TITLE_TIMEOUT, UI_BODY_HOLD);
            }
        }
        else if (s_asr == ASR_WAIT_FINAL)
        {
            if ((now - s_t_state) >= ASR_WAIT_FINAL_MS)
            {
                printf("[ASR] final timeout (%lums)\r\n", (unsigned long)(now - s_t_state));
                s_asr = ASR_IDLE;
                s_text_dirty = 0;
                asr_sync_events_clear();
                ui_show(UI_TITLE_TIMEOUT, UI_BODY_HOLD);
            }
        }

        if (s_link == LINK_UP && (now - s_last_stats) >= 5000u)
        {
            s_last_stats = now;
            print_stats("LINK");
            if (s_tts_last_valid)
            {
                /* Also repeats after playback so the user can run without a
                 * serial monitor, then open COM later and still inspect how
                 * the completed utterance actually behaved. */
                printf("[HEALTH] last TTS pcm=%lu underruns=%lu elapsed=%lu ms expected=%lu ms dropped=%lu %s\r\n",
                       (unsigned long)s_tts_last_pcm, (unsigned long)s_tts_last_under,
                       (unsigned long)s_tts_last_elapsed, (unsigned long)s_tts_last_expected,
                       (unsigned long)s_tts_last_dropped,
                       s_tts_last_gw[0] ? s_tts_last_gw : "gw=unknown");
            }
            if ((now - s_boot_tick) >= 600000u)
            {
                printf("[LINK] 10 min continuous up-time reached (no drop in this window; re-arming)\r\n");
                s_boot_tick = now;
            }
        }

        key = key_scan(0);
        if (key == KEY0_PRES)
        {
            if (s_tts != TTS_IDLE)
            {
                /* M5: playback still cannot be interrupted, but never ignore
                 * a key silently.  Show a transient title, keep audio/DMA
                 * untouched and restore the answer title after one second. */
                if (!s_llm_ctx.screen_on) ui_temp_wake_enable();
                ui_toast_show(UI_TOAST_WAIT, 1000u);
                printf("[M5] playback active: KEY0 ignored, hint shown (state=%u)\r\n",
                       (unsigned)s_tts);
            }
            else if (s_asr != ASR_IDLE || s_chat != CHAT_IDLE)
            {
                printf("[M5] busy (asr=%u llm=%u), ignore KEY0\r\n",
                       (unsigned)s_asr, (unsigned)s_chat);
            }
            else if (s_link != LINK_UP)
            {
                if (!s_llm_ctx.screen_on) ui_temp_wake_enable();
                ui_show(UI_TITLE_WAIT_GW, UI_BODY_PLEASE);
            }
            else if (!s_epoch_valid)
            {
                if (!s_llm_ctx.screen_on) ui_temp_wake_enable();
                ui_show(UI_TITLE_WAIT_TIME, UI_BODY_PLEASE);
            }
            else
            {
                if (s_mus.active) music_stop("KEY0");
                ui_toast_clear();
                ui_restore_after_clear();       /* a new user turn wakes a cleared screen */
                if (!s_llm_ctx.screen_on) ui_temp_wake_enable();
                asr_begin();
            }
        }
        else if (key == WKUP_PRES)
        {
            if (s_tts != TTS_IDLE)
            {
                if (!s_llm_ctx.screen_on) ui_temp_wake_enable();
                ui_toast_show(UI_TOAST_WAIT, 1000u);
                printf("[M5] playback active: WK_UP ignored, hint shown (state=%u)\r\n",
                       (unsigned)s_tts);
            }
            else if (s_asr != ASR_IDLE)
            {
                printf("[ASR] WK_UP cancel (state=%u)\r\n", (unsigned)s_asr);
                asr_cancel();
            }
            else if (s_chat != CHAT_IDLE)
            {
                llm_user_cancel();
            }
            else
            {
                if (s_mus.active)
                {
                    music_stop("WK_UP");
                }
                else
                {
                ui_restore_after_clear();      /* WK_UP is also an explicit interaction */
                if (!s_llm_ctx.screen_on) ui_temp_wake_enable();
                if (s_has_replay && tts_replay_last())
                {
                    ui_toast_show(UI_TOAST_REPLAY, 1000u);
                }
                else
                {
                    printf("[M5] WK_UP replay unavailable\r\n");
                    ui_toast_show(UI_TOAST_NOREPLAY, 1400u);
                }
                print_stats("STAT");
                if (s_epoch_valid)
                {
                    char ts[32];
                    rfc1123_format(current_epoch(), ts, sizeof(ts));
                    printf("[TIME] now=%s syncs=%lu\r\n", ts, (unsigned long)s_time_syncs);
                }
                else
                {
                    printf("[TIME] no TIME_SYNC yet\r\n");
                }
                }
            }
        }
    }
}
