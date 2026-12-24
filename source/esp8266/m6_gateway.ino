/*
 * m3_gateway.ino - M3 ESP8266 gateway:
 *   ASR : STM32 binary frames <-> iFlytek spark_asr_v2 WebSocket   (M2 code, kept intact)
 *   LLM : STM32-finished JSON body -> HTTPS POST api.deepseek.com -> SSE -> LLM_DELTA frames
 *
 *   VERSION : M2-GW-2026-12-16-F (30 ms PCM, short TCP ACK wait, UART diagnostics)
 * Board : NodeMCU 1.0 / ESP-12F, Arduino core esp8266 3.0.1, 4MB flash, 460800 8N1 on UART0.
 * Wiring unchanged from M1: ESP RX(GPIO3) <- STM32 PA2, ESP TX(GPIO1) -> STM32 PA3, common GND.
 * Nothing here prints to Serial (the business UART). Optional debug goes to Serial1 (GPIO2/D4).
 *
 * Business frames (frame.h):
 *   STM32 -> ESP : AUTH_HDR(0x13) 1B svc + newline-separated header block
 *                    ASR: host/date/authorization/appid (iFlytek HMAC-SHA256)
 *                    LLM: "authorization: Bearer <key>" (DeepSeek; key still STM32-only)
 *                  ASR_START(0x10), AUDIO_UP(0x01) 320B 16k/16bit/mono PCM, ASR_STOP(0x11)
 *                  LLM_REQ(0x30) first <=512B JSON chunk, LLM_REQ_MORE(0x33) more chunks,
 *                  zero-length LLM_REQ_MORE commits; LLM_CANCEL(0x34) aborts the active stream
 *                  PING(0x51), ECHO_REQ(0x60)
 *   ESP -> STM32 : STATUS(0x50) 1B code + text   ("ASR_READY" = WS up, first frame sent)
 *                  ASR_PARTIAL(0x20) UTF-8 (<=512B), ASR_FINAL(0x21) UTF-8 (<=512B)
 *                  LLM_DELTA(0x31) UTF-8 content token chunk, LLM_DONE(0x32)
 *                  PONG(0x52), ECHO_RSP(0x61), TIME_SYNC(0x53), PING(0x51)
 *
 * All secrets/signing stay on the STM32 (AUTH_HDR). The ESP only puts the header block on the wire
 * and never sees the iFlytek APISecret or the DeepSeek API key in plaintext outside that buffer.
 * iFlytek protocol used here (verified in _stage/merge_test.py / probe2.py):
 *   - Sec-WebSocket-Key handshake on /v1?host=..&date=..&authorization=.. (RFC6455, masked client frames)
 *   - frame 0 : header.status 0, parameter.iat {language, accent, domain spark_asr_v2, eos 60000,
 *               dwa wpgs, result {utf8, raw, json}}, payload.audio status 0 seq 0 audio ""
 *   - frame n : header.status 1, payload.audio status 1 seq n audio base64(320B PCM)  (10 ms per frame)
 *   - last    : header.status 2, payload.audio status 2 seq n audio base64(320B silence)
 *   - responses: header.status 1 + payload.result.text base64(JSON with sn/ls/pgs/rg/ws[].cw[].w)
 *               header.status 2 = final.  pgs=="rpl" + rg=[a,b] replaces segments a..b with text,
 *               otherwise appends a segment. Full text = join(segments, "").
 */
#include <Arduino.h>
extern "C" {
#include <lwip/tcp.h>          /* before ESP8266WiFi.h: defines __LWIP_TCP_H__ so wl_definitions skips its conflicting enum */
}
#include <ESP8266WiFi.h>
#include <WiFiUdp.h>
#include <WiFiClientSecureBearSSL.h>
#include <time.h>
#include <ArduinoJson.h>
#include <include/ClientContext.h>
extern "C" int settimeofday(const struct timeval *tv, const struct timezone *tz);
extern "C" {
#include "frame.h"
}

/* ------------------------------------------------------------------ configuration */
#define M3_GATEWAY_VERSION "M6-GW-2026-12-24-A-MEMOPT"
#ifndef M2_DEBUG
#define M2_DEBUG         0        /* 1 = Serial1 (GPIO2/D4) 115200 debug; never Serial */
#endif
#ifndef M2_DIAG
#define M2_DIAG          1        /* 1 = short diagnostic STATUS frames (shown on USART1 log) */
#endif
#define M2_WIFI_SSID     "YOUR_WIFI_SSID"
#define M2_WIFI_PASS     "YOUR_WIFI_PASSWORD"
#define M2_BAUD          460800u
#define M2_RX_BUFSZ      4096
#define M2_PING_MS       1000u
#define M2_TIME_MS       600000u  /* TIME_SYNC every 10 min */
#define M2_TLS_HOST      "iat.cn-huabei-1.xf-yun.com"
#define M2_ASR_PATH      "/v1"
#define M2_WS_TIMEOUT_MS 15000u   /* kept for reference; DNS/TCP/TLS are limited individually below */
#define M2_DNS_TIMEOUT_MS 6000u   /* hostByName budget */
#define M2_TCP_TIMEOUT_MS 6000u   /* TCP connect budget */
/* Own non-blocking SNTP v4 client (UDP/123): the ESP8266 core's configTime()
 * path never produced a timestamp on this network, so we send the 48-byte
 * request ourselves to three reachable domestic servers and call
 * settimeofday() with the reply. No DNS is involved. */
#define M2_NTP_PORT       123u
#define M2_NTP_TIMEOUT_MS 1500u  /* per-server reply budget before trying the next */
#define M2_NTP_SERVER1    "203.107.6.88"   /* ntp.aliyun.com */
#define M2_NTP_SERVER2    "116.62.13.223"  /* ntp1.aliyun.com */
#define M2_NTP_SERVER3    "113.141.164.38" /* ntp.ntsc.ac.cn */
#define M2_STOP_TIMEOUT_MS 12000u /* wait for server final after ASR_STOP */
#define M2_OPEN_TIMEOUT_MS 8000u  /* no AUDIO_UP while OPEN -> abort */
#define M2_TEXT_MAX      512u
#define M2_FULL_MAX      2048u

/* ---- M3 DeepSeek HTTPS/SSE proxy ---- */
#define M3_LLM_HOST              "api.deepseek.com"
#define M3_LLM_PATH              "/chat/completions"
#define M3_LLM_BODY_MAX          4095u   /* STM32 builder cap; buffer has +1 for NUL */
#define M3_LLM_LINE_MAX          2048u   /* one SSE "data:" JSON line */
#define M3_LLM_HDR_TIMEOUT_MS    30000u  /* connect + POST until response headers done */
#define M3_LLM_IDLE_TIMEOUT_MS   15000u  /* max gap between decrypted body bytes */
#define M3_LLM_TOTAL_TIMEOUT_MS  60000u  /* absolute ceiling for one answer */
#define M3_AUDIO_WINDOW          8u      /* unacked 10 ms PCM16 frames; 8*(320+6)=2608 wire bytes < 4096 RX buf */
#define M3_PCM16_FRAME_BYTES     320u    /* 10 ms of 16 kHz / 16-bit mono PCM per STM32 frame */
#define M3_PCM16_GROUP_BYTES     960u    /* 3 frames = 30 ms raw PCM -> JSON 1442 B incl 16k/16bit metadata */

#if M2_DEBUG
#define DBG(...) do { Serial1.printf(__VA_ARGS__); } while (0)
#else
#define DBG(...) do { } while (0)
#endif

/* ------------------------------------------------------------------ link state */
static frame_parser_t s_parser;
static frame_t        s_rx_frame;
static uint8_t        s_tx_buf[FRAME_BUF_SIZE];

static uint32_t s_last_ping = 0;
static uint32_t s_last_time_push = 0;
static bool     s_wifi_ok = false;
static bool     s_time_pushed = false;
static bool     s_time_req_pending = false;  /* STM32 sent TIME_REQ; answer even if 10-min timer is not due */
static uint32_t s_rx_frames = 0;
static uint32_t s_audio_rx = 0;
static bool     s_ntp_started = false;
static uint32_t s_last_ntp_try = 0;
static WiFiUDP  s_ntp_udp;
static bool     s_ntp_waiting = false;
static uint8_t  s_ntp_idx = 0;
static IPAddress s_ntp_target[3] = { IPAddress(203, 107, 6, 88), IPAddress(116, 62, 13, 223), IPAddress(113, 141, 164, 38) };

/* M3 buffer budget: ESP8266 DRAM has no room for a second set of multi-KB
 * buffers on top of M2's TLS/WS buffers.  ASR and LLM are strictly sequential
 * (LLM_REQ is only sent after ASR_FINAL closed the WS), so they share one RAM
 * union.  This keeps static RAM at the M2 level and leaves heap for BearSSL.
 * The smaller ASR-only scratch arrays (fit/last_sent) stay separate. */
static union {
    struct { uint8_t ws_frame[2600]; uint8_t b64_buf[2560]; char full_text[M2_FULL_MAX]; } asr;
    struct { char body[FRAME_MAX_PAYLOAD * 8u + 1u]; char line[M3_LLM_LINE_MAX + 1u]; } llm;
} s_ram;
#define s_ws_frame  (s_ram.asr.ws_frame)
#define s_b64_buf   (s_ram.asr.b64_buf)
#define s_full_text (s_ram.asr.full_text)
#define s_llm_body  (s_ram.llm.body)   /* 4097 B: reassembled JSON, then header scratch */
#define s_llm_line  (s_ram.llm.line)   /* 2049 B: one SSE line */

/* M3 LLM proxy state (kept off the 4 KB ESP loop stack). */
static uint16_t s_llm_body_len = 0;
static bool     s_llm_body_overflow = false;
static uint16_t s_llm_line_len = 0;
static bool     s_llm_line_overflow = false;
static volatile bool s_llm_cancelled = false;

static void link_send(uint8_t type, const uint8_t *payload, uint16_t len)
{
    int n = frame_encode(type, payload, len, s_tx_buf, sizeof(s_tx_buf));
    if (n > 0)
    {
        Serial.write(s_tx_buf, (size_t)n);
    }
}

static void status_send(uint8_t code, const char *text)
{
    static uint8_t p[FRAME_MAX_PAYLOAD];   /* off the 4 KB loop stack */
    uint16_t n = 0;
    p[n++] = code;
    if (text != 0)
    {
        while (*text != '\0' && n < sizeof(p)) p[n++] = (uint8_t)*text++;
    }
    link_send(FRAME_TYPE_STATUS, p, n);
}

/* Application-level credit for the STM32 audio upload.  A credit means one
 * more AUDIO_UP frame may be outstanding; it is returned only after this side
 * has actually consumed the frame from Serial.  This bounds unread UART bytes
 * to M3_AUDIO_WINDOW frames even while a BearSSL write blocks the loop. */
static void audio_credit_send(uint8_t credits)
{
    link_send(FRAME_TYPE_AUDIO_CREDIT, &credits, 1u);
}

/* ------------------------------------------------------------------ auth (from AUTH_HDR) */
static char s_host[64];
static char s_date[40];
static char s_auth[300];
static char s_appid[24];

static void copy_field(char *dst, size_t cap, const char *src, size_t len)
{
    if (len >= cap) len = cap - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

/* payload[0] = svc, payload[1..] = "host: ...\ndate: ...\nauthorization: ...\nappid: ..." */
static void parse_auth_hdr(const uint8_t *p, uint16_t len)
{
    if (len < 2u) return;
    static char tmp[FRAME_MAX_PAYLOAD];
    uint16_t n = (uint16_t)(len - 1u);
    if (n > sizeof(tmp) - 1u) n = sizeof(tmp) - 1u;
    memcpy(tmp, p + 1, n);
    tmp[n] = '\0';

    s_host[0] = s_date[0] = s_auth[0] = s_appid[0] = '\0';
    char *line = tmp;
    while (line != 0 && *line != '\0')
    {
        char *nl = strchr(line, '\n');
        if (nl != 0) *nl = '\0';
        if (strncmp(line, "host:", 5) == 0)
        {
            const char *v = line + 5; while (*v == ' ') v++;
            copy_field(s_host, sizeof(s_host), v, strlen(v));
        }
        else if (strncmp(line, "date:", 5) == 0)
        {
            const char *v = line + 5; while (*v == ' ') v++;
            copy_field(s_date, sizeof(s_date), v, strlen(v));
        }
        else if (strncmp(line, "authorization:", 14) == 0)
        {
            const char *v = line + 14; while (*v == ' ') v++;
            copy_field(s_auth, sizeof(s_auth), v, strlen(v));
        }
        else if (strncmp(line, "appid:", 6) == 0)
        {
            const char *v = line + 6; while (*v == ' ') v++;
            copy_field(s_appid, sizeof(s_appid), v, strlen(v));
        }
        line = (nl != 0) ? (nl + 1) : 0;
    }
}

/* ------------------------------------------------------------------ small helpers */
static void url_encode(const char *src, char *dst, size_t cap)
{
    static const char hx[] = "0123456789ABCDEF";
    size_t o = 0;
    while (*src != '\0' && o + 4u < cap)
    {
        uint8_t c = (uint8_t)*src++;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~')
        {
            dst[o++] = (char)c;
        }
        else
        {
            dst[o++] = '%';
            dst[o++] = hx[(c >> 4) & 0x0F];
            dst[o++] = hx[c & 0x0F];
        }
    }
    dst[o] = '\0';
}

static size_t b64enc(const uint8_t *in, size_t len, char *out)
{
    static const char tb[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0, i = 0;
    while (i + 3u <= len)
    {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = tb[(v >> 18) & 63];
        out[o++] = tb[(v >> 12) & 63];
        out[o++] = tb[(v >> 6) & 63];
        out[o++] = tb[v & 63];
        i += 3u;
    }
    if (len - i == 1u)
    {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = tb[(v >> 18) & 63];
        out[o++] = tb[(v >> 12) & 63];
        out[o++] = '=';
        out[o++] = '=';
    }
    else if (len - i == 2u)
    {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        out[o++] = tb[(v >> 18) & 63];
        out[o++] = tb[(v >> 12) & 63];
        out[o++] = tb[(v >> 6) & 63];
        out[o++] = '=';
    }
    out[o] = '\0';
    return o;
}

static int b64dec(const char *in, size_t len, uint8_t *out, size_t cap)
{
    int val = 0, bits = 0;
    size_t o = 0;
    for (size_t i = 0; i < len; i++)
    {
        char c = in[i];
        int d;
        if (c >= 'A' && c <= 'Z') d = c - 'A';
        else if (c >= 'a' && c <= 'z') d = c - 'a' + 26;
        else if (c >= '0' && c <= '9') d = c - '0' + 52;
        else if (c == '+') d = 62;
        else if (c == '/') d = 63;
        else continue;              /* '=', CR, LF, spaces */
        val = (val << 6) | d;
        bits += 6;
        if (bits >= 8)
        {
            bits -= 8;
            if (o + 1u >= cap) return -1;     /* reserve room for NUL terminator */
            out[o++] = (uint8_t)((val >> bits) & 0xFF);
        }
    }
    out[o] = '\0';
    return (int)o;
}

/* copy UTF-8 text, cutting at a code-point boundary so it fits max bytes (+ NUL) */
static uint16_t utf8_fit(const char *s, uint16_t max, char *out)
{
    uint16_t n = (uint16_t)strlen(s);
    if (n > max)
    {
        n = max;
        while (n > 0u && ((uint8_t)s[n] & 0xC0u) == 0x80u) n--;   /* s[n] is the first cut byte */
    }
    memcpy(out, s, n);
    out[n] = '\0';
    return n;
}

/* ------------------------------------------------------------------ WebSocket client */
enum { WS_IDLE = 0, WS_OPEN, WS_STOPPING };

/* Core 3.0.1 calls virtual flush per record. Keep the TLS drain and
 * shorten just the extra wait for TCP acknowledgements while streaming. */
class AudioTLS : public BearSSL::WiFiClientSecureCtx {
public:
    bool streaming = false;
    void flush() override { (void)BearSSL::WiFiClientSecureCtx::flush(streaming ? 1u : 0u); }

    /* lwIP is compiled with TCP_SND_BUF=2*MSS (~2920 B).  That caps a new
     * WebSocket uplink at ~18 KB/s on a ~160 ms RTT, too slow for real-time
     * audio.  ClientContext::getPCB() is public and pcb->snd_buf only grows
     * as ACKs arrive (never re-capped), so boost it at runtime for this
     * connection after the TLS handshake.  The segment queue limit is 8;
     * 6*MSS keeps real-time headroom without exhausting the ESP heap. */
    void boost_tcp_sndbuf(unsigned int bytes)
    {
        if (_client != 0)
        {
            struct tcp_pcb *pcb = _client->getPCB();
            if (pcb != 0) pcb->snd_buf = (tcpwnd_size_t)bytes;
        }
    }
};
static AudioTLS s_tls;
static uint32_t s_max_ms, s_overruns, s_drop_base, s_err_base, s_tx_bytes;
static int  s_ws_state = WS_IDLE;
static uint32_t s_seq = 0;
static uint32_t s_t_open = 0;
static uint32_t s_t_stop = 0;
static uint8_t  s_mask_ctr = 0;

/* ws rx parser state */
static uint8_t  s_ws_hdr[14];
static uint16_t s_ws_hdr_len = 0;
static uint16_t s_ws_hdr_have = 0;
static uint32_t s_ws_pay_len = 0;
static uint32_t s_ws_pay_have = 0;
static uint8_t  s_ws_opcode = 0;
static uint16_t s_ws_hdr_need = 2;
static bool     s_ws_in_skip = false;

/* decoded ASR text scratch (static: keep it off the 4 KB ESP stack) */
static char     s_fit_buf[M2_TEXT_MAX + 1];   /* shared text truncation buffer */

/* wgps segment table */
#define MAX_SEGS 40
static String  s_segs[MAX_SEGS];
static int     s_seg_count = 0;
static char    s_last_sent[M2_TEXT_MAX + 2];
static uint16_t s_last_sent_len = 0;

/* HTTP upgrade finishes before the first WS frame. */
/* 960 B PCM -> 1280 B base64 + JSON envelope with raw/16000/1/16 metadata
 * = 1442 B.  The old 1432 cap was sized for metadata-less M2 JSON and made
 * every I-version audio write fail before the first WS send. */
static constexpr size_t OUT_CAP = 1536;
static union {
    struct { char path[700], req[1400], head[256]; } http;
    struct { char packet[8 + OUT_CAP]; alignas(4) uint8_t pcm[960]; } audio;
} s_work;
#define s_out_buf (s_work.audio.packet + 8)
#define s_audio_acc (s_work.audio.pcm)
static uint16_t s_audio_acc_len = 0;

static bool ws_write(const uint8_t *p, size_t n)
{
    uint32_t t0 = millis();
    while (n > 0u)
    {
        int w = (int)s_tls.write(p, n);
        if (w > 0)
        {
            p += w; n -= (size_t)w;
            t0 = millis();
        }
        else if (w < 0 || (millis() - t0) > 3000u)
        {
            return false;
        }
        yield();
    }
    return true;
}

static bool ws_send_frame(uint8_t opcode, const uint8_t *payload, size_t len)
{
    uint8_t hdr[14];
    size_t h = 0;
    hdr[h++] = (uint8_t)(0x80u | (opcode & 0x0Fu));
    if (len < 126u)
    {
        hdr[h++] = (uint8_t)(0x80u | len);
    }
    else
    {
        hdr[h++] = 0x80u | 126u;
        hdr[h++] = (uint8_t)(len >> 8);
        hdr[h++] = (uint8_t)(len & 0xFFu);
    }
    uint8_t mask[4];
    for (int i = 0; i < 4; i++) mask[i] = (uint8_t)random(256);
    memcpy(&hdr[h], mask, 4);
    h += 4;
    if (len >= OUT_CAP) return false;
    uint8_t *body = (uint8_t *)s_out_buf;
    memcpy(body - h, hdr, h);
    for (size_t i = 0; i < len; ++i) body[i] = payload[i] ^ mask[i & 3u];
    return ws_write(body - h, h + len);
}

static void ws_reset_session(void)
{
    s_ws_state = WS_IDLE;
    s_ws_hdr_len = 0; s_ws_hdr_have = 0; s_ws_pay_len = 0; s_ws_pay_have = 0;
    s_ws_hdr_need = 2; s_ws_in_skip = false;
    for (int i = 0; i < MAX_SEGS; i++) s_segs[i] = "";
    s_seg_count = 0;
    s_full_text[0] = '\0';
    s_last_sent[0] = '\0'; s_last_sent_len = 0;
    s_audio_acc_len = 0;
    s_audio_rx = 0;
    s_max_ms = s_overruns = s_tx_bytes = 0;
}

static void ws_close(void)
{
    s_tls.streaming = false;
    if (s_tls.connected())
    {
        s_tls.stop();
    }
    ws_reset_session();
    DBG("[m2] ws closed, heap=%u\n", (unsigned)ESP.getFreeHeap());
}

/* ---- result merge (wpgs) ---- */
static String s_segs_tmp[MAX_SEGS];

static void apply_result(const char *inner_json)
{
    /* iFlytek result.text decodes to only a few hundred bytes of JSON.  While
     * the outer WS document + TLS buffers are allocated the free heap dips to
     * ~1.6 KB; a 1536-byte second document then fails ("inner doc nomem") and
     * loses PARTIAL tokens.  1024 B is ample for the inner result and fits. */
    DynamicJsonDocument doc(1024);
    if (doc.capacity() == 0u)
    {
        status_send(FRAME_STATUS_OK, "inner doc nomem");
        return;
    }
    DeserializationError err = deserializeJson(doc, inner_json);
    if (err)
    {
        DBG("[m2] inner json err=%s\n", err.c_str());
        {
            char m[64];
            snprintf(m, sizeof(m), "inner json err %s", err.c_str());
            status_send(FRAME_STATUS_OK, m);
        }
        return;
    }

    static char txt[900];
    uint16_t tl = 0;
    JsonArray ws = doc["ws"].as<JsonArray>();
    for (JsonObject w : ws)
    {
        JsonArray cw = w["cw"].as<JsonArray>();
        for (JsonObject c : cw)
        {
            const char *word = c["w"] | "";
            while (*word != '\0' && tl < sizeof(txt) - 1u) txt[tl++] = *word++;
        }
    }
    txt[tl] = '\0';

    /* Python semantics of the reference probe:  segs[a-1 : b] = [txt]  */
    const char *pgs = doc["pgs"] | "apd";
    const char *rst = doc["rst"] | "";
    JsonArray rg = doc["rg"].as<JsonArray>();
    if (rst[0] == 'r' || rst[0] == 'R')      /* rst=="rpl" means replace (pgs may be rpl/apd) */
    {
        /* handled below through pgs; keep for robustness */
    }
    if (strcmp(pgs, "rpl") == 0 && rg.size() >= 2)
    {
        int a = rg[0] | 0, b = rg[1] | 0;
        if (a >= 1 && b >= a && a <= MAX_SEGS)
        {
            if (b > MAX_SEGS) b = MAX_SEGS;
            int old_n = s_seg_count;
            int head = a - 1;
            int tail_from = (b < old_n) ? b : old_n;
            int tail_n = old_n - tail_from;
            int new_n = head + 1 + tail_n;
            if (new_n > MAX_SEGS) new_n = MAX_SEGS;

            for (int i = 0; i < new_n; i++) s_segs_tmp[i] = "";
            for (int i = 0; i < head && i < new_n; i++) s_segs_tmp[i] = s_segs[i];
            if (head < new_n) s_segs_tmp[head] = txt;
            for (int i = 0; i < tail_n && head + 1 + i < new_n; i++) s_segs_tmp[head + 1 + i] = s_segs[tail_from + i];
            for (int i = 0; i < new_n; i++) s_segs[i] = s_segs_tmp[i];
            for (int i = new_n; i < old_n && i < MAX_SEGS; i++) s_segs[i] = "";
            s_seg_count = new_n;
        }
    }
    else
    {
        if (s_seg_count < MAX_SEGS) s_segs[s_seg_count++] = txt;
        else DBG("[m2] seg overflow old=%d\n", s_seg_count);
    }

    /* join */
    size_t o = 0;
    for (int i = 0; i < s_seg_count && o < M2_FULL_MAX - 1u; i++)
    {
        const char *p = s_segs[i].c_str();
        while (*p != '\0' && o < M2_FULL_MAX - 1u) s_full_text[o++] = *p++;
    }
    s_full_text[o] = '\0';
}

/* Handle one complete ws frame payload. */
static void ws_on_frame(uint8_t opcode, uint8_t *data, uint32_t len)
{
    if (opcode == 0x9u)            /* ping -> pong */
    {
        ws_send_frame(0xAu, data, len);
        return;
    }
    if (opcode == 0xAu) return;    /* pong */
    if (opcode == 0x8u)            /* close */
    {
        if (s_ws_state == WS_STOPPING)
        {
            /* server closed: deliver what we have as final */
            char *fit = s_fit_buf;
            uint16_t n = utf8_fit(s_full_text, M2_TEXT_MAX, fit);
            link_send(FRAME_TYPE_ASR_FINAL, (const uint8_t *)fit, n);
        }
        else
        {
            status_send(FRAME_STATUS_TIMEOUT, "ws closed by server");
        }
        ws_close();
        return;
    }
    if (opcode != 0x1u) return;    /* only text frames carry results */

    /* ws_feed() copies payload bytes but never terminates them.  deserializeJson(const char*)
     * reads until NUL, so without this the parser sees stale bytes from the previous frame
     * and drops every result (symptom: no [ASR] PARTIAL at all, FINAL len=0). */
    if (len == 0u || len >= sizeof(s_ws_frame)) return;
    data[len] = '\0';

    DynamicJsonDocument doc(2560);
    if (doc.capacity() == 0u)
    {
        status_send(FRAME_STATUS_OK, "outer doc nomem");
        return;
    }
    DeserializationError err = deserializeJson(doc, (const char *)data);
    if (err)
    {
        DBG("[m2] outer json err=%s len=%u\n", err.c_str(), (unsigned)len);
        {
            char m[64];
            snprintf(m, sizeof(m), "outer json err %s len=%u", err.c_str(), (unsigned)len);
            status_send(FRAME_STATUS_OK, m);
        }
        return;
    }

    JsonObject h = doc["header"].as<JsonObject>();
    int code = h["code"] | -1;
    int hstatus = h["status"] | -1;
    const char *hmsg = h["message"] | "";
    DBG("[m2] xf: status=%d code=%d msg=%s len=%u heap=%u\n", hstatus, code, hmsg, (unsigned)len, (unsigned)ESP.getFreeHeap());
#if M2_DIAG
    {
        char m[72];
        snprintf(m, sizeof(m), "xf st=%d code=%d len=%u heap=%u", hstatus, code, (unsigned)len, (unsigned)ESP.getFreeHeap());
        status_send(FRAME_STATUS_OK, m);
    }
#endif

    if (code != 0)
    {
        char m[96];
        snprintf(m, sizeof(m), "xf code=%d %s", code, hmsg);
        uint8_t sc = FRAME_STATUS_AUTH_FAIL;
        if (code == 11200 || code == 11201) sc = FRAME_STATUS_AUTH_FAIL;
        else if (code == 10114 || code == 10115) sc = FRAME_STATUS_TIMEOUT;
        status_send(sc, m);
        ws_close();
        return;
    }

    JsonObject result = doc["payload"]["result"].as<JsonObject>();
    const char *b64 = result["text"] | (const char *)0;
    if (b64 == 0 || b64[0] == '\0')
    {
        /* no result in this message; if it is the last one, finish anyway */
        if (hstatus == 2)
        {
            status_send(FRAME_STATUS_OK, "xf final without text field");
            char *fit = s_fit_buf;
            uint16_t n = utf8_fit(s_full_text, M2_TEXT_MAX, fit);
            link_send(FRAME_TYPE_ASR_FINAL, (const uint8_t *)fit, n);
            ws_close();
        }
        return;
    }

    int dl = b64dec(b64, strlen(b64), s_b64_buf, sizeof(s_b64_buf) - 1u);
    if (dl <= 0)
    {
        status_send(FRAME_STATUS_OK, "b64 decode failed");
        return;
    }
    s_b64_buf[dl] = '\0';
    apply_result((const char *)s_b64_buf);

    char *fit = s_fit_buf;
    if (hstatus == 2)
    {
        uint16_t n = utf8_fit(s_full_text, M2_TEXT_MAX, fit);
#if M2_DIAG
        {
            char m[64];
            snprintf(m, sizeof(m), "FINAL n=%u segs=%d heap=%u", (unsigned)n, s_seg_count, (unsigned)ESP.getFreeHeap());
            status_send(FRAME_STATUS_OK, m);
        }
#endif
        link_send(FRAME_TYPE_ASR_FINAL, (const uint8_t *)fit, n);
        DBG("[m2] FINAL (%u B)\n", (unsigned)n);
        ws_close();
    }
    else
    {
        uint16_t n = utf8_fit(s_full_text, M2_TEXT_MAX, fit);
        if (n != s_last_sent_len || memcmp(fit, s_last_sent, n) != 0)
        {
            memcpy(s_last_sent, fit, (size_t)n + 1u);
            s_last_sent_len = n;
            link_send(FRAME_TYPE_ASR_PARTIAL, (const uint8_t *)fit, n);
        }
    }
}

/* Feed one TLS byte into the ws frame parser. */
static void ws_feed(uint8_t b)
{
    if (s_ws_hdr_have < s_ws_hdr_need)
    {
        s_ws_hdr[s_ws_hdr_have++] = b;
        if (s_ws_hdr_have == 2u)
        {
            uint8_t b1 = s_ws_hdr[1];
            uint8_t plen7 = b1 & 0x7Fu;
            uint16_t need = 2u;
            if (plen7 == 126u) need = 4u;
            else if (plen7 == 127u) need = 10u;
            if ((b1 & 0x80u) != 0u) need = (uint16_t)(need + 4u);   /* mask from server (not expected) */
            s_ws_opcode = s_ws_hdr[0] & 0x0Fu;
            s_ws_hdr_need = need;
        }
        if (s_ws_hdr_have == s_ws_hdr_need)
        {
            uint8_t plen7 = s_ws_hdr[1] & 0x7Fu;
            uint32_t len = plen7;
            if (plen7 == 126u) len = ((uint32_t)s_ws_hdr[2] << 8) | s_ws_hdr[3];
            else if (plen7 == 127u)
            {
                len = 0;
                for (int i = 0; i < 8; i++) len = (len << 8) | s_ws_hdr[2 + i];
            }
            s_ws_pay_len = len;
            s_ws_pay_have = 0;
            s_ws_in_skip = (len >= sizeof(s_ws_frame));   /* need 1 spare byte for the trailing NUL */
            if (len == 0u)
            {
                ws_on_frame(s_ws_opcode, s_ws_frame, 0);
                s_ws_hdr_have = 0; s_ws_hdr_need = 2;
            }
        }
        return;
    }

    if (s_ws_in_skip)
    {
        s_ws_pay_have++;
        if (s_ws_pay_have >= s_ws_pay_len)
        {
            s_ws_hdr_have = 0; s_ws_hdr_need = 2;
            s_ws_pay_len = 0; s_ws_pay_have = 0; s_ws_in_skip = false;
        }
        return;
    }
    s_ws_frame[s_ws_pay_have++] = b;
    if (s_ws_pay_have >= s_ws_pay_len)
    {
        s_ws_hdr_have = 0; s_ws_hdr_need = 2;
        ws_on_frame(s_ws_opcode, s_ws_frame, s_ws_pay_len);
        s_ws_pay_len = 0; s_ws_pay_have = 0;
    }
}

static void ws_pump(void)
{
    if (s_ws_state == WS_IDLE) return;
    if (!s_tls.connected() && s_tls.available() == 0)
    {
        /* TLS dropped */
        if (s_ws_state == WS_STOPPING)
        {
            char *fit = s_fit_buf;
            uint16_t n = utf8_fit(s_full_text, M2_TEXT_MAX, fit);
            link_send(FRAME_TYPE_ASR_FINAL, (const uint8_t *)fit, n);
        }
        else
        {
            status_send(FRAME_STATUS_TIMEOUT, "ws disconnected");
        }
        ws_close();
        return;
    }
    /* Drain a bounded number of bytes per call so serial polling is not starved. */
    int budget = 1024;
    while (budget > 0)
    {
        int n = s_tls.available();
        if (n <= 0) break;
        uint8_t tmp[64];
        if (n > (int)sizeof(tmp)) n = (int)sizeof(tmp);
        int r = s_tls.read(tmp, (size_t)n);
        if (r <= 0) break;
        for (int i = 0; i < r; i++)
        {
            ws_feed(tmp[i]);
            if (s_ws_state == WS_IDLE) return;
        }
        budget -= r;
    }
}

/* ---- session start ---- */
static bool ws_connect_and_start(void)
{
    if (s_host[0] == '\0' || s_date[0] == '\0' || s_auth[0] == '\0' || s_appid[0] == '\0')
    {
        status_send(FRAME_STATUS_AUTH_FAIL, "no AUTH_HDR");
        return false;
    }
    if (WiFi.status() != WL_CONNECTED)
    {
        status_send(FRAME_STATUS_WIFI_DOWN, "wifi down");
        return false;
    }

    ws_reset_session();
    DBG("[m2] TLS connect, heap=%u\n", (unsigned)ESP.getFreeHeap());
    uint32_t t0 = millis();
    {
        char m[64];
        snprintf(m, sizeof(m), "connecting heap=%u stack=%u", (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getFreeContStack());
        status_send(FRAME_STATUS_OK, m);
    }

    /* DNS first (bounded): BearSSL's connect(host) would use the 15 s default for
     * DNS and then another 15 s for the handshake, which is longer than the
     * STM32's ASR_WAIT_READY_MS (25 s).  Resolve here with a short budget. */
    IPAddress remote;
    if (!WiFi.hostByName(M2_TLS_HOST, remote, (int)M2_DNS_TIMEOUT_MS))
    {
        DBG("[m2] DNS failed after %lu ms heap=%u\n", (unsigned long)(millis() - t0), (unsigned)ESP.getFreeHeap());
        status_send(FRAME_STATUS_TIMEOUT, "dns fail");
        return false;
    }
    DBG("[m2] DNS ok %u.%u.%u.%u after %lu ms\n", remote[0], remote[1], remote[2], remote[3],
        (unsigned long)(millis() - t0));
    status_send(FRAME_STATUS_OK, "dns ok");

    s_tls.setInsecure();                       /* no cert store on ESP: save flash/RAM */
    /* ASR replies observed <=676 B; RX 4096 frees 4 KB heap for a larger TCP
     * send queue.  Uplink is the bottleneck, not downlink. */
    s_tls.setBufferSizes(4096, OUT_CAP);
    s_tls.setTimeout((unsigned long)M2_TCP_TIMEOUT_MS);   /* TCP connect / handshake wait budget */
    if (!s_tls.connect(remote, 443))
    {
        DBG("[m2] TLS connect failed after %lu ms heap=%u\n", (unsigned long)(millis() - t0), (unsigned)ESP.getFreeHeap());
        s_tls.stop();
        status_send(FRAME_STATUS_TIMEOUT, "tls connect fail");
        return false;
    }
    /* Grow this connection's lwIP send window from 2*MSS (2920 B) to 7*MSS
     * (8760 B) so 16 kHz/16-bit PCM (~46 KB/s on the wire) can stream in
     * real time.  snd_buf only grows on ACKs, so the boost persists. */
    s_tls.boost_tcp_sndbuf(6u * 1460u);
    DBG("[m2] TLS up in %lu ms heap=%u\n", (unsigned long)(millis() - t0), (unsigned)ESP.getFreeHeap());
    status_send(FRAME_STATUS_OK, "tls up");

    /* build GET /v1?host=..&date=..&authorization=.. */
    /* static: these three used to be local (700+1400+256 = ~2.4 KB) and pushed the
     * frame to ~2.4 KB inside the 4 KB loop-cont stack; keep them off the stack. */
    auto &path = s_work.http.path;
    auto &req = s_work.http.req;
    auto &head = s_work.http.head;
    int p = snprintf(path, sizeof(path), "GET %s?host=", M2_ASR_PATH);
    url_encode(s_host, &path[p], sizeof(path) - (size_t)p);
    p = (int)strlen(path);
    p += snprintf(&path[p], sizeof(path) - (size_t)p, "&date=");
    url_encode(s_date, &path[p], sizeof(path) - (size_t)p);
    p = (int)strlen(path);
    p += snprintf(&path[p], sizeof(path) - (size_t)p, "&authorization=");
    url_encode(s_auth, &path[p], sizeof(path) - (size_t)p);
    p = (int)strlen(path);
    p += snprintf(&path[p], sizeof(path) - (size_t)p, " HTTP/1.1\r\n");

    uint8_t rnd[16];
    uint32_t seed = micros() ^ (millis() << 7);
    seed ^= (uint32_t)ESP.getCycleCount();
    for (int i = 0; i < 4; i++)
    {
        seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5;
        rnd[i * 4 + 0] = (uint8_t)(seed); rnd[i * 4 + 1] = (uint8_t)(seed >> 8);
        rnd[i * 4 + 2] = (uint8_t)(seed >> 16); rnd[i * 4 + 3] = (uint8_t)(seed >> 24);
    }
    char key64[32];
    b64enc(rnd, 16, key64);

    int rn = snprintf(req, sizeof(req),
        "%s"
        "Host: %s\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n",
        path, M2_TLS_HOST, key64);
    if (rn <= 0 || rn >= (int)sizeof(req))
    {
        s_tls.stop();
        status_send(FRAME_STATUS_TIMEOUT, "req too long");
        return false;
    }
    if (!ws_write((const uint8_t *)req, (size_t)rn))
    {
        s_tls.stop();
        status_send(FRAME_STATUS_TIMEOUT, "ws req write fail");
        return false;
    }

    /* read handshake response header */
    int hh = 0;
    bool hok = false;
    uint32_t t1 = millis();
    while ((millis() - t1) < 6000u)
    {
        if (s_tls.available() <= 0)
        {
            yield();
            continue;
        }
        uint8_t c;
        if (s_tls.read(&c, 1) != 1) continue;
        if (hh < (int)sizeof(head) - 1 && !hok) head[hh++] = (char)c;
        if (hh >= 4 && head[hh - 4] == '\r' && head[hh - 3] == '\n' && head[hh - 2] == '\r' && head[hh - 1] == '\n')
        {
            hok = true;
            break;
        }
    }
    head[hh] = '\0';
    DBG("[m2] handshake: %.40s\n", head);
    if (!hok || strstr(head, " 101 ") == 0)
    {
        /* collect rest? just close */
        s_tls.stop();
        status_send(FRAME_STATUS_AUTH_FAIL, "ws handshake fail");
        return false;
    }
    /* first frame: parameter + empty audio status 0 seq 0 */
    static const char PARAM[] =
        "\"parameter\":{\"iat\":{\"language\":\"zh_cn\",\"accent\":\"mandarin\",\"domain\":\"spark_asr_v2\","
        "\"eos\":60000,\"dwa\":\"wpgs\",\"result\":{\"encoding\":\"utf8\",\"compress\":\"raw\",\"format\":\"json\"}}},";
    int n = snprintf(s_out_buf, OUT_CAP,
        "{\"header\":{\"app_id\":\"%s\",\"status\":0},%s"
        "\"payload\":{\"audio\":{\"encoding\":\"raw\",\"sample_rate\":16000,\"channels\":1,\"bit_depth\":16,"
        "\"status\":0,\"seq\":0,\"audio\":\"\"}}}",
        s_appid, PARAM);
    if (n <= 0 || (size_t)n >= OUT_CAP || !ws_send_frame(0x1u, (const uint8_t *)s_out_buf, (size_t)n))
    {
        s_tls.stop();
        status_send(FRAME_STATUS_TIMEOUT, "ws first frame fail");
        return false;
    }
    s_seq = 1;
    s_tls.streaming = true;
    s_err_base = s_parser.err_count;
    s_drop_base = s_parser.drop_count;
    (void)Serial.hasOverrun();
    s_ws_state = WS_OPEN;
    s_t_open = millis();
    status_send(FRAME_STATUS_OK, "ASR_READY");
    audio_credit_send((uint8_t)M3_AUDIO_WINDOW);   /* initial upload window */
    DBG("[m2] ASR_READY seq=1 heap=%u\n", (unsigned)ESP.getFreeHeap());
    return true;
}

static bool send_audio_frame(const uint8_t *pcm, uint16_t len, uint8_t istatus)
{
    /* s_b64_buf (2560 B) is only used on the ws receive path, never while send_audio_frame
     * runs -> reuse it as base64 scratch instead of adding another 1 KB buffer to BSS. */
    char *b64 = (char *)s_b64_buf;
    b64enc(pcm, len, b64);
    int n = snprintf(s_out_buf, OUT_CAP,
        "{\"header\":{\"app_id\":\"%s\",\"status\":%u},"
        "\"payload\":{\"audio\":{\"encoding\":\"raw\",\"sample_rate\":16000,\"channels\":1,\"bit_depth\":16,"
        "\"status\":%u,\"seq\":%lu,\"audio\":\"%s\"}}}",
        s_appid, (unsigned)istatus, (unsigned)istatus, (unsigned long)s_seq, b64);
    uint32_t start = millis();
    if (n <= 0 || (size_t)n >= OUT_CAP || !ws_send_frame(0x1u, (const uint8_t *)s_out_buf, (size_t)n))
    {
        status_send(FRAME_STATUS_TIMEOUT, "audio write failed");
        ws_close();
        return false;
    }
    uint32_t elapsed = millis() - start;
    if (elapsed > s_max_ms) s_max_ms = elapsed;
    if (istatus == 1u) s_tx_bytes += len;
    ++s_seq;
    return true;
}

/* ====================================================================================
 * M3 LLM proxy: STM32-owned JSON -> HTTPS POST DeepSeek -> SSE -> LLM_DELTA frames
 * ==================================================================================== */

static bool s_sse_got_content = false;
static bool s_sse_saw_done = false;
static bool s_sse_saw_finish = false;
static bool s_sse_failed = false;
static uint8_t s_sse_code = 0;
static char s_sse_msg[100];
static uint32_t s_sse_lines = 0;
static uint32_t s_sse_bad_lines = 0;
static uint32_t s_sse_deltas = 0;
static uint32_t s_sse_bytes = 0;

static bool llm_ci_has(const char *hay, const char *needle)
{
    size_t nl = strlen(needle);
    for (; *hay != '\0'; hay++)
    {
        size_t i;
        for (i = 0; i < nl; i++)
        {
            char a = hay[i];
            char b = needle[i];
            if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
            if (a != b) break;
        }
        if (i == nl) return true;
    }
    return false;
}

static int llm_hex_digit(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* While llm_run() blocks on TLS, still answer PING and accept LLM_CANCEL.
 * Once a cancel frame is seen, unread bytes stay in Serial for the outer poll_rx(). */
static void llm_poll_control(void)
{
    int guard = 0;
    while (!s_llm_cancelled && Serial.available() > 0 && guard++ < 16384)
    {
        int c = Serial.read();
        if (c < 0) break;
        if (frame_parser_feed(&s_parser, (uint8_t)c, &s_rx_frame))
        {
            if (s_rx_frame.type == FRAME_TYPE_LLM_CANCEL)
            {
                s_llm_cancelled = true;
                DBG("[m3] LLM_CANCEL received while streaming\n");
                break;
            }
            else if (s_rx_frame.type == FRAME_TYPE_PING)
            {
                link_send(FRAME_TYPE_PONG, 0, 0);
            }
            else if (s_rx_frame.type == FRAME_TYPE_PONG)
            {
                /* link alive */
            }
            else if (s_rx_frame.type == FRAME_TYPE_TIME_REQ)
            {
                s_time_req_pending = true;          /* e.g. STM32 reset while an old HTTP stream was finishing */
            }
            else
            {
                DBG("[m3] unexpected frame 0x%02X while LLM active (ignored)\n", (unsigned)s_rx_frame.type);
            }
        }
    }
}

static bool llm_write_all(const uint8_t *p, size_t n)
{
    uint32_t t0 = millis();
    while (n > 0u)
    {
        llm_poll_control();
        if (s_llm_cancelled) return false;
        int w = (int)s_tls.write(p, n);
        if (w > 0)
        {
            p += w;
            n -= (size_t)w;
            t0 = millis();
        }
        else if (w < 0 || (uint32_t)(millis() - t0) > 6000u)
        {
            return false;
        }
        yield();
    }
    return true;
}

static void llm_emit_content(const char *text)
{
    size_t total = strlen(text);
    size_t pos = 0;
    while (pos < total)
    {
        size_t rem = total - pos;
        if (rem > FRAME_MAX_PAYLOAD) rem = FRAME_MAX_PAYLOAD;
        /* Never split a multi-byte UTF-8 sequence across two DELTA frames. */
        if (pos + rem < total)
        {
            while (rem > 1u && (((uint8_t)text[pos + rem] & 0xC0u) == 0x80u)) rem--;
        }
        link_send(FRAME_TYPE_LLM_DELTA, (const uint8_t *)(text + pos), (uint16_t)rem);
        s_sse_deltas++;
        s_sse_bytes += (uint32_t)rem;
        s_sse_got_content = true;
        pos += rem;
    }
}

/* Handle one complete SSE line (terminated by LF, CR already removed).
 * Returns true for "data: [DONE]". */
static bool llm_sse_line(char *line, uint16_t len, DynamicJsonDocument &doc)
{
    char *data;

    s_sse_lines++;
    if (len == 0u || line[0] == ':') return false;      /* SSE comment / keepalive */
    if (strncmp(line, "data:", 5) != 0) return false;      /* event:, id:, retry: */
    data = line + 5;
    if (*data == ' ') data++;
    if (strcmp(data, "[DONE]") == 0)
    {
        s_sse_saw_done = true;
        return true;
    }

    /* Reuse the LLM-request-scoped heap pool for every SSE delta.  clear()
     * keeps capacity between lines; the caller destroys/frees it when this
     * answer ends, before TTS/next ASR, so it never permanently takes heap. */
    doc.clear();
    DeserializationError err = deserializeJson(doc, data);
    if (err)
    {
        s_sse_bad_lines++;
        DBG("[m3] sse json err=%s len=%u\n", err.c_str(), (unsigned)strlen(data));
        return false;
    }

    JsonVariant errv = doc["error"];
    if (!errv.isNull())
    {
        const char *m = errv["message"] | "deepseek stream error";
        s_sse_failed = true;
        s_sse_code = FRAME_STATUS_TIMEOUT;              /* default -> request failed UI */
        if (strstr(m, "authentication") != 0 || strstr(m, "api key") != 0) s_sse_code = FRAME_STATUS_AUTH_FAIL;
        else if (strstr(m, "balance") != 0 || strstr(m, "quota") != 0) s_sse_code = FRAME_STATUS_NO_QUOTA;
        strncpy(s_sse_msg, m, sizeof(s_sse_msg) - 1u);
        s_sse_msg[sizeof(s_sse_msg) - 1u] = '\0';
        return false;
    }

    JsonVariant choices = doc["choices"];
    if (!choices.isNull() && choices.size() > 0u)
    {
        JsonObject c0 = choices[0];
        JsonVariant cv = c0["delta"]["content"];
        if (!cv.isNull())
        {
            const char *content = cv.as<const char *>();
            if (content != 0 && content[0] != '\0') llm_emit_content(content);
        }
        JsonVariant fr = c0["finish_reason"];
        if (!fr.isNull()) s_sse_saw_finish = true;
    }
    return false;
}

static void llm_http_error(uint8_t code, const char *detail)
{
    char msg[100];
    if (detail != 0 && strncmp(detail, "llm", 3) == 0)
        snprintf(msg, sizeof(msg), "%s", detail);
    else
        snprintf(msg, sizeof(msg), "llm %s", detail != 0 ? detail : "request failed");
    status_send(code, msg);
    DBG("[m3] LLM error code=%u %s heap=%u\n", (unsigned)code, msg, (unsigned)ESP.getFreeHeap());
}

/* Blocking (but ping/cancel-aware) HTTPS/SSE session.  Body was reassembled in
 * s_llm_body by handle_frame(); on return the outer poll_rx() resumes. */
static void llm_run(void)
{
    uint32_t t_start = millis();
    uint32_t t_last_rx;
    /* Allocated on heap for this request only; see llm_sse_line(). */
    DynamicJsonDocument sse_doc(1024);
    uint16_t body_len = s_llm_body_len;
    int hn, status = 0;
    bool chunked, cancelled_by_user = false, timed_out = false;
    char *hreq = s_work.http.req;
    char *hdr = s_llm_body;                /* body is sent before this is reused for headers */

    s_llm_cancelled = false;
    s_sse_got_content = false;
    s_sse_saw_done = false;
    s_sse_saw_finish = false;
    s_sse_failed = false;
    s_sse_code = 0;
    s_sse_msg[0] = '\0';
    s_sse_lines = s_sse_bad_lines = s_sse_deltas = s_sse_bytes = 0;
    s_llm_line_len = 0;
    s_llm_line_overflow = false;

    if (body_len == 0u || s_llm_body_overflow)
    {
        llm_http_error(5, "llm body empty/overflow");
        return;
    }
    if (s_auth[0] == '\0' || strncmp(s_auth, "Bearer ", 7) != 0)
    {
        llm_http_error(FRAME_STATUS_AUTH_FAIL, "no Bearer AUTH_HDR for LLM");
        return;
    }
    if (WiFi.status() != WL_CONNECTED)
    {
        llm_http_error(FRAME_STATUS_WIFI_DOWN, "wifi down");
        return;
    }
    if (s_ws_state != WS_IDLE) ws_close();

    {
        char m[64];
        snprintf(m, sizeof(m), "llm connecting body=%u heap=%u", (unsigned)body_len, (unsigned)ESP.getFreeHeap());
        status_send(FRAME_STATUS_OK, m);
    }
    IPAddress remote;
    if (!WiFi.hostByName(M3_LLM_HOST, remote, 6000))
    {
        llm_http_error(FRAME_STATUS_TIMEOUT, "llm dns fail");
        return;
    }
    s_tls.streaming = false;
    s_tls.setInsecure();                    /* same M2 constraint: no cert store on this ESP */
    /* DeepSeek SSE is short text: 4 KB RX is ample and saves 4 KB of the
     * tight runtime heap during LLM parsing.  ASR/TTS buffer sizes unchanged. */
    s_tls.setBufferSizes(4096, 1440);
    s_tls.setTimeout(6000);
    /* Use the hostname overload so BearSSL sends SNI for api.deepseek.com. */
    if (!s_tls.connect(M3_LLM_HOST, 443))
    {
        s_tls.stop();
        llm_http_error(FRAME_STATUS_TIMEOUT, "llm tls connect fail");
        return;
    }
    llm_poll_control();
    if (s_llm_cancelled)
    {
        cancelled_by_user = true;
        goto done;
    }
    status_send(FRAME_STATUS_OK, "llm tls up");

    hn = snprintf(hreq, sizeof(s_work.http.req),
        "POST %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "User-Agent: qmzy-m3/1.0\r\n"
        "Authorization: %s\r\n"
        "Accept: application/json, text/event-stream\r\n"
        "Content-Type: application/json\r\n"
        "Accept-Encoding: identity\r\n"
        "Connection: close\r\n"
        "Content-Length: %u\r\n\r\n",
        M3_LLM_PATH, M3_LLM_HOST, s_auth, (unsigned)body_len);
    if (hn <= 0 || hn >= (int)sizeof(s_work.http.req))
    {
        llm_http_error(FRAME_STATUS_TIMEOUT, "llm request hdr too long");
        goto done;
    }
    if (!llm_write_all((const uint8_t *)hreq, (size_t)hn) ||
        !llm_write_all((const uint8_t *)s_llm_body, (size_t)body_len))
    {
        if (s_llm_cancelled) cancelled_by_user = true;
        else llm_http_error(FRAME_STATUS_TIMEOUT, "llm request write fail");
        goto done;
    }
    DBG("[m3] LLM POST sent body=%u heap=%u\n", (unsigned)body_len, (unsigned)ESP.getFreeHeap());

    /* Reuse s_llm_body as the response-header buffer. */
    s_llm_body_len = 0;
    t_last_rx = millis();
    for (;;)
    {
        llm_poll_control();
        if (s_llm_cancelled) { cancelled_by_user = true; goto done; }
        if (s_tls.available() > 0)
        {
            char c;
            int r = s_tls.read(&c, 1);
            if (r == 1)
            {
                if (s_llm_body_len < (uint16_t)(sizeof(s_llm_body) - 1u))
                {
                    s_llm_body[s_llm_body_len++] = c;
                }
                else
                {
                    llm_http_error(FRAME_STATUS_TIMEOUT, "llm response header too large");
                    goto done;
                }
                if (s_llm_body_len >= 4u &&
                    s_llm_body[s_llm_body_len - 4u] == '\r' && s_llm_body[s_llm_body_len - 3u] == '\n' &&
                    s_llm_body[s_llm_body_len - 2u] == '\r' && s_llm_body[s_llm_body_len - 1u] == '\n')
                {
                    break;
                }
                continue;
            }
        }
        else if (!s_tls.connected() && s_tls.available() <= 0)
        {
            llm_http_error(FRAME_STATUS_TIMEOUT, "llm closed before headers");
            goto done;
        }
        yield();
        if ((uint32_t)(millis() - t_start) > M3_LLM_HDR_TIMEOUT_MS)
        {
            llm_http_error(FRAME_STATUS_TIMEOUT, "llm header timeout");
            goto done;
        }
    }
    s_llm_body[s_llm_body_len] = '\0';
    {
        char *sp = strchr(hdr, ' ');
        if (strncmp(hdr, "HTTP/", 5) != 0 || sp == 0) status = 0;
        else status = atoi(sp + 1);
    }
    chunked = llm_ci_has(hdr, "Transfer-Encoding: chunked");
    DBG("[m3] HTTP status=%d chunked=%d hdr=%u heap=%u\n", status, chunked ? 1 : 0,
        (unsigned)s_llm_body_len, (unsigned)ESP.getFreeHeap());

    if (status != 200)
    {
        /* Drain a bounded part of the error body and surface DeepSeek's message. */
        uint16_t bn = 0;
        uint32_t te = millis();
        while ((uint32_t)(millis() - te) < 1500u && bn < (uint16_t)(sizeof(s_llm_line) - 1u))
        {
            llm_poll_control();
            if (s_llm_cancelled) { cancelled_by_user = true; goto done; }
            if (s_tls.available() > 0)
            {
                char c;
                if (s_tls.read(&c, 1) != 1) break;
                s_llm_line[bn++] = c;
                te = millis();
            }
            else if (!s_tls.connected() && s_tls.available() <= 0) break;
            else yield();
        }
        s_llm_line[bn] = '\0';
        {
            char msg[100];
            char *mp = strstr(s_llm_line, "\"message\"");
            uint16_t mo = 0;
            if (mp != 0)
            {
                mp = strchr(mp + 9, ':');
                if (mp != 0)
                {
                    mp++;
                    while (*mp == ' ' || *mp == '\t') mp++;
                    if (*mp == '"')
                    {
                        mp++;
                        while (*mp != '\0' && *mp != '"' && mo < 78u)
                        {
                            if (*mp == '\\' && mp[1] != '\0') mp++;
                            msg[mo++] = *mp++;
                        }
                    }
                }
            }
            msg[mo] = '\0';
            {
                char full[100];
                if (mo > 0u) snprintf(full, sizeof(full), "llm HTTP %d %s", status, msg);
                else snprintf(full, sizeof(full), "llm HTTP %d", status);
                {
                    uint8_t code = 5;
                    if (status == 401 || status == 403) code = FRAME_STATUS_AUTH_FAIL;
                    else if (status == 402 || status == 429) code = FRAME_STATUS_NO_QUOTA;
                    else if (status >= 500 || status == 408 || status == 504) code = FRAME_STATUS_TIMEOUT;
                    llm_http_error(code, full);
                }
            }
        }
        goto done;
    }

    /* ---- SSE body: optional chunked transfer decoding, then line assembly ---- */
    t_last_rx = millis();
    {
        enum { CH_SIZE = 0, CH_DATA, CH_DATA_CR, CH_DATA_LF, CH_TRAILER } ch = CH_SIZE;
        uint32_t chunk_left = 0;
        uint32_t chunk_size = 0;
        bool chunk_digits = false, chunk_ext = false, chunk_zero = false;
        for (;;)
        {
            uint8_t buf[128];
            int avail, want, r, i;

            llm_poll_control();
            if (s_llm_cancelled) { cancelled_by_user = true; goto done; }
            avail = s_tls.available();
            if (avail > 0)
            {
                want = avail > (int)sizeof(buf) ? (int)sizeof(buf) : avail;
                r = s_tls.read(buf, (size_t)want);
                if (r > 0)
                {
                    t_last_rx = millis();
                    for (i = 0; i < r && !s_sse_saw_done && !s_sse_failed; i++)
                    {
                        uint8_t b = buf[i];
                        bool out_ok = false;
                        uint8_t out_b = 0;

                        if (!chunked)
                        {
                            out_ok = true;
                            out_b = b;
                        }
                        else if (ch != CH_TRAILER)
                        {
                            switch (ch)
                            {
                            case CH_SIZE:
                                if (b == '\n')
                                {
                                    if (!chunk_digits) { s_sse_failed = true; s_sse_code = FRAME_STATUS_TIMEOUT; strcpy(s_sse_msg, "bad chunk size"); break; }
                                    chunk_left = chunk_size;
                                    chunk_size = 0; chunk_digits = false; chunk_ext = false;
                                    if (chunk_left == 0u) { chunk_zero = true; ch = CH_TRAILER; }
                                    else ch = CH_DATA;
                                }
                                else if (b == '\r' || chunk_ext) { }
                                else if (b == ';') chunk_ext = true;
                                else
                                {
                                    int hd = llm_hex_digit((char)b);
                                    if (hd < 0 || chunk_size > 0x0FFFFFFFUL) { s_sse_failed = true; s_sse_code = FRAME_STATUS_TIMEOUT; strcpy(s_sse_msg, "bad chunk size"); }
                                    else { chunk_size = (chunk_size << 4) | (uint32_t)hd; chunk_digits = true; }
                                }
                                break;
                            case CH_DATA:
                                out_ok = true;
                                out_b = b;
                                chunk_left--;
                                if (chunk_left == 0u) ch = CH_DATA_CR;
                                break;
                            case CH_DATA_CR:
                                if (b == '\n') ch = CH_SIZE;
                                else if (b != '\r')
                                {
                                    s_sse_failed = true; s_sse_code = FRAME_STATUS_TIMEOUT; strcpy(s_sse_msg, "bad chunk terminator");
                                }
                                break;
                            default:
                                break;
                            }
                        }

                        if (out_ok)
                        {
                            if (out_b == '\n')
                            {
                                s_llm_line[s_llm_line_len] = '\0';
                                if (!s_llm_line_overflow) llm_sse_line(s_llm_line, s_llm_line_len, sse_doc);
                                else s_sse_bad_lines++;
                                s_llm_line_len = 0;
                                s_llm_line_overflow = false;
                            }
                            else if (out_b != '\r')
                            {
                                if (s_llm_line_len < M3_LLM_LINE_MAX) s_llm_line[s_llm_line_len++] = (char)out_b;
                                else s_llm_line_overflow = true;
                            }
                        }
                    }
                    if (s_sse_failed || s_sse_saw_done) break;
                    if (chunk_zero) break;             /* final zero chunk consumed */
                    continue;
                }
            }
            else if (!s_tls.connected() && s_tls.available() <= 0)
            {
                break;                                  /* clean EOF / server closed */
            }

            yield();
            if ((uint32_t)(millis() - t_last_rx) > M3_LLM_IDLE_TIMEOUT_MS) { timed_out = true; break; }
            if ((uint32_t)(millis() - t_start) > M3_LLM_TOTAL_TIMEOUT_MS) { timed_out = true; break; }
        }

        /* Process a final SSE line without trailing LF, then judge completion. */
        if (!cancelled_by_user && !s_sse_failed && !s_sse_saw_done && s_llm_line_len > 0u && !s_llm_line_overflow)
        {
            s_llm_line[s_llm_line_len] = '\0';
            llm_sse_line(s_llm_line, s_llm_line_len, sse_doc);
        }
        if (cancelled_by_user)
        {
            goto done;
        }
        else if (s_sse_failed)
        {
            llm_http_error(s_sse_code ? s_sse_code : 5, s_sse_msg[0] ? s_sse_msg : "llm SSE error");
        }
        else if (timed_out)
        {
            llm_http_error(FRAME_STATUS_TIMEOUT, "llm stream timeout");
        }
        else if (s_sse_saw_done || s_sse_saw_finish)
        {
            char m[96];
            snprintf(m, sizeof(m), "llm done delta=%lu bytes=%lu bad=%lu heap=%u",
                     (unsigned long)s_sse_deltas, (unsigned long)s_sse_bytes,
                     (unsigned long)s_sse_bad_lines, (unsigned)ESP.getFreeHeap());
            status_send(FRAME_STATUS_OK, m);
            link_send(FRAME_TYPE_LLM_DONE, 0, 0);
            DBG("[m3] LLM_DONE deltas=%lu bytes=%lu heap=%u\n", (unsigned long)s_sse_deltas,
                (unsigned long)s_sse_bytes, (unsigned)ESP.getFreeHeap());
        }
        else
        {
            char m[96];
            snprintf(m, sizeof(m), "llm stream ended early got=%lu delta=%lu bad=%lu",
                     s_sse_got_content ? 1UL : 0UL, (unsigned long)s_sse_deltas,
                     (unsigned long)s_sse_bad_lines);
            llm_http_error(FRAME_STATUS_TIMEOUT, m);
        }
    }

done:
    if (s_tls.connected()) s_tls.stop();
    s_tls.streaming = false;
    if (cancelled_by_user || s_llm_cancelled)
    {
        status_send(FRAME_STATUS_OK, "llm cancelled");
        DBG("[m3] llm_run cancelled, heap=%u\n", (unsigned)ESP.getFreeHeap());
    }
    s_llm_cancelled = false;
    s_llm_body_len = 0;
    s_llm_body_overflow = false;
}

/* ================================================================================================
 * M4: iFlytek online TTS v2 (wss://tts-api.xfyun.cn/v2/tts) streaming proxy.
 *
 * iFlytek sends one WS text message per audio chunk; an audio field can be
 * ~50 KB base64 (much larger than ESP RAM).  We therefore never assemble the
 * WS message in RAM: stream its JSON bytes, skip over the base64 inside
 * "audio":"...", decode 4 chars -> 3 PCM bytes at a time, and immediately
 * forward 512-byte AUDIO_DOWN frames.  Only the tiny metadata (with audio
 * emptied) is retained for ArduinoJson.  Downlink is gated by
 * AUDIO_DOWN_CREDIT from STM32's 4 KB playback ring.
 * ============================================================================================== */
#define M4_TTS_META_CAP 512u
#define M4_TTS_PCM_CAP  512u
#define M4_TTS_TOTAL_MS 45000u
#define M4_TTS_IDLE_ENDPOINT_MS 12000u

static uint32_t s_down_credit = 0;       /* bytes STM32 playback ring can still accept */
static bool     s_tts_abort = false;
static uint16_t s_tts_meta_len = 0;
static uint8_t  s_tts_meta_overflow = 0;
static uint8_t  s_tts_win_len = 0;
static uint8_t  s_tts_win[10];
static uint8_t  s_tts_decoding = 0;
static uint8_t  s_tts_audio_done = 0;
static uint8_t  s_tts_parse_fail = 0;
static uint8_t  s_tts_b64_count = 0;
static uint8_t  s_tts_b64_pad = 0;
static uint8_t  s_tts_b64_group[4];
static uint16_t s_tts_pcm_len = 0;
static uint32_t s_tts_pcm_bytes = 0;
static uint32_t s_tts_ws_frames = 0;
static uint32_t s_tts_credit_total = 0;
static uint32_t s_tts_wait_ms = 0;
static uint32_t s_tts_tx_us = 0;
static uint32_t s_tts_rx_us = 0;
static bool s_cpu_boost_done = false;
/* Experimental plain-TCP TTS transport.  The BearSSL WSS path was the measured
 * bottleneck at 8 kHz/16-bit; iFlytek also accepts ws:// on port 80. */
static WiFiClient s_tts_plain;
static uint8_t  s_tts_err[96];
static uint16_t s_tts_rx_len = 0;
static uint16_t s_tts_rx_pos = 0;

#define tts_meta_buf ((char *)s_ws_frame)
#define tts_pcm_buf  (s_ws_frame + M4_TTS_META_CAP)

static void tts_set_error(const char *s)
{
    snprintf((char *)s_tts_err, sizeof(s_tts_err), "tts %s", s);
}

/* While tts_run blocks on TLS/credits, keep the serial link serviced.  Only
 * credits, PING/TIME_REQ and TTS_CANCEL are consumed here.  The outer handle
 * frame pointer may be overwritten by s_rx_frame, as in llm_poll_control. */
static void tts_poll_control(void)
{
    int guard = 0;
    while (!s_tts_abort && Serial.available() > 0 && guard++ < 32768)
    {
        int c = Serial.read();
        if (c < 0) break;
        if (!frame_parser_feed(&s_parser, (uint8_t)c, &s_rx_frame)) continue;
        if (s_rx_frame.type == FRAME_TYPE_AUDIO_DOWN_CREDIT && s_rx_frame.len == 2u)
        {
            uint32_t add = (uint32_t)s_rx_frame.data[0] | ((uint32_t)s_rx_frame.data[1] << 8);
            s_tts_credit_total += add;
            if (s_down_credit + add > 16384u) s_down_credit = 16384u;
            else s_down_credit += add;
        }
        else if (s_rx_frame.type == FRAME_TYPE_PING) link_send(FRAME_TYPE_PONG, 0, 0);
        else if (s_rx_frame.type == FRAME_TYPE_PONG) { }
        else if (s_rx_frame.type == FRAME_TYPE_TIME_REQ) s_time_req_pending = true;
        else if (s_rx_frame.type == FRAME_TYPE_TTS_CANCEL) s_tts_abort = true;
        else DBG("[m4] TTS ignored frame 0x%02X len=%u\n", (unsigned)s_rx_frame.type, (unsigned)s_rx_frame.len);
    }
}

static bool tts_send_pcm(const uint8_t *pcm, uint16_t len)
{
    uint16_t pos = 0;
    uint32_t wait_from = millis();
    while (pos < len)
    {
        tts_poll_control();
        if (s_tts_abort) return false;
        if (s_down_credit == 0u)
        {
            delay(1);
            s_tts_wait_ms++;
            if ((uint32_t)(millis() - wait_from) > M4_TTS_IDLE_ENDPOINT_MS)
            {
                tts_set_error("pcm credit timeout");
                return false;
            }
            continue;
        }
        uint16_t n = (uint16_t)(len - pos);
        if (n > M4_TTS_PCM_CAP) n = M4_TTS_PCM_CAP;
        if ((uint32_t)n > s_down_credit) n = (uint16_t)s_down_credit;
        if (n & 1u) n--;
        if (n == 0u) { delay(1); continue; }
        uint32_t t_send = micros();
        link_send(FRAME_TYPE_AUDIO_DOWN, pcm + pos, n);
        s_tts_tx_us += (uint32_t)(micros() - t_send);
        s_down_credit -= n;
        pos = (uint16_t)(pos + n);
        s_tts_pcm_bytes += n;
        wait_from = millis();
    }
    return true;
}

static bool tts_flush_pcm(void)
{
    if (s_tts_pcm_len == 0u) return true;
    uint16_t n = s_tts_pcm_len;
    s_tts_pcm_len = 0;
    return tts_send_pcm(tts_pcm_buf, n);
}

static int tts_b64_value(uint8_t c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static bool tts_add_pcm_byte(uint8_t b)
{
    tts_pcm_buf[s_tts_pcm_len++] = b;
    if (s_tts_pcm_len >= M4_TTS_PCM_CAP) return tts_flush_pcm();
    return true;
}

static bool tts_decode_b64_char(uint8_t c)
{
    if (c == '=')
    {
        s_tts_b64_group[s_tts_b64_count++] = 0u;
        s_tts_b64_pad++;
    }
    else
    {
        int v = tts_b64_value(c);
        if (v < 0) { tts_set_error("bad tts base64"); s_tts_parse_fail = 1; return false; }
        s_tts_b64_group[s_tts_b64_count++] = (uint8_t)v;
    }
    if (s_tts_b64_count == 4u)
    {
        uint8_t out[3];
        out[0] = (uint8_t)((s_tts_b64_group[0] << 2) | (s_tts_b64_group[1] >> 4));
        out[1] = (uint8_t)((s_tts_b64_group[1] << 4) | (s_tts_b64_group[2] >> 2));
        out[2] = (uint8_t)((s_tts_b64_group[2] << 6) | s_tts_b64_group[3]);
        uint8_t n = (uint8_t)(3u - s_tts_b64_pad);
        for (uint8_t i = 0; i < n; i++)
            if (!tts_add_pcm_byte(out[i])) return false;
        s_tts_b64_count = 0;
        s_tts_b64_pad = 0;
    }
    return true;
}

static void tts_reset_message_parser(void)
{
    s_tts_meta_len = 0;
    s_tts_meta_overflow = 0;
    s_tts_win_len = 0;
    s_tts_decoding = 0;
    s_tts_audio_done = 0;
    s_tts_parse_fail = 0;
    s_tts_b64_count = 0;
    s_tts_b64_pad = 0;
    s_tts_pcm_len = 0;
}

/* Consume one byte of a TTS response WS text message.  Everything except the
 * bulk base64 payload is copied into a tiny metadata JSON with audio="".
 * The bytes around the payload are retained verbatim, so the result remains
 * valid JSON for ArduinoJson after each frame. */
static void tts_feed_json_byte(uint8_t b)
{
    if (s_tts_parse_fail) return;
    if (!s_tts_audio_done && !s_tts_decoding)
    {
        if (s_tts_meta_len < M4_TTS_META_CAP - 1u) tts_meta_buf[s_tts_meta_len++] = (char)b;
        else s_tts_meta_overflow = 1;
        if (s_tts_win_len < 9u) s_tts_win[s_tts_win_len++] = b;
        else
        {
            memmove(s_tts_win, s_tts_win + 1, 8u);
            s_tts_win[8] = b;
        }
        static const char PAT[] = "\"audio\":\"";
        if (s_tts_win_len == 9u && memcmp(s_tts_win, PAT, 9u) == 0)
        {
            s_tts_decoding = 1;
            s_tts_win_len = 0;
            s_tts_b64_count = 0;
            s_tts_b64_pad = 0;
        }
        return;
    }
    if (s_tts_decoding)
    {
        if (b == '"')
        {
            if (!tts_flush_pcm()) { s_tts_parse_fail = 1; return; }
            if (s_tts_b64_count != 0u) { tts_set_error("partial tts base64"); s_tts_parse_fail = 1; return; }
            s_tts_decoding = 0;
            s_tts_audio_done = 1;
            if (s_tts_meta_len < M4_TTS_META_CAP - 1u) tts_meta_buf[s_tts_meta_len++] = '"';
            else s_tts_meta_overflow = 1;
        }
        else if (!tts_decode_b64_char(b)) { s_tts_parse_fail = 1; }
        return;
    }
    if (s_tts_meta_len < M4_TTS_META_CAP - 1u) tts_meta_buf[s_tts_meta_len++] = (char)b;
    else s_tts_meta_overflow = 1;
}

/* Plain-TCP equivalents of ws_write/ws_send_frame for the TTS throughput
 * experiment.  ASR and DeepSeek keep using the original verified TLS paths. */
static bool tts_plain_write(const uint8_t *p, size_t n)
{
    uint32_t t0 = millis();
    while (n > 0u)
    {
        size_t w = s_tts_plain.write(p, n);
        if (w > 0u)
        {
            p += w; n -= w; t0 = millis();
        }
        else if ((millis() - t0) > 3000u) return false;
        yield();
    }
    return true;
}

static bool tts_plain_send_frame(uint8_t opcode, const uint8_t *payload, size_t len)
{
    uint8_t hdr[14];
    size_t h = 0;
    hdr[h++] = (uint8_t)(0x80u | (opcode & 0x0Fu));
    if (len < 126u)
    {
        hdr[h++] = (uint8_t)(0x80u | len);
    }
    else
    {
        hdr[h++] = 0x80u | 126u;
        hdr[h++] = (uint8_t)(len >> 8);
        hdr[h++] = (uint8_t)(len & 0xFFu);
    }
    uint8_t mask[4];
    for (int i = 0; i < 4; i++) mask[i] = (uint8_t)random(256);
    memcpy(&hdr[h], mask, 4);
    h += 4;
    if (len >= OUT_CAP) return false;
    uint8_t *body = (uint8_t *)s_out_buf;
    memcpy(body - h, hdr, h);
    for (size_t i = 0; i < len; ++i) body[i] = payload[i] ^ mask[i & 3u];
    return tts_plain_write(body - h, h + len);
}

/* Read one byte from the TTS socket while servicing serial credits. */
static bool tts_tls_get(uint8_t *out, uint32_t deadline)
{
    while ((int32_t)(deadline - millis()) > 0)
    {
        if (s_tts_rx_pos < s_tts_rx_len)
        {
            *out = s_ws_frame[1024u + s_tts_rx_pos++];
            return true;
        }
        tts_poll_control();
        if (s_tts_abort) return false;
        uint32_t t_rx = micros();
        int avail = s_tts_plain.available();
        if (avail > 0)
        {
            size_t want = (size_t)avail;
            if (want > (sizeof(s_ws_frame) - 1024u)) want = sizeof(s_ws_frame) - 1024u;
            int r = s_tts_plain.read(s_ws_frame + 1024u, want);
            if (r > 0)
            {
                s_tts_rx_us += (uint32_t)(micros() - t_rx);
                s_tts_rx_len = (uint16_t)r;
                s_tts_rx_pos = 0;
                continue;
            }
        }
        s_tts_rx_us += (uint32_t)(micros() - t_rx);
        delay(0);
        yield();
    }
    tts_set_error("tts read timeout");
    return false;
}

static void tts_error_status(uint8_t code)
{
    status_send(code, (const char *)s_tts_err);
}

static void tts_run(void)
{
    uint16_t body_len = s_llm_body_len;
    bool overflow = s_llm_body_overflow;
    s_llm_body_len = 0;
    s_llm_body_overflow = false;
    s_down_credit = 0;
    s_tts_abort = false;
    s_tts_err[0] = '\0';
    s_tts_pcm_bytes = 0;
    s_tts_ws_frames = 0;
    s_tts_credit_total = 0;
    s_tts_wait_ms = 0;
    s_tts_tx_us = 0;
    s_tts_rx_us = 0;
    /* Re-assert CPU2X for every plain-WS TTS turn; the single post-WiFi boost
     * can be cleared by earlier ASR/LLM activity. */
    if ((CPU2X & 1UL) == 0u) (void)system_update_cpu_freq(SYS_CPU_160MHZ);
    bool ok = false;
    if (overflow || body_len == 0u || body_len >= OUT_CAP)
    {
        tts_set_error("bad request body");
        tts_error_status(FRAME_STATUS_TIMEOUT);
        return;
    }
    s_llm_body[body_len] = '\0';
    if (WiFi.status() != WL_CONNECTED)
    {
        tts_set_error("wifi down");
        tts_error_status(FRAME_STATUS_WIFI_DOWN);
        return;
    }
    DBG("[m4] TTS run body=%u heap=%u\n", (unsigned)body_len, (unsigned)ESP.getFreeHeap());
    {
        char m[48]; snprintf(m, sizeof(m), "tts connecting heap=%u", (unsigned)ESP.getFreeHeap());
        status_send(FRAME_STATUS_OK, m);
    }
    IPAddress remote;
    if (!WiFi.hostByName("tts-api.xfyun.cn", remote, (int)M2_DNS_TIMEOUT_MS))
    {
        tts_set_error("dns fail");
        tts_error_status(FRAME_STATUS_TIMEOUT);
        return;
    }
    /* Plain ws:// on port 80: only TTS uses this experimental transport.
     * ASR and DeepSeek remain on their verified TLS connections. */
    s_tts_plain.stop();
    s_tts_plain.setTimeout((unsigned long)M2_TCP_TIMEOUT_MS);
    if (!s_tts_plain.connect(remote, 80))
    {
        s_tts_plain.stop();
        tts_set_error("tcp connect fail");
        tts_error_status(FRAME_STATUS_TIMEOUT);
        return;
    }
    {
        char m[64]; snprintf(m, sizeof(m), "tts tcp up (plain ws) heap=%u", (unsigned)ESP.getFreeHeap());
        status_send(FRAME_STATUS_OK, m);
    }
    uint32_t t0 = millis();
    uint32_t t_req = 0;
    /* Build GET with the same three auth query parameters as the official demo. */
    {
        char *p = &s_work.http.path[0];
        size_t cap = sizeof(s_work.http.path);
        int n = snprintf(p, cap, "GET /v2/tts?authorization=");
        url_encode(s_auth, p + n, cap - (size_t)n);
        n = (int)strlen(p);
        n += snprintf(p + n, cap - (size_t)n, "&date=");
        url_encode(s_date, p + n, cap - (size_t)n);
        n = (int)strlen(p);
        n += snprintf(p + n, cap - (size_t)n, "&host=");
        url_encode(s_host, p + n, cap - (size_t)n);
        n = (int)strlen(p);
        snprintf(p + n, cap - (size_t)n, " HTTP/1.1\r\n");
    }
    char key64[32];
    uint8_t rnd[16];
    uint32_t seed = micros() ^ (millis() << 7) ^ (uint32_t)ESP.getCycleCount();
    for (int i = 0; i < 4; i++)
    {
        seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5;
        rnd[i*4]= (uint8_t)seed; rnd[i*4+1]=(uint8_t)(seed>>8);
        rnd[i*4+2]=(uint8_t)(seed>>16); rnd[i*4+3]=(uint8_t)(seed>>24);
    }
    b64enc(rnd, 16, key64);
    char *req = &s_work.http.req[0];
    int rn = snprintf(req, sizeof(s_work.http.req),
        "%sHost: tts-api.xfyun.cn\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
        &s_work.http.path[0], key64);
    if (rn <= 0 || rn >= (int)sizeof(s_work.http.req) || !tts_plain_write((const uint8_t *)req, (size_t)rn))
    {
        tts_set_error(overflow ? "body too large" : "ws request write fail");
        goto done;
    }
    {
        char *head = &s_work.http.head[0];
        int hh = 0; bool hok = false; uint32_t h0 = millis();
        while ((uint32_t)(millis() - h0) < 6000u)
        {
            if (s_tts_plain.available() <= 0) { yield(); continue; }
            uint8_t c;
            if (s_tts_plain.read(&c, 1) != 1) continue;
            if (hh < (int)sizeof(s_work.http.head) - 1) head[hh++] = (char)c;
            if (hh >= 4 && memcmp(head + hh - 4, "\r\n\r\n", 4) == 0) { hok = true; break; }
        }
        head[hh] = '\0';
        if (!hok || strstr(head, " 101 ") == 0)
        {
            tts_set_error("ws handshake fail");
            goto done;
        }
    }
    /* Send the STM32-built body verbatim.  It fits one masked WS frame. */
    if (!tts_plain_send_frame(0x1u, (const uint8_t *)s_llm_body, body_len))
    {
        tts_set_error("ws request send fail");
        goto done;
    }
    t_req = millis();                   /* response wait + TLS decrypt/decode/send only */
    /* From here s_llm_body (union with s_ws_frame) is scratch for the streaming
     * response parser; the request has already left the CPU. */
    tts_reset_message_parser();
    s_tts_rx_len = 0;
    s_tts_rx_pos = 0;
    s_tts_pcm_bytes = 0;
    s_tts_ws_frames = 0;
    status_send(FRAME_STATUS_OK, "tts ready");
    while ((uint32_t)(millis() - t0) < M4_TTS_TOTAL_MS)
    {
        uint8_t b0, b1;
        uint32_t deadline = millis() + M4_TTS_IDLE_ENDPOINT_MS;
        if (!tts_tls_get(&b0, deadline) || !tts_tls_get(&b1, deadline)) { goto done; }
        bool fin = (b0 & 0x80u) != 0u;
        uint8_t opcode = (uint8_t)(b0 & 0x0Fu);
        bool masked = (b1 & 0x80u) != 0u;
        uint64_t plen = (uint64_t)(b1 & 0x7Fu);
        if (plen == 126u)
        {
            uint8_t x[2]; if (!tts_tls_get(&x[0], deadline) || !tts_tls_get(&x[1], deadline)) goto done;
            plen = ((uint64_t)x[0] << 8) | x[1];
        }
        else if (plen == 127u)
        {
            uint8_t x[8]; plen = 0;
            for (int i = 0; i < 8; i++) { if (!tts_tls_get(&x[i], deadline)) goto done; plen = (plen << 8) | x[i]; }
            if (plen > 0x7FFFFFu) { tts_set_error("tts ws frame too large"); goto done; }
        }
        uint8_t mask[4] = {0,0,0,0};
        if (masked) for (int i = 0; i < 4; i++) if (!tts_tls_get(&mask[i], deadline)) goto done;
        if (opcode == 0x8u) { tts_set_error("tts ws closed early"); goto done; }
        if (opcode == 0x9u)
        {
            /* ping: consume a bounded payload and answer pong */
            uint8_t pong[32]; uint16_t pn = 0;
            for (uint64_t i = 0; i < plen; i++)
            {
                uint8_t z; if (!tts_tls_get(&z, deadline)) goto done;
                if (masked) z ^= mask[i & 3u];
                if (i < sizeof(pong)) pong[pn++] = z;
            }
            if (!tts_plain_send_frame(0xAu, pong, pn)) { tts_set_error("tts pong fail"); goto done; }
            continue;
        }
        bool is_message = (opcode == 0x1u || opcode == 0x0u);
        if (is_message && opcode == 0x1u) tts_reset_message_parser();
        uint64_t total_guard = 0;
        for (uint64_t i = 0; i < plen; i++)
        {
            uint8_t z;
            if (!tts_tls_get(&z, deadline)) goto done;
            if (masked) z ^= mask[i & 3u];
            if (is_message) tts_feed_json_byte(z);
            if (s_tts_parse_fail) { goto done; }
            if ((++total_guard & 0x3FFu) == 0u) tts_poll_control();
            if (s_tts_abort) goto done;
        }
        if (!is_message) continue;
        if (!fin) continue;
        s_tts_ws_frames++;
        if (!tts_flush_pcm()) { goto done; }
        if (s_tts_meta_overflow || s_tts_meta_len == 0u) { tts_set_error("tts meta overflow"); goto done; }
        tts_meta_buf[s_tts_meta_len] = '\0';
        {
            DynamicJsonDocument doc(512);
            DeserializationError err = deserializeJson(doc, (const char *)tts_meta_buf);
            if (err) { tts_set_error("tts meta json error"); goto done; }
            int code = doc["code"] | -1;
            int status = doc["data"]["status"] | -1;
            if (code != 0)
            {
                const char *m = doc["message"] | "error";
                char tmp[120]; snprintf(tmp, sizeof(tmp), "tts api code=%d %s", code, m);
                snprintf((char *)s_tts_err, sizeof(s_tts_err), "%.90s", tmp);
                goto done;
            }
            if (status == 2)
            {
                ok = true;
                break;
            }
            if (status != 1) { tts_set_error("tts bad status"); goto done; }
        }
    }
    if (!ok)
    {
        if (s_tts_err[0] == '\0') tts_set_error("tts timeout");
        goto done;
    }

done:
    if (s_tts_plain.connected()) s_tts_plain.stop();
    if (ok)
    {
        link_send(FRAME_TYPE_TTS_END, 0, 0);
        {
            char m[120]; snprintf(m, sizeof(m), "tts done pcm=%lu frames=%lu credit=%lu waitms=%lu ms=%lu audms=%lu",
                                  (unsigned long)s_tts_pcm_bytes, (unsigned long)s_tts_ws_frames,
                                  (unsigned long)s_tts_credit_total, (unsigned long)s_tts_wait_ms,
                                  (unsigned long)(millis() - t0), (unsigned long)(millis() - t_req));
            status_send(FRAME_STATUS_OK, m);
            {
                char d[120];
                snprintf(d, sizeof(d), "tts diag txms=%lu rxms=%lu cpu=%uMHz x=%u rssi=%d",
                         (unsigned long)(s_tts_tx_us / 1000u), (unsigned long)(s_tts_rx_us / 1000u),
                         (unsigned)ESP.getCpuFreqMHz(), (unsigned)(CPU2X & 1UL), (int)WiFi.RSSI());
                status_send(FRAME_STATUS_OK, d);
            }
        }
        DBG("[m4] TTS complete pcm=%lu frames=%lu credit=%lu waitms=%lu ms=%lu audms=%lu heap=%u\n",
            (unsigned long)s_tts_pcm_bytes, (unsigned long)s_tts_ws_frames,
            (unsigned long)s_tts_credit_total, (unsigned long)s_tts_wait_ms,
            (unsigned long)(millis() - t0), (unsigned long)(millis() - t_req),
            (unsigned)ESP.getFreeHeap());
    }
    else if (s_tts_abort)
    {
        status_send(FRAME_STATUS_OK, "tts cancelled");
        DBG("[m4] TTS cancelled by STM32\n");
    }
    else
    {
        if (s_tts_err[0] == '\0') tts_set_error("unknown");
        tts_error_status(FRAME_STATUS_TIMEOUT);
        DBG("[m4] %s heap=%u\n", (const char *)s_tts_err, (unsigned)ESP.getFreeHeap());
    }
    s_down_credit = 0;
    s_tts_abort = false;
}

/* Handle one complete binary frame from STM32. */
static void handle_frame(const frame_t *f)
{
    s_rx_frames++;
    switch (f->type)
    {
    case FRAME_TYPE_PING:
        link_send(FRAME_TYPE_PONG, 0, 0);
        break;

    case FRAME_TYPE_PONG:
        break;

    case FRAME_TYPE_TIME_REQ:
        /* Do not reply here: handle_frame() runs inside poll_rx(). The main
         * loop answers on this same pass as soon as the ESP clock is valid. */
        s_time_req_pending = true;
        DBG("[m3] TIME_REQ from STM32\n");
        break;

    case FRAME_TYPE_ECHO_REQ:
        link_send(FRAME_TYPE_ECHO_RSP, f->data, f->len);
        break;

    case FRAME_TYPE_AUTH_HDR:
        parse_auth_hdr(f->data, f->len);
        DBG("[m2] AUTH_HDR len=%u host=%s appid=%s\n", (unsigned)f->len, s_host, s_appid);
        break;

    case FRAME_TYPE_LLM_REQ:
        /* First <=512B chunk of the STM32-built JSON body. */
        s_llm_body_len = 0;
        s_llm_body_overflow = false;
        if (f->len > M3_LLM_BODY_MAX) { s_llm_body_overflow = true; break; }
        memcpy(s_llm_body, f->data, f->len);
        s_llm_body_len = f->len;
        s_llm_body[s_llm_body_len] = '\0';
        break;

    case FRAME_TYPE_LLM_REQ_MORE:
        if (f->len == 0u)
        {
            /* Zero-length continuation = commit: POST the complete JSON body. */
            s_llm_body[s_llm_body_len] = '\0';
            llm_run();
        }
        else if (!s_llm_body_overflow)
        {
            if ((uint32_t)s_llm_body_len + (uint32_t)f->len > M3_LLM_BODY_MAX)
            {
                s_llm_body_overflow = true;
            }
            else
            {
                memcpy(s_llm_body + s_llm_body_len, f->data, f->len);
                s_llm_body_len = (uint16_t)(s_llm_body_len + f->len);
                s_llm_body[s_llm_body_len] = '\0';
            }
        }
        break;

    case FRAME_TYPE_LLM_CANCEL:
        s_llm_cancelled = true;
        DBG("[m3] LLM_CANCEL seen outside llm_run\n");
        break;

    case FRAME_TYPE_TTS_REQ:
        /* First <=512 B chunk of the STM32-built per-sentence TTS JSON. */
        s_llm_body_len = 0;
        s_llm_body_overflow = false;
        if (f->len > M3_LLM_BODY_MAX) { s_llm_body_overflow = true; break; }
        memcpy(s_llm_body, f->data, f->len);
        s_llm_body_len = f->len;
        s_llm_body[s_llm_body_len] = '\0';
        break;

    case FRAME_TYPE_TTS_REQ_MORE:
        if (f->len == 0u)
        {
            s_llm_body[s_llm_body_len] = '\0';
            tts_run();
        }
        else if (!s_llm_body_overflow)
        {
            if ((uint32_t)s_llm_body_len + (uint32_t)f->len > M3_LLM_BODY_MAX)
                s_llm_body_overflow = true;
            else
            {
                memcpy(s_llm_body + s_llm_body_len, f->data, f->len);
                s_llm_body_len = (uint16_t)(s_llm_body_len + f->len);
                s_llm_body[s_llm_body_len] = '\0';
            }
        }
        break;

    case FRAME_TYPE_TTS_CANCEL:
        s_tts_abort = true;                 /* consumed by tts_poll_control if TTS active */
        break;

    case FRAME_TYPE_AUDIO_DOWN_CREDIT:
        /* Only consumed inside tts_poll_control during a TTS session.  A late
         * credit arriving after completion is harmless and ignored here. */
        break;

    case FRAME_TYPE_ASR_START:
        if (s_ws_state != WS_IDLE) ws_close();
        ws_connect_and_start();
        break;

    case FRAME_TYPE_AUDIO_UP:
        /* I: original 16 kHz / 16-bit signed little-endian PCM, 320 B per 10 ms.
         * The upload now fits because AudioTLS boosted this connection's lwIP
         * TCP send window to 7*MSS after connect.  Batch 3 frames (30 ms) ->
         * 960 B PCM, JSON 1379 B (<1432). */
        if (s_ws_state == WS_OPEN && f->len == M3_PCM16_FRAME_BYTES)
        {
            s_audio_rx++;
            s_t_open = millis();
            memcpy(s_audio_acc + s_audio_acc_len, f->data, f->len);
            s_audio_acc_len = (uint16_t)(s_audio_acc_len + f->len);
            if (s_audio_acc_len == M3_PCM16_GROUP_BYTES)
            {
                if (!send_audio_frame((const uint8_t *)s_audio_acc, s_audio_acc_len, 1u)) return;
                s_audio_acc_len = 0;
            }
            audio_credit_send(1u);
        }
        break;

    case FRAME_TYPE_ASR_STOP:
        if (s_ws_state == WS_OPEN)
        {
            /* Flush the last 1..2 PCM16 frames (tail shorter than 3-frame group). */
            if (s_audio_acc_len > 0u)
            {
                if (!send_audio_frame(s_audio_acc, s_audio_acc_len, 1u)) return;
                s_audio_acc_len = 0;
            }
            memset(s_audio_acc, 0, 320);                    /* 10 ms silence, 16-bit PCM */
            if (!send_audio_frame(s_audio_acc, 320u, 2u)) return;
            s_ws_state = WS_STOPPING;
            s_t_stop = millis();
            DBG("[m2] ASR_STOP sent, seq=%lu\n", (unsigned long)s_seq);
#if M2_DIAG
            {
                char m[96];
                snprintf(m, sizeof(m), "stop audio_rx=%lu txB=%lu err=%lu drop=%lu ov=%lu maxms=%lu",
                         (unsigned long)s_audio_rx, (unsigned long)s_tx_bytes,
                         (unsigned long)(s_parser.err_count - s_err_base), (unsigned long)(s_parser.drop_count - s_drop_base),
                         (unsigned long)s_overruns, (unsigned long)s_max_ms);
                status_send(FRAME_STATUS_OK, m);
            }
#endif
        }
        break;

    default:
        break;
    }
}

static void poll_rx(void)
{
    while (Serial.available() > 0)
    {
        if (s_ws_state == WS_OPEN && Serial.hasOverrun()) ++s_overruns;
        int c = Serial.read();
        if (c < 0) break;
        if (frame_parser_feed(&s_parser, (uint8_t)c, &s_rx_frame))
        {
            handle_frame(&s_rx_frame);
        }
    }
}

static bool send_time_sync_if_ready(void)
{
    if (s_wifi_ok)
    {
        time_t now = time(nullptr);
        if (now > 1700000000)
        {
            uint32_t ep = (uint32_t)now;
            uint8_t p[4] = { (uint8_t)ep, (uint8_t)(ep >> 8), (uint8_t)(ep >> 16), (uint8_t)(ep >> 24) };
            link_send(FRAME_TYPE_TIME_SYNC, p, 4);
            DBG("[m2] TIME_SYNC %lu\n", (unsigned long)ep);
            s_last_time_push = millis();
            s_time_pushed = true;
            return true;
        }
    }
    return false;
}

/* Non-blocking SNTP: one request in flight at a time, rotate servers until a
 * valid reply arrives. 48-byte request: LI=0 VN=4 mode=3 -> 0x23. Reply's
 * transmit timestamp (bytes 40..43, big-endian seconds since 1900) is used. */
static void ntp_service(uint32_t now)
{
    time_t t = time(nullptr);
    if (t > 1700000000)
    {
        s_ntp_waiting = false;
        return;
    }
    if (!s_wifi_ok)
    {
        if (s_ntp_started) { s_ntp_udp.stop(); s_ntp_started = false; }
        s_ntp_waiting = false;
        return;
    }
    if (!s_ntp_started)
    {
        s_ntp_started = true;
        s_ntp_udp.begin(0);              /* any free local port */
        s_ntp_idx = 0;
        s_ntp_waiting = false;
        s_last_ntp_try = now;
        DBG("[m2] ntp client start, time=%lu\n", (unsigned long)t);
    }

    if (s_ntp_waiting)
    {
        int n = s_ntp_udp.parsePacket();
        if (n >= 48)
        {
            uint8_t buf[48];
            int got = (int)s_ntp_udp.read(buf, sizeof(buf));
            IPAddress from = s_ntp_udp.remoteIP();
            uint16_t port = s_ntp_udp.remotePort();
            uint8_t mode = buf[0] & 0x07u;
            uint8_t stratum = buf[1];
            uint32_t sec1900 = ((uint32_t)buf[40] << 24) | ((uint32_t)buf[41] << 16) |
                               ((uint32_t)buf[42] << 8) | (uint32_t)buf[43];
            if (got >= 48 && port == M2_NTP_PORT && from == s_ntp_target[s_ntp_idx] &&
                mode == 4u && stratum != 0u && stratum < 16u && sec1900 > 2208988800UL)
            {
                uint32_t epoch = sec1900 - 2208988800UL;
                if (epoch <= 1700000000UL)
                {
                    DBG("[m2] ntp reply epoch too small=%lu\n", (unsigned long)epoch);
                    s_ntp_waiting = false;   /* drop it, query again on next tick */
                    return;
                }
                struct timeval tv;
                tv.tv_sec = (time_t)epoch;
                tv.tv_usec = 0;
                settimeofday(&tv, nullptr);
                s_ntp_waiting = false;
                s_time_pushed = false;   /* let send_time_sync_if_ready() push now */
                status_send(FRAME_STATUS_OK, "ntp ok");
                DBG("[m2] ntp ok epoch=%lu from %u.%u.%u.%u\n", (unsigned long)epoch,
                    from[0], from[1], from[2], from[3]);
                return;
            }
            DBG("[m2] ntp bad reply n=%d port=%u mode=%u stratum=%u\n", n, (unsigned)port, (unsigned)mode, (unsigned)stratum);
        }
        else if ((uint32_t)(now - s_last_ntp_try) >= M2_NTP_TIMEOUT_MS)
        {
            DBG("[m2] ntp timeout on %u.%u.%u.%u\n", s_ntp_target[s_ntp_idx][0], s_ntp_target[s_ntp_idx][1],
                s_ntp_target[s_ntp_idx][2], s_ntp_target[s_ntp_idx][3]);
            status_send(FRAME_STATUS_OK, "ntp timeout, next server");
            s_ntp_idx = (uint8_t)((s_ntp_idx + 1u) % 3u);
            s_ntp_waiting = false;
        }
        else
        {
            return;                      /* still waiting for the reply */
        }
    }

    if (!s_ntp_waiting)
    {
        uint8_t pkt[48];
        memset(pkt, 0, sizeof(pkt));
        pkt[0] = 0x23u;                  /* LI=0, VN=4, mode=3 (client) */
        while (s_ntp_udp.parsePacket() > 0) { uint8_t drain[64]; s_ntp_udp.read(drain, sizeof(drain)); }
        s_ntp_udp.beginPacket(s_ntp_target[s_ntp_idx], M2_NTP_PORT);
        s_ntp_udp.write(pkt, sizeof(pkt));
        s_ntp_udp.endPacket();
        s_last_ntp_try = now;
        s_ntp_waiting = true;
        status_send(FRAME_STATUS_OK, "ntp query");
        DBG("[m2] ntp query %u.%u.%u.%u\n", s_ntp_target[s_ntp_idx][0], s_ntp_target[s_ntp_idx][1],
            s_ntp_target[s_ntp_idx][2], s_ntp_target[s_ntp_idx][3]);
    }
}

/* ------------------------------------------------------------------ setup/loop */
void setup(void)
{
#if M2_DEBUG
    Serial1.begin(115200);
#endif
    frame_parser_reset(&s_parser);
    Serial.setRxBufferSize(M2_RX_BUFSZ);
    Serial.begin(M2_BAUD, SERIAL_8N1, SERIAL_FULL);
    Serial.setDebugOutput(false);

    randomSeed((uint32_t)ESP.getCycleCount() ^ (uint32_t)(ESP.getChipId() * 2654435761u));
    DBG("\n[m2] gateway up, heap=%u\n", (unsigned)ESP.getFreeHeap());

    WiFiClient::setDefaultNoDelay(true);
    WiFi.mode(WIFI_STA);
    WiFi.setAutoReconnect(true);
    WiFi.begin(M2_WIFI_SSID, M2_WIFI_PASS);
    status_send(FRAME_STATUS_OK, "GW " M3_GATEWAY_VERSION);
    {
        char m[64]; snprintf(m, sizeof(m), "gw cpu=%uMHz heap=%u",
                              (unsigned)ESP.getCpuFreqMHz(), (unsigned)ESP.getFreeHeap());
        status_send(FRAME_STATUS_OK, m);
    }

    s_last_ping = millis();
    s_last_time_push = s_last_ping;
}

void loop(void)
{
    uint32_t now = millis();

    poll_rx();                       /* STM32 frames first (may run blocking TLS connect / send audio) */
    ws_pump();                       /* service replies (non-blocking) */

    /* poll_rx()/ws_pump() can block for seconds (TLS connect, ws_send_frame):
     * refresh the timestamp, otherwise `now - s_t_open` underflows (now < s_t_open)
     * and the session watchdog below fires immediately after ASR_READY. */
    now = millis();

    if ((int32_t)(now - s_last_ping) >= (int32_t)M2_PING_MS)
    {
        s_last_ping = now;
        link_send(FRAME_TYPE_PING, 0, 0);
    }

    if (WiFi.status() == WL_CONNECTED)
    {
        s_wifi_ok = true;
        if (!s_cpu_boost_done)
        {
            /* Calling this in setup() was undone while the SDK brought WiFi
             * up: diagnostics reported cpu=80MHz.  Re-apply only after the
             * station is connected and verify the real register-reported MHz. */
            bool ok = system_update_cpu_freq(SYS_CPU_160MHZ);
            s_cpu_boost_done = true;
            char m[72];
            snprintf(m, sizeof(m), "gw cpu=%uMHz boost=%u x=%u", (unsigned)ESP.getCpuFreqMHz(),
                     ok ? 1u : 0u, (unsigned)(CPU2X & 1UL));
            status_send(FRAME_STATUS_OK, m);
        }
    }
    else s_wifi_ok = false;

    ntp_service(now);                /* SNTP only after WiFi is up, retry until synced */

    /* A fresh STM32 (reset button only resets the STM32, not the ESP) lost its
     * epoch and explicitly asks for the time.  Answer even if s_time_pushed is
     * already true.  If SNTP has not finished yet, keep pending and reply in
     * the same loop pass once ntp_service() obtains a valid clock. */
    if (s_time_req_pending)
    {
        if (send_time_sync_if_ready()) s_time_req_pending = false;
    }
    else if (s_wifi_ok && (!s_time_pushed || (int32_t)(now - s_last_time_push) >= (int32_t)M2_TIME_MS))
    {
        send_time_sync_if_ready();
    }

    /* session watchdogs */
    if (s_ws_state == WS_OPEN)
    {
        if ((int32_t)(now - s_t_open) > (int32_t)M2_OPEN_TIMEOUT_MS)
        {
            status_send(FRAME_STATUS_TIMEOUT, "no audio from STM32");
            ws_close();
        }
    }
    else if (s_ws_state == WS_STOPPING)
    {
        if ((int32_t)(now - s_t_stop) > (int32_t)M2_STOP_TIMEOUT_MS)
        {
            status_send(FRAME_STATUS_TIMEOUT, "asr final timeout");
            ws_close();
        }
    }

    if (!s_wifi_ok && s_ws_state != WS_IDLE)
    {
        status_send(FRAME_STATUS_WIFI_DOWN, "wifi lost");
        ws_close();
    }

#if M2_DEBUG
    {
        static uint32_t dbg_t = 0;
        if ((int32_t)(now - dbg_t) >= 5000)
        {
            dbg_t = now;
            DBG("[m2] t=%lu rx=%lu heap=%u state=%d segs=%d\n", (unsigned long)now, (unsigned long)s_rx_frames,
                (unsigned)ESP.getFreeHeap(), s_ws_state, s_seg_count);
        }
    }
#endif
    {
        static uint32_t stat_t = 0;
        if ((int32_t)(now - stat_t) >= 5000 && stat_t != 0)
        {
            char m[72];
            snprintf(m, sizeof(m), "heap=%u stack=%u", (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getFreeContStack());
            status_send(FRAME_STATUS_OK, m);
        }
        if (stat_t == 0) stat_t = now;   /* skip the first call */
        else if ((int32_t)(now - stat_t) >= 5000) stat_t = now;
    }

    yield();
}
