/**
 * auth.c - STM32-side iFlytek request signing (HMAC-SHA256 -> Base64 -> Base64)
 *
 *   origin   = "host: iat.cn-huabei-1.xf-yun.com\ndate: <date>\nGET /v1 HTTP/1.1"
 *   sig      = Base64( HMAC-SHA256(APISecret, origin) )
 *   au_orig  = api_key="...", algorithm="hmac-sha256", headers="host date request-line", signature="<sig>"
 *   au       = Base64( au_orig )
 *   header   = "host: iat.cn-huabei-1.xf-yun.com" NL "date: <date>" NL
 *              "authorization: <au>" NL "appid: e00cb2c8"
 *
 * Pure C apart from the sibling crypto files; epoch is the STM32-maintained UTC time.
 * NOTE: APIKey / APISecret are compiled into the STM32 image only, never sent to the ESP.
 */
#include "./BSP/COMM/auth.h"
#include "./BSP/CRYPTO/sha256.h"
#include "./BSP/CRYPTO/b64.h"
#include "./BSP/CRYPTO/rfc1123.h"
#include <string.h>

#define AUTH_APIKEY     "REPLACE_WITH_YOUR_OWN_KEY"
#define AUTH_APISECRET  "REPLACE_WITH_YOUR_OWN_KEY"

/* ---- M3 DeepSeek ----------------------------------------------------------
 * Put the real key here (it stays in the STM32 image, never in the ESP image).
 * The placeholder keeps the repository buildable; until it is replaced,
 * auth_build_llm() returns 0 and the STM32 reports "LLM key not configured"
 * instead of sending an invalid request. */
#define AUTH_DEEPSEEK_KEY  "REPLACE_WITH_YOUR_OWN_KEY"
#define AUTH_LLM_HOST      "api.deepseek.com"
#define AUTH_LLM_PATH      "/chat/completions"

static char *auth_put(char *p, const char *s)
{
    while (*s != '\0') *p++ = *s++;
    return p;
}

int auth_build_asr(uint32_t epoch, uint8_t *out, uint32_t outcap)
{
    char date[32];
    char origin[96];
    uint8_t sig[32];
    char sigb64[48];
    char au_orig[176];
    char au[232];
    char *p;
    uint32_t n;

    if (out == 0 || outcap < 400u) return 0;

    rfc1123_format(epoch, date, sizeof(date));

    /* origin line for the HMAC */
    p = auth_put(origin, "host: " AUTH_ASR_HOST "\ndate: ");
    p = auth_put(p, date);
    p = auth_put(p, "\nGET " AUTH_ASR_PATH " HTTP/1.1");
    n = (uint32_t)(p - origin);

    hmac_sha256((const uint8_t *)AUTH_APISECRET, (uint32_t)strlen(AUTH_APISECRET),
                (const uint8_t *)origin, n, sig);
    if (b64_encode(sig, 32, sigb64, sizeof(sigb64), 1) != 44) return 0;

    p = auth_put(au_orig, "api_key=\"" AUTH_APIKEY "\", algorithm=\"hmac-sha256\", "
                          "headers=\"host date request-line\", signature=\"");
    p = auth_put(p, sigb64);
    *p++ = '"';
    n = (uint32_t)(p - au_orig);

    if (b64_encode((const uint8_t *)au_orig, n, au, sizeof(au), 1) != 212) return 0;

    /* AUTH_HDR payload: 1 byte service id + newline separated header block */
    p = (char *)&out[1];
    out[0] = AUTH_SVC_ASR;
    p = auth_put(p, "host: " AUTH_ASR_HOST "\ndate: ");
    p = auth_put(p, date);
    p = auth_put(p, "\nauthorization: ");
    p = auth_put(p, au);
    p = auth_put(p, "\nappid: " AUTH_ASR_APPID);
    return (int)(1u + (uint32_t)(p - (char *)&out[1]));
}

/* M4: iFlytek online TTS v2 WebSocket handshake signature. */
int auth_build_tts(uint32_t epoch, uint8_t *out, uint32_t outcap)
{
    char date[32];
    char origin[96];
    uint8_t sig[32];
    char sigb64[48];
    char au_orig[176];
    char au[232];
    char *p;
    uint32_t n;

    if (out == 0 || outcap < 400u) return 0;
    rfc1123_format(epoch, date, sizeof(date));

    p = auth_put(origin, "host: " AUTH_TTS_HOST "\ndate: ");
    p = auth_put(p, date);
    p = auth_put(p, "\nGET " AUTH_TTS_PATH " HTTP/1.1");
    n = (uint32_t)(p - origin);
    hmac_sha256((const uint8_t *)AUTH_APISECRET, (uint32_t)strlen(AUTH_APISECRET),
                (const uint8_t *)origin, n, sig);
    if (b64_encode(sig, 32, sigb64, sizeof(sigb64), 1) != 44) return 0;

    p = auth_put(au_orig, "api_key=\"" AUTH_APIKEY "\", algorithm=\"hmac-sha256\", "
                          "headers=\"host date request-line\", signature=\"");
    p = auth_put(p, sigb64);
    *p++ = '"';
    n = (uint32_t)(p - au_orig);
    if (b64_encode((const uint8_t *)au_orig, n, au, sizeof(au), 1) != 212) return 0;

    p = (char *)&out[1];
    out[0] = AUTH_SVC_TTS;
    p = auth_put(p, "host: " AUTH_TTS_HOST "\ndate: ");
    p = auth_put(p, date);
    p = auth_put(p, "\nauthorization: ");
    p = auth_put(p, au);
    p = auth_put(p, "\nappid: " AUTH_ASR_APPID);
    return (int)(1u + (uint32_t)(p - (char *)&out[1]));
}

/* AUTH_HDR payload for DeepSeek: [AUTH_SVC_LLM] + "authorization: Bearer <key>".
 * The ESP copies this header block verbatim into its HTTPS request. */
int auth_build_llm(uint8_t *out, uint32_t outcap)
{
    char *p;
    uint32_t n;

    if (out == 0 || strstr(AUTH_DEEPSEEK_KEY, "REPLACE_WITH") != 0) return 0;
    n = (uint32_t)strlen(AUTH_DEEPSEEK_KEY);
    if (n < 16u || outcap < (1u + 22u + n + 1u)) return 0;

    p = (char *)&out[1];
    out[0] = AUTH_SVC_LLM;
    p = auth_put(p, "authorization: Bearer ");
    p = auth_put(p, AUTH_DEEPSEEK_KEY);
    return (int)(1u + (uint32_t)(p - (char *)&out[1]));
}
