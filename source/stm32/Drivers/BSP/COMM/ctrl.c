/**
 * ctrl.c - STM32-side parser for the first line of an LLM answer:
 *
 *   CTRL:none
 *   CTRL:{"level":85,"screen":"hello","off":false,"inverse":true}
 *
 * Only the first line is ever passed here.  Every field is optional; a
 * malformed value rejects the whole line so a bad control can never apply a
 * half-parsed action.  The parser has no HAL dependency and is host-testable.
 */
#include "ctrl.h"
#include <string.h>

typedef struct
{
    const char *p;
    const char *end;
} ctrl_json_t;

static void ctrl_zero(ctrl_action_t *out)
{
    if (out != 0) memset(out, 0, sizeof(*out));
}

static int ctrl_ws(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static int ctrl_hex(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void ctrl_skip_ws(ctrl_json_t *j)
{
    while (j->p < j->end && ctrl_ws(*j->p)) j->p++;
}

static int ctrl_put_utf8(uint32_t cp, char *dst, uint16_t cap, uint16_t *used, int store)
{
    uint8_t b[4];
    uint16_t n, i;

    if (cp == 0u) return 0;
    if (cp < 0x80u)              { b[0] = (uint8_t)cp; n = 1u; }
    else if (cp < 0x800u)        { b[0] = (uint8_t)(0xC0u | (cp >> 6)); b[1] = (uint8_t)(0x80u | (cp & 0x3Fu)); n = 2u; }
    else if (cp < 0x10000u)      { b[0] = (uint8_t)(0xE0u | (cp >> 12)); b[1] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu)); b[2] = (uint8_t)(0x80u | (cp & 0x3Fu)); n = 3u; }
    else if (cp <= 0x10FFFFu)    { b[0] = (uint8_t)(0xF0u | (cp >> 18)); b[1] = (uint8_t)(0x80u | ((cp >> 12) & 0x3Fu)); b[2] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu)); b[3] = (uint8_t)(0x80u | (cp & 0x3Fu)); n = 4u; }
    else return 0;

    if (store)
    {
        if (dst == 0 || (uint32_t)*used + (uint32_t)n >= (uint32_t)cap) return 0;
        for (i = 0; i < n; i++) dst[(*used)++] = (char)b[i];
    }
    return 1;
}

/* Parses a JSON string.  If store is non-zero it decodes (with escapes) into
 * dst, reserving one byte for the trailing NUL.  If store is zero it only
 * validates and advances the cursor. */
static int ctrl_string(ctrl_json_t *j, char *dst, uint16_t cap, uint16_t *outlen, int store)
{
    uint16_t used = 0;

    if (j->p >= j->end || *j->p != '"') return 0;
    j->p++;
    while (j->p < j->end)
    {
        uint8_t c = (uint8_t)*j->p++;
        if (c == '"')
        {
            if (store)
            {
                dst[used] = '\0';
                if (outlen != 0) *outlen = used;
            }
            return 1;
        }
        if (c < 0x20u) return 0;
        if (c == '\\')
        {
            uint8_t e;
            if (j->p >= j->end) return 0;
            e = (uint8_t)*j->p++;
            if (e == 'u')
            {
                int k;
                uint32_t cp = 0;
                if ((j->end - j->p) < 4) return 0;
                for (k = 0; k < 4; k++)
                {
                    int h = ctrl_hex(j->p[k]);
                    if (h < 0) return 0;
                    cp = (cp << 4) | (uint32_t)h;
                }
                j->p += 4;
                if (cp >= 0xD800u && cp <= 0xDBFFu)
                {
                    uint32_t lo = 0;
                    if ((j->end - j->p) >= 6 && j->p[0] == '\\' && j->p[1] == 'u')
                    {
                        for (k = 0; k < 4; k++)
                        {
                            int h = ctrl_hex(j->p[2 + k]);
                            if (h < 0) return 0;
                            lo = (lo << 4) | (uint32_t)h;
                        }
                        if (lo >= 0xDC00u && lo <= 0xDFFFu)
                        {
                            cp = 0x10000u + ((cp - 0xD800u) << 10) + (lo - 0xDC00u);
                            j->p += 6;
                        }
                        else cp = 0xFFFDu;
                    }
                    else cp = 0xFFFDu;
                }
                else if (cp >= 0xDC00u && cp <= 0xDFFFu) cp = 0xFFFDu;
                if (!ctrl_put_utf8(cp, dst, cap, &used, store)) return 0;
            }
            else
            {
                char lit;
                switch (e)
                {
                case '"':  lit = '"';  break;
                case '\\': lit = '\\'; break;
                case '/':  lit = '/';  break;
                case 'b':  lit = '\b'; break;
                case 'f':  lit = '\f'; break;
                case 'n':  lit = '\n'; break;
                case 'r':  lit = '\r'; break;
                case 't':  lit = '\t'; break;
                default: return 0;
                }
                if (store)
                {
                    if (dst == 0 || (uint32_t)used + 1u >= (uint32_t)cap) return 0;
                    dst[used++] = lit;
                }
            }
        }
        else
        {
            if (store)
            {
                if (dst == 0 || (uint32_t)used + 1u >= (uint32_t)cap) return 0;
                dst[used++] = (char)c;
            }
        }
    }
    return 0;
}

static int ctrl_skip_value(ctrl_json_t *j, uint8_t depth);

static int ctrl_skip_array(ctrl_json_t *j, uint8_t depth)
{
    j->p++;
    ctrl_skip_ws(j);
    if (j->p < j->end && *j->p == ']') { j->p++; return 1; }
    for (;;)
    {
        if (!ctrl_skip_value(j, depth)) return 0;
        ctrl_skip_ws(j);
        if (j->p >= j->end) return 0;
        if (*j->p == ',') { j->p++; ctrl_skip_ws(j); continue; }
        if (*j->p == ']') { j->p++; return 1; }
        return 0;
    }
}

static int ctrl_skip_object(ctrl_json_t *j, uint8_t depth)
{
    char key[2];
    uint16_t kl = 0;
    j->p++;
    ctrl_skip_ws(j);
    if (j->p < j->end && *j->p == '}') { j->p++; return 1; }
    for (;;)
    {
        if (!ctrl_string(j, key, sizeof(key), &kl, 0)) return 0;
        ctrl_skip_ws(j);
        if (j->p >= j->end || *j->p != ':') return 0;
        j->p++;
        if (!ctrl_skip_value(j, depth)) return 0;
        ctrl_skip_ws(j);
        if (j->p >= j->end) return 0;
        if (*j->p == ',') { j->p++; ctrl_skip_ws(j); continue; }
        if (*j->p == '}') { j->p++; return 1; }
        return 0;
    }
}

static int ctrl_skip_value(ctrl_json_t *j, uint8_t depth)
{
    ctrl_json_t tmp;
    if (depth > 6u) return 0;
    ctrl_skip_ws(j);
    if (j->p >= j->end) return 0;
    switch (*j->p)
    {
    case '"':
        return ctrl_string(j, 0, 0, 0, 0);
    case '{':
        return ctrl_skip_object(j, (uint8_t)(depth + 1u));
    case '[':
        return ctrl_skip_array(j, (uint8_t)(depth + 1u));
    case 't':
        if ((j->end - j->p) >= 4 && memcmp(j->p, "true", 4) == 0) { j->p += 4; return 1; }
        return 0;
    case 'f':
        if ((j->end - j->p) >= 5 && memcmp(j->p, "false", 5) == 0) { j->p += 5; return 1; }
        return 0;
    case 'n':
        if ((j->end - j->p) >= 4 && memcmp(j->p, "null", 4) == 0) { j->p += 4; return 1; }
        return 0;
    default:
        tmp.p = j->p;
        while (j->p < j->end && ((*j->p >= '0' && *j->p <= '9') || *j->p == '-' || *j->p == '+' ||
                                 *j->p == '.' || *j->p == 'e' || *j->p == 'E')) j->p++;
        return j->p > tmp.p;
    }
}

static int ctrl_bool(ctrl_json_t *j, uint8_t *dst)
{
    ctrl_skip_ws(j);
    if ((j->end - j->p) >= 4 && memcmp(j->p, "true", 4) == 0)  { j->p += 4; *dst = 1u; return 1; }
    if ((j->end - j->p) >= 5 && memcmp(j->p, "false", 5) == 0) { j->p += 5; *dst = 0u; return 1; }
    return 0;
}

static int ctrl_level(ctrl_json_t *j, uint8_t *dst)
{
    uint32_t v = 0;
    uint8_t digits = 0;
    ctrl_skip_ws(j);
    while (j->p < j->end && *j->p >= '0' && *j->p <= '9')
    {
        v = v * 10u + (uint32_t)(*j->p - '0');
        if (v > 100u) return 0;
        j->p++;
        digits++;
    }
    if (digits == 0u) return 0;
    *dst = (uint8_t)v;
    return 1;
}

static int ctrl_ascii_none(const char *p, const char *end)
{
    char b[5];
    size_t n;

    while (p < end && ctrl_ws(*p)) p++;
    while (end > p && ctrl_ws(end[-1])) end--;
    n = (size_t)(end - p);
    if (n != 4u) return 0;
    for (n = 0; n < 4u; n++)
    {
        char c = p[n];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        b[n] = c;
    }
    return memcmp(b, "none", 4) == 0;
}

int ctrl_parse(const char *line, uint16_t len, ctrl_action_t *out)
{
    ctrl_json_t j;
    const char *p, *end;

    ctrl_zero(out);
    if (line == 0 || out == 0) return CTRL_RESULT_BAD;
    p = line;
    end = line + len;
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
    while (end > p && (end[-1] == '\r' || end[-1] == '\n' || end[-1] == ' ' || end[-1] == '\t')) end--;
    if ((size_t)(end - p) < 5u || memcmp(p, "CTRL:", 5) != 0) return CTRL_RESULT_BAD;
    p += 5;
    if (ctrl_ascii_none(p, end)) return CTRL_RESULT_NONE;

    while (p < end && ctrl_ws(*p)) p++;
    j.p = p;
    j.end = end;
    if (j.p >= j.end || *j.p != '{') return CTRL_RESULT_BAD;
    j.p++;
    ctrl_skip_ws(&j);
    if (j.p < j.end && *j.p == '}')
    {
        j.p++;
    }
    else
    {
        for (;;)
        {
            char key[16];
            uint16_t kl = 0;
            ctrl_skip_ws(&j);
            if (!ctrl_string(&j, key, sizeof(key), &kl, 1)) goto bad;
            ctrl_skip_ws(&j);
            if (j.p >= j.end || *j.p != ':') goto bad;
            j.p++;
            ctrl_skip_ws(&j);

            if (strcmp(key, "level") == 0)
            {
                if (!ctrl_level(&j, &out->level) || out->level > 100u) goto bad;
                out->has_level = 1u;
            }
            else if (strcmp(key, "screen") == 0)
            {
                uint16_t sl = 0;
                if (!ctrl_string(&j, out->screen, (uint16_t)sizeof(out->screen), &sl, 1)) goto bad;
                out->screen_len = (uint8_t)sl;
                out->has_screen = 1u;
            }
            else if (strcmp(key, "off") == 0)
            {
                if (!ctrl_bool(&j, &out->off)) goto bad;
                out->has_off = 1u;
            }
            else if (strcmp(key, "inverse") == 0)
            {
                if (!ctrl_bool(&j, &out->inverse)) goto bad;
                out->has_inverse = 1u;
            }
            else if (strcmp(key, "volume") == 0)
            {
                if (!ctrl_level(&j, &out->volume) || out->volume > 100u) goto bad;
                out->has_volume = 1u;
            }
            else if (strcmp(key, "speed") == 0)
            {
                if (!ctrl_level(&j, &out->speed) || out->speed < 30u || out->speed > 80u) goto bad;
                out->has_speed = 1u;
            }
            else
            {
                if (!ctrl_skip_value(&j, 0u)) goto bad;
            }

            ctrl_skip_ws(&j);
            if (j.p >= j.end) goto bad;
            if (*j.p == ',') { j.p++; continue; }
            if (*j.p == '}') { j.p++; break; }
            goto bad;
        }
    }
    ctrl_skip_ws(&j);
    if (j.p != j.end) goto bad;
    return (out->has_level || out->has_screen || out->has_off || out->has_inverse ||
            out->has_volume || out->has_speed)
           ? CTRL_RESULT_ACTION : CTRL_RESULT_NONE;

bad:
    ctrl_zero(out);
    return CTRL_RESULT_BAD;
}
