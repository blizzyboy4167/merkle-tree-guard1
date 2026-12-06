/* Minimal JSON writer and parser (see json.h).
 *
 * Time complexity: writer O(output size); parser one pass, O(input size),
 * with a 64-level nesting cap so malformed deep input is rejected instead
 * of exhausting the stack.
 */

#include "json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define JSON_MAX_DEPTH 64

/* ------------------------------------------------------------------ */
/* Shared growable byte buffer (the writer itself).                    */
/* ------------------------------------------------------------------ */

static int buf_reserve(JsonWriter *w, size_t extra)
{
    if (w->err) {
        return -1;
    }
    if (w->len + extra + 1 > w->cap) {
        size_t ncap = (w->cap == 0) ? 64 : w->cap;
        char *nb;
        while (ncap < w->len + extra + 1) {
            ncap *= 2;
        }
        nb = realloc(w->buf, ncap);
        if (nb == NULL) {
            w->err = 1;
            return -1;
        }
        w->buf = nb;
        w->cap = ncap;
    }
    return 0;
}

static int buf_put(JsonWriter *w, const char *s, size_t n)
{
    if (buf_reserve(w, n) != 0) {
        return -1;
    }
    memcpy(w->buf + w->len, s, n);
    w->len += n;
    return 0;
}

static int buf_putc(JsonWriter *w, char c)
{
    return buf_put(w, &c, 1);
}

void json_writer_init(JsonWriter *w)
{
    w->buf = NULL;
    w->len = 0;
    w->cap = 0;
    w->err = 0;
}

int json_write_raw(JsonWriter *w, const char *s, size_t len)
{
    if (w->err) {
        return -1;
    }
    return buf_put(w, s, len);
}

int json_write_str(JsonWriter *w, const char *s)
{
    if (w->err) {
        return -1;
    }
    return buf_put(w, s, strlen(s));
}

/* Append one code point as UTF-8. */
static int write_utf8(JsonWriter *w, unsigned cp)
{
    char t[4];
    int n = 0;
    if (cp < 0x80u) {
        t[n++] = (char)cp;
    } else if (cp < 0x800u) {
        t[n++] = (char)(0xC0u | (cp >> 6));
        t[n++] = (char)(0x80u | (cp & 0x3Fu));
    } else if (cp < 0x10000u) {
        t[n++] = (char)(0xE0u | (cp >> 12));
        t[n++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        t[n++] = (char)(0x80u | (cp & 0x3Fu));
    } else {
        t[n++] = (char)(0xF0u | (cp >> 18));
        t[n++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
        t[n++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        t[n++] = (char)(0x80u | (cp & 0x3Fu));
    }
    return buf_put(w, t, (size_t)n);
}

int json_write_escaped(JsonWriter *w, const char *s)
{
    const char *p;
    if (w->err || buf_putc(w, '"') != 0) {
        return -1;
    }
    for (p = s; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        switch (c) {
        case '"':  if (buf_put(w, "\\\"", 2) != 0) return -1; break;
        case '\\': if (buf_put(w, "\\\\", 2) != 0) return -1; break;
        case '\b': if (buf_put(w, "\\b", 2) != 0) return -1; break;
        case '\f': if (buf_put(w, "\\f", 2) != 0) return -1; break;
        case '\n': if (buf_put(w, "\\n", 2) != 0) return -1; break;
        case '\r': if (buf_put(w, "\\r", 2) != 0) return -1; break;
        case '\t': if (buf_put(w, "\\t", 2) != 0) return -1; break;
        default:
            if (c < 0x20u) {
                char tmp[8];
                sprintf(tmp, "\\u%04x", (unsigned)c);
                if (buf_put(w, tmp, 6) != 0) return -1;
            } else if (buf_putc(w, (char)c) != 0) {
                return -1;
            }
        }
    }
    return buf_putc(w, '"');
}

char *json_writer_finish(JsonWriter *w)
{
    char *out;
    if (w->err) {
        json_writer_free(w);
        return NULL;
    }
    out = realloc(w->buf, w->len + 1);
    if (out == NULL) {
        json_writer_free(w);
        return NULL;
    }
    out[w->len] = '\0';
    w->buf = NULL;
    w->len = 0;
    w->cap = 0;
    return out;
}

void json_writer_free(JsonWriter *w)
{
    free(w->buf);
    w->buf = NULL;
    w->len = 0;
    w->cap = 0;
}

/* ------------------------------------------------------------------ */
/* Parser.                                                             */
/* ------------------------------------------------------------------ */

void json_parser_init(JsonParser *p, const char *data, size_t len)
{
    p->cur = data;
    p->end = data + len;
    p->err = 0;
}

void json_skip_ws(JsonParser *p)
{
    while (p->cur < p->end) {
        char c = *p->cur;
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            p->cur++;
        } else {
            break;
        }
    }
}

int json_expect(JsonParser *p, char c)
{
    json_skip_ws(p);
    if (p->cur < p->end && *p->cur == c) {
        p->cur++;
        return 0;
    }
    return -1;
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Parse exactly 4 hex digits (\uXXXX). */
static int parse_hex4(JsonParser *p, unsigned *out)
{
    unsigned v = 0;
    int i;
    for (i = 0; i < 4; i++) {
        int hv;
        if (p->cur >= p->end) {
            return -1;
        }
        hv = hex_val(*p->cur);
        if (hv < 0) {
            return -1;
        }
        v = v * 16u + (unsigned)hv;
        p->cur++;
    }
    *out = v;
    return 0;
}

/* Decode a string literal (opening quote at p->cur) into w's buffer. */
static int decode_string_body(JsonParser *p, JsonWriter *w)
{
    if (json_expect(p, '"') != 0) {
        return -1;
    }
    while (p->cur < p->end) {
        unsigned char c = (unsigned char)*p->cur;
        if (c == '"') {
            p->cur++;
            return 0;
        }
        if (c == '\\') {
            char e;
            p->cur++;
            if (p->cur >= p->end) {
                return -1; /* truncated escape */
            }
            e = *p->cur++;
            switch (e) {
            case '"':  if (buf_putc(w, '"')) return -1; break;
            case '\\': if (buf_putc(w, '\\')) return -1; break;
            case '/':  if (buf_putc(w, '/')) return -1; break;
            case 'b':  if (buf_putc(w, '\b')) return -1; break;
            case 'f':  if (buf_putc(w, '\f')) return -1; break;
            case 'n':  if (buf_putc(w, '\n')) return -1; break;
            case 'r':  if (buf_putc(w, '\r')) return -1; break;
            case 't':  if (buf_putc(w, '\t')) return -1; break;
            case 'u': {
                unsigned cp, lo;
                if (parse_hex4(p, &cp) != 0) {
                    return -1;
                }
                if (cp >= 0xD800u && cp <= 0xDBFFu) {
                    /* high surrogate: must be followed by \uDC00-\uDFFF */
                    if (p->end - p->cur < 6 || p->cur[0] != '\\' ||
                        p->cur[1] != 'u') {
                        return -1;
                    }
                    p->cur += 2;
                    if (parse_hex4(p, &lo) != 0 || lo < 0xDC00u || lo > 0xDFFFu) {
                        return -1;
                    }
                    cp = 0x10000u + ((cp - 0xD800u) << 10) + (lo - 0xDC00u);
                } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                    return -1; /* lone low surrogate */
                }
                if (write_utf8(w, cp) != 0) {
                    return -1;
                }
                break;
            }
            default:
                return -1; /* unknown escape */
            }
            continue;
        }
        if (c < 0x20u) {
            return -1; /* raw control character */
        }
        p->cur++;
        if (buf_putc(w, (char)c) != 0) {
            return -1;
        }
    }
    return -1; /* truncated: no closing quote */
}

char *json_parse_string(JsonParser *p)
{
    JsonWriter w;
    char *out;
    json_writer_init(&w);
    if (decode_string_body(p, &w) != 0) {
        json_writer_free(&w);
        p->err = 1;
        return NULL;
    }
    out = json_writer_finish(&w); /* NUL-terminates; frees on failure */
    if (out == NULL) {
        p->err = 1;
    }
    return out;
}

static int match_lit(JsonParser *p, const char *lit)
{
    size_t n = strlen(lit);
    if ((size_t)(p->end - p->cur) >= n && memcmp(p->cur, lit, n) == 0) {
        p->cur += n;
        return 0;
    }
    return -1;
}

static void skip_value_int(JsonParser *p, int depth)
{
    char c;

    if (p->err) {
        return;
    }
    if (depth > JSON_MAX_DEPTH) {
        p->err = 1;
        return;
    }
    json_skip_ws(p);
    if (p->cur >= p->end) {
        p->err = 1; /* truncated */
        return;
    }
    c = *p->cur;

    if (c == '"') {
        char *s = json_parse_string(p);
        if (s == NULL) {
            return; /* p->err set */
        }
        free(s);
        return;
    }
    if (c == '{') {
        p->cur++;
        json_skip_ws(p);
        if (json_expect(p, '}') == 0) {
            return; /* empty object */
        }
        for (;;) {
            char *key = json_parse_string(p);
            if (key == NULL) {
                return;
            }
            free(key);
            if (json_expect(p, ':') != 0) {
                p->err = 1;
                return;
            }
            skip_value_int(p, depth + 1);
            if (p->err) {
                return;
            }
            json_skip_ws(p);
            if (json_expect(p, ',') == 0) {
                continue;
            }
            if (json_expect(p, '}') == 0) {
                return;
            }
            p->err = 1;
            return;
        }
    }
    if (c == '[') {
        p->cur++;
        json_skip_ws(p);
        if (json_expect(p, ']') == 0) {
            return; /* empty array */
        }
        for (;;) {
            skip_value_int(p, depth + 1);
            if (p->err) {
                return;
            }
            json_skip_ws(p);
            if (json_expect(p, ',') == 0) {
                continue;
            }
            if (json_expect(p, ']') == 0) {
                return;
            }
            p->err = 1;
            return;
        }
    }
    if (match_lit(p, "true") == 0 || match_lit(p, "false") == 0 ||
        match_lit(p, "null") == 0) {
        return;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        const char *start = p->cur;
        while (p->cur < p->end) {
            char d = *p->cur;
            if ((d >= '0' && d <= '9') || d == '-' || d == '+' || d == '.' ||
                d == 'e' || d == 'E') {
                p->cur++;
            } else {
                break;
            }
        }
        if (p->cur == start) {
            p->err = 1;
        }
        return;
    }
    p->err = 1; /* not a JSON value */
}

void json_skip_value(JsonParser *p)
{
    skip_value_int(p, 0);
}
