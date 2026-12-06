#ifndef MTGUARD_JSON_H
#define MTGUARD_JSON_H

#include <stddef.h>

/* Minimal JSON support for the manifest schema in CONTRACT.md: objects,
 * arrays and strings with standard escapes. No external libraries.
 *
 * Writer: O(total output size). Parser: single pass, O(input size).
 * The parser accepts only well-formed JSON and rejects malformed or
 * truncated input with a sticky error flag; it never reads past the end
 * of the given buffer.
 */

/* --- writer --- */

typedef struct {
    char *buf;
    size_t len;
    size_t cap;
    int err; /* sticky: set on the first allocation failure */
} JsonWriter;

void json_writer_init(JsonWriter *w);

/* Append raw bytes (not escaped) / a raw C string / a complete JSON
 * string literal (quotes + standard escapes, control chars as \u00XX).
 * All return 0 on success, -1 on allocation failure (sticky in w->err). */
int json_write_raw(JsonWriter *w, const char *s, size_t len);
int json_write_str(JsonWriter *w, const char *s);
int json_write_escaped(JsonWriter *w, const char *s);

/* NUL-terminate and hand ownership of the buffer to the caller
 * (release with free()). Returns NULL on error, freeing internally. */
char *json_writer_finish(JsonWriter *w);

/* Free the buffer; safe to call twice. */
void json_writer_free(JsonWriter *w);

/* --- parser --- */

typedef struct {
    const char *cur; /* read position */
    const char *end; /* one past the last input byte */
    int err;         /* sticky: set when malformed/truncated input is seen */
} JsonParser;

void json_parser_init(JsonParser *p, const char *data, size_t len);

void json_skip_ws(JsonParser *p);

/* Consume the next (whitespace-skipped) character if it is c. Returns 0
 * and advances on success, -1 without consuming otherwise. Does not set
 * p->err; callers decide whether a failed expect is fatal. */
int json_expect(JsonParser *p, char c);

/* Parse a JSON string literal into a fresh heap C string (release with
 * free()), or NULL on error (p->err set). Handles \" \\ \/ \b \f \n \r
 * \t and \uXXXX including surrogate pairs; rejects raw control chars. */
char *json_parse_string(JsonParser *p);

/* Skip one JSON value (string, number, true/false/null, object, array)
 * without building it. Nesting depth is capped at 64. Sets p->err on
 * malformed input. */
void json_skip_value(JsonParser *p);

#endif /* MTGUARD_JSON_H */
