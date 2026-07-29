#ifndef LH_HTTP_H
#define LH_HTTP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Deliberately small, fixed-size request representation.  The parser accepts
 * one complete HTTP header block (including the final CRLF CRLF) and never
 * retains pointers into the caller's buffer.
 */
#define LH_HTTP_MAX_HEADER_BYTES 16384u
#define LH_HTTP_MAX_HEADERS 32u
#define LH_HTTP_MAX_HEADER_NAME 64u
#define LH_HTTP_MAX_HEADER_VALUE 1024u
#define LH_HTTP_MAX_HOST 255u
#define LH_HTTP_MAX_PATH 2048u

typedef enum {
    LH_HTTP_METHOD_GET = 0,
    LH_HTTP_METHOD_HEAD = 1
} lh_http_method_t;

typedef enum {
    LH_HTTP_OK = 0,
    LH_HTTP_INVALID_ARGUMENT,
    LH_HTTP_INCOMPLETE,
    LH_HTTP_TOO_LARGE,
    LH_HTTP_BAD_REQUEST_LINE,
    LH_HTTP_METHOD_NOT_ALLOWED,
    LH_HTTP_BAD_VERSION,
    LH_HTTP_BAD_TARGET,
    LH_HTTP_BAD_HEADER,
    LH_HTTP_TOO_MANY_HEADERS,
    LH_HTTP_FIELD_TOO_LONG,
    LH_HTTP_MISSING_HOST,
    LH_HTTP_BAD_HOST,
    LH_HTTP_BAD_PORT,
    LH_HTTP_OUTPUT_TOO_SMALL
} lh_http_error_t;

typedef struct {
    char name[LH_HTTP_MAX_HEADER_NAME + 1u];
    char value[LH_HTTP_MAX_HEADER_VALUE + 1u];
} lh_http_header_t;

typedef struct {
    lh_http_method_t method;
    char host[LH_HTTP_MAX_HOST + 1u];
    uint16_t port;
    char path[LH_HTTP_MAX_PATH + 1u];
    lh_http_header_t headers[LH_HTTP_MAX_HEADERS];
    size_t header_count;
    size_t header_bytes;
} lh_http_request_t;

/*
 * Parse a complete HTTP/1.x proxy request.  GET and HEAD are accepted.
 * Absolute-form targets must use http://.  Origin-form targets require Host.
 * HTTP/1.0 and HTTP/1.1 request lines are accepted; upstream output is always
 * HTTP/1.0.
 */
lh_http_error_t lh_http_parse_request(const char *buffer,
                                      size_t length,
                                      lh_http_request_t *request);

/*
 * Build the origin-server request.  The absolute URL is changed to
 * origin-form, Host is regenerated from the parsed authority, Connection and
 * Proxy-Connection are removed, and "Connection: close" is appended.
 */
lh_http_error_t lh_http_build_upstream(const lh_http_request_t *request,
                                      char *output,
                                      size_t capacity,
                                      size_t *output_length);

/* Case-insensitive header lookup.  Returns NULL when not present. */
const char *lh_http_get_header(const lh_http_request_t *request,
                               const char *name);

const char *lh_http_method_name(lh_http_method_t method);
const char *lh_http_strerror(lh_http_error_t error);

#ifdef __cplusplus
}
#endif

#endif
