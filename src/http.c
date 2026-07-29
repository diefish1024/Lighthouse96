#include "lh_http.h"

#include <stdio.h>
#include <string.h>

typedef struct {
    char *data;
    size_t capacity;
    size_t length;
} lh_http_writer_t;

static unsigned char ascii_lower(unsigned char ch)
{
    if (ch >= (unsigned char)'A' && ch <= (unsigned char)'Z') {
        return (unsigned char)(ch + ((unsigned char)'a' - (unsigned char)'A'));
    }
    return ch;
}

static int ascii_equal_n(const char *left, const char *right, size_t length)
{
    size_t index;

    for (index = 0u; index < length; ++index) {
        if (ascii_lower((unsigned char)left[index]) !=
            ascii_lower((unsigned char)right[index])) {
            return 0;
        }
    }
    return 1;
}

static int ascii_equal(const char *left, const char *right)
{
    size_t left_length;
    size_t right_length;

    if (left == NULL || right == NULL) {
        return 0;
    }
    left_length = strlen(left);
    right_length = strlen(right);
    return left_length == right_length &&
           ascii_equal_n(left, right, left_length);
}

static int bounded_string_length(const char *text,
                                 size_t maximum,
                                 size_t *length)
{
    size_t index;

    for (index = 0u; index <= maximum; ++index) {
        if (text[index] == '\0') {
            *length = index;
            return 1;
        }
    }
    return 0;
}

static int is_token_character(unsigned char ch)
{
    if (ch <= 32u || ch >= 127u) {
        return 0;
    }
    switch (ch) {
    case '(':
    case ')':
    case '<':
    case '>':
    case '@':
    case ',':
    case ';':
    case ':':
    case '\\':
    case '"':
    case '/':
    case '[':
    case ']':
    case '?':
    case '=':
    case '{':
    case '}':
        return 0;
    default:
        return 1;
    }
}

static size_t find_crlf(const char *buffer, size_t start, size_t limit)
{
    size_t index;

    if (limit < 2u || start >= limit - 1u) {
        return SIZE_MAX;
    }
    for (index = start; index + 1u < limit; ++index) {
        if (buffer[index] == '\r' && buffer[index + 1u] == '\n') {
            return index;
        }
    }
    return SIZE_MAX;
}

static size_t find_header_end(const char *buffer, size_t length)
{
    size_t index;

    if (length < 4u) {
        return SIZE_MAX;
    }
    for (index = 0u; index + 3u < length; ++index) {
        if (buffer[index] == '\r' && buffer[index + 1u] == '\n' &&
            buffer[index + 2u] == '\r' && buffer[index + 3u] == '\n') {
            return index;
        }
    }
    return SIZE_MAX;
}

static lh_http_error_t validate_path(const char *path, size_t length)
{
    size_t index;

    if (length == 0u || path[0] != '/') {
        return LH_HTTP_BAD_TARGET;
    }
    if (length > LH_HTTP_MAX_PATH) {
        return LH_HTTP_FIELD_TOO_LONG;
    }
    for (index = 0u; index < length; ++index) {
        unsigned char ch = (unsigned char)path[index];

        if (ch < 32u || ch == 127u || ch == (unsigned char)' ' ||
            ch == (unsigned char)'#') {
            return LH_HTTP_BAD_TARGET;
        }
    }
    return LH_HTTP_OK;
}

static lh_http_error_t parse_authority(const char *authority,
                                       size_t length,
                                       char host[LH_HTTP_MAX_HOST + 1u],
                                       uint16_t *port)
{
    size_t host_length = length;
    size_t colon = SIZE_MAX;
    size_t index;
    size_t label_start = 0u;
    unsigned long parsed_port = 80ul;

    if (length == 0u) {
        return LH_HTTP_BAD_HOST;
    }
    for (index = 0u; index < length; ++index) {
        unsigned char ch = (unsigned char)authority[index];

        if (ch == (unsigned char)'@' || ch == (unsigned char)'[' ||
            ch == (unsigned char)']' || ch < 33u || ch == 127u) {
            return LH_HTTP_BAD_HOST;
        }
        if (ch == (unsigned char)':') {
            if (colon != SIZE_MAX) {
                return LH_HTTP_BAD_HOST;
            }
            colon = index;
        }
    }

    if (colon != SIZE_MAX) {
        if (colon == 0u || colon + 1u == length) {
            return LH_HTTP_BAD_PORT;
        }
        host_length = colon;
        parsed_port = 0ul;
        for (index = colon + 1u; index < length; ++index) {
            unsigned char ch = (unsigned char)authority[index];

            if (ch < (unsigned char)'0' || ch > (unsigned char)'9') {
                return LH_HTTP_BAD_PORT;
            }
            parsed_port = parsed_port * 10ul +
                          (unsigned long)(ch - (unsigned char)'0');
            if (parsed_port > 65535ul) {
                return LH_HTTP_BAD_PORT;
            }
        }
        if (parsed_port == 0ul) {
            return LH_HTTP_BAD_PORT;
        }
    }

    if (host_length > LH_HTTP_MAX_HOST) {
        return LH_HTTP_FIELD_TOO_LONG;
    }
    if (host_length == 0u || authority[0] == '.' ||
        authority[host_length - 1u] == '.') {
        return LH_HTTP_BAD_HOST;
    }
    for (index = 0u; index < host_length; ++index) {
        unsigned char ch = (unsigned char)authority[index];
        int valid = ((ch >= (unsigned char)'a' && ch <= (unsigned char)'z') ||
                     (ch >= (unsigned char)'A' && ch <= (unsigned char)'Z') ||
                     (ch >= (unsigned char)'0' && ch <= (unsigned char)'9') ||
                     ch == (unsigned char)'-' || ch == (unsigned char)'.');

        if (!valid) {
            return LH_HTTP_BAD_HOST;
        }
        if (ch == (unsigned char)'.' &&
            (index == 0u || authority[index - 1u] == '.' ||
             authority[index - 1u] == '-' || index + 1u == host_length ||
             authority[index + 1u] == '-')) {
            return LH_HTTP_BAD_HOST;
        }
        if (ch == (unsigned char)'.') {
            if (index - label_start > 63u) {
                return LH_HTTP_BAD_HOST;
            }
            label_start = index + 1u;
        }
        if (ch == (unsigned char)'-' &&
            (index == 0u || index + 1u == host_length ||
             authority[index - 1u] == '.' ||
             authority[index + 1u] == '.')) {
            return LH_HTTP_BAD_HOST;
        }
        host[index] = (char)ascii_lower(ch);
    }
    if (authority[host_length - 1u] == '-') {
        return LH_HTTP_BAD_HOST;
    }
    if (host_length - label_start > 63u) {
        return LH_HTTP_BAD_HOST;
    }
    host[host_length] = '\0';
    *port = (uint16_t)parsed_port;
    return LH_HTTP_OK;
}

static lh_http_error_t parse_target(const char *target,
                                    size_t length,
                                    lh_http_request_t *request,
                                    int *absolute_form)
{
    static const char http_prefix[] = "http://";
    size_t authority_start;
    size_t authority_end;
    size_t path_length;
    size_t index;
    lh_http_error_t error;

    *absolute_form = 0;
    if (length == 0u) {
        return LH_HTTP_BAD_TARGET;
    }
    if (target[0] == '/') {
        error = validate_path(target, length);
        if (error != LH_HTTP_OK) {
            return error;
        }
        memcpy(request->path, target, length);
        request->path[length] = '\0';
        return LH_HTTP_OK;
    }
    if (length < sizeof(http_prefix) - 1u ||
        !ascii_equal_n(target, http_prefix, sizeof(http_prefix) - 1u)) {
        return LH_HTTP_BAD_TARGET;
    }

    *absolute_form = 1;
    authority_start = sizeof(http_prefix) - 1u;
    authority_end = length;
    for (index = authority_start; index < length; ++index) {
        if (target[index] == '/' || target[index] == '?' ||
            target[index] == '#') {
            authority_end = index;
            break;
        }
    }
    error = parse_authority(target + authority_start,
                            authority_end - authority_start,
                            request->host,
                            &request->port);
    if (error != LH_HTTP_OK) {
        return error;
    }
    if (authority_end == length) {
        request->path[0] = '/';
        request->path[1] = '\0';
        return LH_HTTP_OK;
    }
    if (target[authority_end] == '#') {
        return LH_HTTP_BAD_TARGET;
    }
    if (target[authority_end] == '?') {
        path_length = length - authority_end + 1u;
        if (path_length > LH_HTTP_MAX_PATH) {
            return LH_HTTP_FIELD_TOO_LONG;
        }
        request->path[0] = '/';
        memcpy(request->path + 1u, target + authority_end,
               length - authority_end);
        request->path[path_length] = '\0';
    } else {
        path_length = length - authority_end;
        error = validate_path(target + authority_end, path_length);
        if (error != LH_HTTP_OK) {
            return error;
        }
        memcpy(request->path, target + authority_end, path_length);
        request->path[path_length] = '\0';
    }
    return validate_path(request->path, strlen(request->path));
}

static lh_http_error_t parse_request_line(const char *line,
                                          size_t length,
                                          lh_http_request_t *request,
                                          int *absolute_form)
{
    size_t first_space = SIZE_MAX;
    size_t second_space = SIZE_MAX;
    size_t index;
    size_t method_length;
    size_t target_length;
    size_t version_length;

    for (index = 0u; index < length; ++index) {
        unsigned char ch = (unsigned char)line[index];

        if (ch < 32u || ch == 127u) {
            return LH_HTTP_BAD_REQUEST_LINE;
        }
        if (line[index] == ' ') {
            if (first_space == SIZE_MAX) {
                first_space = index;
            } else if (second_space == SIZE_MAX) {
                second_space = index;
            }
        }
    }
    if (first_space == SIZE_MAX || second_space == SIZE_MAX ||
        first_space == 0u || second_space == first_space + 1u ||
        second_space + 1u >= length) {
        return LH_HTTP_BAD_REQUEST_LINE;
    }
    for (index = second_space + 1u; index < length; ++index) {
        if (line[index] == ' ') {
            return LH_HTTP_BAD_REQUEST_LINE;
        }
    }

    method_length = first_space;
    for (index = 0u; index < method_length; ++index) {
        if (!is_token_character((unsigned char)line[index])) {
            return LH_HTTP_BAD_REQUEST_LINE;
        }
    }
    if (method_length == 3u && memcmp(line, "GET", 3u) == 0) {
        request->method = LH_HTTP_METHOD_GET;
    } else if (method_length == 4u && memcmp(line, "HEAD", 4u) == 0) {
        request->method = LH_HTTP_METHOD_HEAD;
    } else {
        return LH_HTTP_METHOD_NOT_ALLOWED;
    }

    version_length = length - second_space - 1u;
    if (!((version_length == 8u &&
           memcmp(line + second_space + 1u, "HTTP/1.0", 8u) == 0) ||
          (version_length == 8u &&
           memcmp(line + second_space + 1u, "HTTP/1.1", 8u) == 0))) {
        return LH_HTTP_BAD_VERSION;
    }

    target_length = second_space - first_space - 1u;
    return parse_target(line + first_space + 1u, target_length,
                        request, absolute_form);
}

static lh_http_error_t parse_header_line(const char *line,
                                         size_t length,
                                         lh_http_header_t *header)
{
    size_t colon = SIZE_MAX;
    size_t value_start;
    size_t value_end;
    size_t value_length;
    size_t index;

    if (length == 0u || line[0] == ' ' || line[0] == '\t') {
        return LH_HTTP_BAD_HEADER;
    }
    for (index = 0u; index < length; ++index) {
        unsigned char ch = (unsigned char)line[index];

        if (ch < 32u || ch == 127u) {
            return LH_HTTP_BAD_HEADER;
        }
        if (line[index] == ':' && colon == SIZE_MAX) {
            colon = index;
        }
    }
    if (colon == SIZE_MAX || colon == 0u) {
        return LH_HTTP_BAD_HEADER;
    }
    if (colon > LH_HTTP_MAX_HEADER_NAME) {
        return LH_HTTP_FIELD_TOO_LONG;
    }
    for (index = 0u; index < colon; ++index) {
        if (!is_token_character((unsigned char)line[index])) {
            return LH_HTTP_BAD_HEADER;
        }
    }

    value_start = colon + 1u;
    while (value_start < length && line[value_start] == ' ') {
        ++value_start;
    }
    value_end = length;
    while (value_end > value_start && line[value_end - 1u] == ' ') {
        --value_end;
    }
    value_length = value_end - value_start;
    if (value_length > LH_HTTP_MAX_HEADER_VALUE) {
        return LH_HTTP_FIELD_TOO_LONG;
    }
    memcpy(header->name, line, colon);
    header->name[colon] = '\0';
    memcpy(header->value, line + value_start, value_length);
    header->value[value_length] = '\0';
    return LH_HTTP_OK;
}

lh_http_error_t lh_http_parse_request(const char *buffer,
                                      size_t length,
                                      lh_http_request_t *request)
{
    lh_http_request_t parsed;
    size_t header_end;
    size_t line_end;
    size_t cursor;
    size_t host_count = 0u;
    char header_host[LH_HTTP_MAX_HOST + 1u];
    uint16_t header_port = 80u;
    int absolute_form;
    lh_http_error_t error;

    if (buffer == NULL || request == NULL) {
        return LH_HTTP_INVALID_ARGUMENT;
    }
    if (length > LH_HTTP_MAX_HEADER_BYTES) {
        return LH_HTTP_TOO_LARGE;
    }
    header_end = find_header_end(buffer, length);
    if (header_end == SIZE_MAX) {
        return LH_HTTP_INCOMPLETE;
    }
    if (header_end + 4u != length) {
        return LH_HTTP_BAD_HEADER;
    }
    line_end = find_crlf(buffer, 0u, length);
    if (line_end == SIZE_MAX || line_end > header_end) {
        return LH_HTTP_BAD_REQUEST_LINE;
    }

    memset(&parsed, 0, sizeof(parsed));
    parsed.port = 80u;
    error = parse_request_line(buffer, line_end, &parsed, &absolute_form);
    if (error != LH_HTTP_OK) {
        return error;
    }

    cursor = line_end + 2u;
    while (cursor < header_end) {
        size_t current_end = find_crlf(buffer, cursor, header_end + 2u);
        lh_http_header_t *header;

        if (current_end == SIZE_MAX || current_end > header_end) {
            return LH_HTTP_BAD_HEADER;
        }
        if (parsed.header_count >= LH_HTTP_MAX_HEADERS) {
            return LH_HTTP_TOO_MANY_HEADERS;
        }
        header = &parsed.headers[parsed.header_count];
        error = parse_header_line(buffer + cursor, current_end - cursor,
                                  header);
        if (error != LH_HTTP_OK) {
            return error;
        }
        ++parsed.header_count;
        if (ascii_equal(header->name, "Host")) {
            ++host_count;
            if (host_count > 1u) {
                return LH_HTTP_BAD_HEADER;
            }
            error = parse_authority(header->value, strlen(header->value),
                                    header_host, &header_port);
            if (error != LH_HTTP_OK) {
                return error;
            }
        }
        cursor = current_end + 2u;
    }
    if (cursor != header_end + 2u && cursor != header_end) {
        return LH_HTTP_BAD_HEADER;
    }

    if (absolute_form) {
        if (host_count == 1u &&
            (strcmp(parsed.host, header_host) != 0 ||
             parsed.port != header_port)) {
            return LH_HTTP_BAD_HOST;
        }
    } else {
        if (host_count == 0u) {
            return LH_HTTP_MISSING_HOST;
        }
        memcpy(parsed.host, header_host, strlen(header_host) + 1u);
        parsed.port = header_port;
    }
    parsed.header_bytes = length;
    *request = parsed;
    return LH_HTTP_OK;
}

static int writer_append(lh_http_writer_t *writer,
                         const char *data,
                         size_t length)
{
    if (length > writer->capacity - writer->length) {
        return 0;
    }
    memcpy(writer->data + writer->length, data, length);
    writer->length += length;
    return 1;
}

static int writer_append_string(lh_http_writer_t *writer, const char *text)
{
    return writer_append(writer, text, strlen(text));
}

lh_http_error_t lh_http_build_upstream(const lh_http_request_t *request,
                                      char *output,
                                      size_t capacity,
                                      size_t *output_length)
{
    lh_http_writer_t writer;
    const char *method;
    size_t index;
    char port_text[8];
    int port_length;
    size_t host_length;
    size_t path_length;
    char checked_host[LH_HTTP_MAX_HOST + 1u];
    uint16_t checked_port;

    if (request == NULL || output == NULL || output_length == NULL) {
        return LH_HTTP_INVALID_ARGUMENT;
    }
    *output_length = 0u;
    if (capacity == 0u) {
        return LH_HTTP_OUTPUT_TOO_SMALL;
    }
    output[0] = '\0';
    method = lh_http_method_name(request->method);
    if (method == NULL ||
        !bounded_string_length(request->host, LH_HTTP_MAX_HOST,
                               &host_length) ||
        !bounded_string_length(request->path, LH_HTTP_MAX_PATH,
                               &path_length) ||
        host_length == 0u || request->port == 0u ||
        validate_path(request->path, path_length) != LH_HTTP_OK ||
        request->header_count > LH_HTTP_MAX_HEADERS) {
        return LH_HTTP_INVALID_ARGUMENT;
    }
    if (parse_authority(request->host, host_length, checked_host,
                        &checked_port) != LH_HTTP_OK) {
        return LH_HTTP_INVALID_ARGUMENT;
    }
    for (index = 0u; index < request->header_count; ++index) {
        size_t name_length;
        size_t value_length;
        size_t character;

        if (!bounded_string_length(request->headers[index].name,
                                   LH_HTTP_MAX_HEADER_NAME, &name_length) ||
            !bounded_string_length(request->headers[index].value,
                                   LH_HTTP_MAX_HEADER_VALUE, &value_length) ||
            name_length == 0u) {
            return LH_HTTP_INVALID_ARGUMENT;
        }
        for (character = 0u; character < name_length; ++character) {
            if (!is_token_character(
                    (unsigned char)request->headers[index].name[character])) {
                return LH_HTTP_INVALID_ARGUMENT;
            }
        }
        for (character = 0u; character < value_length; ++character) {
            unsigned char ch =
                (unsigned char)request->headers[index].value[character];

            if (ch < 32u || ch == 127u) {
                return LH_HTTP_INVALID_ARGUMENT;
            }
        }
    }
    writer.data = output;
    writer.capacity = capacity;
    writer.length = 0u;

#define APPEND_TEXT(text_)                                                    \
    do {                                                                      \
        if (!writer_append_string(&writer, (text_))) {                        \
            goto output_too_small;                                            \
        }                                                                     \
    } while (0)

    APPEND_TEXT(method);
    APPEND_TEXT(" ");
    APPEND_TEXT(request->path);
    APPEND_TEXT(" HTTP/1.0\r\nHost: ");
    APPEND_TEXT(request->host);
    if (request->port != 80u) {
        port_length = snprintf(port_text, sizeof(port_text), ":%u",
                               (unsigned int)request->port);
        if (port_length <= 0 || (size_t)port_length >= sizeof(port_text) ||
            !writer_append(&writer, port_text, (size_t)port_length)) {
            goto output_too_small;
        }
    }
    APPEND_TEXT("\r\n");

    for (index = 0u; index < request->header_count; ++index) {
        const lh_http_header_t *header = &request->headers[index];

        if (ascii_equal(header->name, "Host") ||
            ascii_equal(header->name, "Connection") ||
            ascii_equal(header->name, "Proxy-Connection")) {
            continue;
        }
        APPEND_TEXT(header->name);
        APPEND_TEXT(": ");
        APPEND_TEXT(header->value);
        APPEND_TEXT("\r\n");
    }
    APPEND_TEXT("Connection: close\r\n\r\n");

#undef APPEND_TEXT

    *output_length = writer.length;
    if (writer.length < writer.capacity) {
        writer.data[writer.length] = '\0';
    }
    return LH_HTTP_OK;

output_too_small:
#undef APPEND_TEXT
    output[0] = '\0';
    return LH_HTTP_OUTPUT_TOO_SMALL;
}

const char *lh_http_get_header(const lh_http_request_t *request,
                               const char *name)
{
    size_t index;

    if (request == NULL || name == NULL) {
        return NULL;
    }
    for (index = 0u; index < request->header_count; ++index) {
        if (ascii_equal(request->headers[index].name, name)) {
            return request->headers[index].value;
        }
    }
    return NULL;
}

const char *lh_http_method_name(lh_http_method_t method)
{
    switch (method) {
    case LH_HTTP_METHOD_GET:
        return "GET";
    case LH_HTTP_METHOD_HEAD:
        return "HEAD";
    default:
        return NULL;
    }
}

const char *lh_http_strerror(lh_http_error_t error)
{
    switch (error) {
    case LH_HTTP_OK:
        return "success";
    case LH_HTTP_INVALID_ARGUMENT:
        return "invalid argument";
    case LH_HTTP_INCOMPLETE:
        return "incomplete request headers";
    case LH_HTTP_TOO_LARGE:
        return "request headers too large";
    case LH_HTTP_BAD_REQUEST_LINE:
        return "malformed request line";
    case LH_HTTP_METHOD_NOT_ALLOWED:
        return "method not allowed";
    case LH_HTTP_BAD_VERSION:
        return "unsupported HTTP version";
    case LH_HTTP_BAD_TARGET:
        return "invalid request target";
    case LH_HTTP_BAD_HEADER:
        return "malformed request header";
    case LH_HTTP_TOO_MANY_HEADERS:
        return "too many request headers";
    case LH_HTTP_FIELD_TOO_LONG:
        return "request field too long";
    case LH_HTTP_MISSING_HOST:
        return "missing Host header";
    case LH_HTTP_BAD_HOST:
        return "invalid host";
    case LH_HTTP_BAD_PORT:
        return "invalid port";
    case LH_HTTP_OUTPUT_TOO_SMALL:
        return "output buffer too small";
    default:
        return "unknown HTTP parser error";
    }
}
