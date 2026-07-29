#define _POSIX_C_SOURCE 200809L

#include "lh_mail.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define MAIL_MAGIC "LHMAIL1\0"
#define MAIL_VERSION 1U
#define MAIL_HEADER_BYTES 56U
#define MAIL_PATH_BYTES (LH_MAIL_MAX_ROOT_BYTES + 32U)
#define MAIL_EXPLAIN_BYTES 512U
#define MAIL_MAX_QUERY_BYTES 512U
#define MAIL_MAX_QUERY_TERMS 16U
#define MAIL_MAX_TERM_BYTES 64U

#define MAIL_RECORD_MESSAGE 1U
#define MAIL_RECORD_STATE 2U
#define MAIL_RECORD_RULE 3U

#define MAIL_FLAG_DELETED UINT32_C(0x01)
#define MAIL_FLAG_QUARANTINED UINT32_C(0x02)
#define MAIL_FLAG_SPAM UINT32_C(0x04)
#define MAIL_FLAG_RULE_REMOVE UINT32_C(0x100)
#define MAIL_FLAG_RULE_DENY UINT32_C(0x200)

typedef struct {
    uint64_t id;
    uint64_t thread_id;
    int64_t received_at;
    off_t raw_offset;
    size_t raw_size;
    uint64_t raw_hash;
    char *from;
    char *subject;
    char *message_id;
    char *in_reply_to;
    char *references;
    char *normalized_subject;
    int deleted;
    int quarantined;
    int spam;
    int spam_score;
    char *spam_explanation;
} mail_entry;

typedef struct {
    char *pattern;
    lh_mail_rule_kind kind;
} sender_rule;

struct lh_mail_store {
    char root[LH_MAIL_MAX_ROOT_BYTES + 1U];
    char log_path[MAIL_PATH_BYTES];
    int fd;
    size_t max_message_bytes;
    int spam_threshold;
    mail_entry *entries;
    size_t entry_count;
    size_t entry_capacity;
    sender_rule *rules;
    size_t rule_count;
    size_t rule_capacity;
    uint64_t next_id;
};

typedef struct {
    char *from;
    char *to;
    char *subject;
    char *date;
    char *message_id;
    char *in_reply_to;
    char *references;
    char *content_type;
    char *transfer_encoding;
    char *content_disposition;
    char *plain_body;
    size_t plain_body_size;
    lh_mail_attachment *attachments;
    size_t attachment_count;
    int malformed;
} parsed_mail;

typedef struct {
    char *from;
    char *to;
    char *subject;
    char *date;
    char *message_id;
    char *in_reply_to;
    char *references;
    char *content_type;
    char *transfer_encoding;
    char *content_disposition;
} mime_headers;

typedef struct {
    char *data;
    size_t size;
    size_t capacity;
} text_buffer;

static uint64_t fnv1a64(const unsigned char *data, size_t size)
{
    uint64_t value = UINT64_C(14695981039346656037);
    size_t i;

    for (i = 0U; i < size; ++i) {
        value ^= (uint64_t)data[i];
        value *= UINT64_C(1099511628211);
    }
    return value;
}

uint64_t lh_mail_content_hash(const void *data, size_t size)
{
    if (size != 0U && data == NULL) {
        return 0U;
    }
    return fnv1a64((const unsigned char *)data, size);
}

static void put_u32(unsigned char *dst, uint32_t value)
{
    dst[0] = (unsigned char)(value >> 24);
    dst[1] = (unsigned char)(value >> 16);
    dst[2] = (unsigned char)(value >> 8);
    dst[3] = (unsigned char)value;
}

static void put_u64(unsigned char *dst, uint64_t value)
{
    put_u32(dst, (uint32_t)(value >> 32));
    put_u32(dst + 4U, (uint32_t)value);
}

static uint32_t get_u32(const unsigned char *src)
{
    return ((uint32_t)src[0] << 24) |
           ((uint32_t)src[1] << 16) |
           ((uint32_t)src[2] << 8) |
           (uint32_t)src[3];
}

static uint64_t get_u64(const unsigned char *src)
{
    return ((uint64_t)get_u32(src) << 32) | (uint64_t)get_u32(src + 4U);
}

static size_t bounded_string_size(const char *text, size_t maximum)
{
    const char *end;

    if (text == NULL) {
        return maximum + 1U;
    }
    end = memchr(text, '\0', maximum + 1U);
    return (end == NULL) ? maximum + 1U : (size_t)(end - text);
}

static char *copy_bytes(const unsigned char *data, size_t size)
{
    char *result;

    if (size == SIZE_MAX) {
        errno = ENOMEM;
        return NULL;
    }
    result = malloc(size + 1U);
    if (result == NULL) {
        return NULL;
    }
    if (size != 0U) {
        memcpy(result, data, size);
    }
    result[size] = '\0';
    return result;
}

static char *copy_string(const char *text)
{
    return copy_bytes((const unsigned char *)text, strlen(text));
}

static int ascii_equal_ci_n(const char *left,
                            size_t left_size,
                            const char *right)
{
    size_t right_size = strlen(right);
    size_t i;

    if (left_size != right_size) {
        return 0;
    }
    for (i = 0U; i < left_size; ++i) {
        if (tolower((unsigned char)left[i]) !=
            tolower((unsigned char)right[i])) {
            return 0;
        }
    }
    return 1;
}

static int ascii_equal_ci(const char *left, const char *right)
{
    return ascii_equal_ci_n(left, strlen(left), right);
}

static int ascii_contains_ci(const char *haystack, const char *needle)
{
    size_t needle_size = strlen(needle);
    const char *cursor;

    if (needle_size == 0U) {
        return 1;
    }
    for (cursor = haystack; *cursor != '\0'; ++cursor) {
        size_t i;
        for (i = 0U; i < needle_size; ++i) {
            if (cursor[i] == '\0' ||
                tolower((unsigned char)cursor[i]) !=
                tolower((unsigned char)needle[i])) {
                break;
            }
        }
        if (i == needle_size) {
            return 1;
        }
    }
    return 0;
}

static void trim_span(const char *text, size_t size,
                      const char **begin_out, size_t *size_out)
{
    const char *begin = text;
    const char *end = text + size;

    while (begin < end && isspace((unsigned char)*begin)) {
        ++begin;
    }
    while (end > begin && isspace((unsigned char)end[-1])) {
        --end;
    }
    *begin_out = begin;
    *size_out = (size_t)(end - begin);
}

static int replace_field(char **field, const char *value, size_t size)
{
    const char *begin;
    size_t trimmed_size;
    char *copy;

    trim_span(value, size, &begin, &trimmed_size);
    copy = copy_bytes((const unsigned char *)begin, trimmed_size);
    if (copy == NULL) {
        return -1;
    }
    free(*field);
    *field = copy;
    return 0;
}

static int append_field(char **field, const char *value, size_t size)
{
    const char *begin;
    size_t trimmed_size;
    size_t old_size;
    char *joined;

    trim_span(value, size, &begin, &trimmed_size);
    if (*field == NULL || (*field)[0] == '\0') {
        return replace_field(field, begin, trimmed_size);
    }
    old_size = strlen(*field);
    if (old_size > SIZE_MAX - trimmed_size - 2U) {
        errno = ENOMEM;
        return -1;
    }
    joined = realloc(*field, old_size + trimmed_size + 2U);
    if (joined == NULL) {
        return -1;
    }
    joined[old_size] = ' ';
    memcpy(joined + old_size + 1U, begin, trimmed_size);
    joined[old_size + trimmed_size + 1U] = '\0';
    *field = joined;
    return 0;
}

static void mime_headers_free(mime_headers *headers)
{
    free(headers->from);
    free(headers->to);
    free(headers->subject);
    free(headers->date);
    free(headers->message_id);
    free(headers->in_reply_to);
    free(headers->references);
    free(headers->content_type);
    free(headers->transfer_encoding);
    free(headers->content_disposition);
    memset(headers, 0, sizeof(*headers));
}

static int assign_header(mime_headers *headers,
                         const char *name,
                         size_t name_size,
                         const char *value,
                         size_t value_size)
{
    char **target = NULL;

    if (ascii_equal_ci_n(name, name_size, "From")) {
        target = &headers->from;
    } else if (ascii_equal_ci_n(name, name_size, "To")) {
        target = &headers->to;
    } else if (ascii_equal_ci_n(name, name_size, "Subject")) {
        target = &headers->subject;
    } else if (ascii_equal_ci_n(name, name_size, "Date")) {
        target = &headers->date;
    } else if (ascii_equal_ci_n(name, name_size, "Message-ID")) {
        target = &headers->message_id;
    } else if (ascii_equal_ci_n(name, name_size, "In-Reply-To")) {
        target = &headers->in_reply_to;
    } else if (ascii_equal_ci_n(name, name_size, "References")) {
        return append_field(&headers->references, value, value_size);
    } else if (ascii_equal_ci_n(name, name_size, "Content-Type")) {
        target = &headers->content_type;
    } else if (ascii_equal_ci_n(name, name_size,
                                "Content-Transfer-Encoding")) {
        target = &headers->transfer_encoding;
    } else if (ascii_equal_ci_n(name, name_size, "Content-Disposition")) {
        target = &headers->content_disposition;
    }

    return (target == NULL) ? 0 : replace_field(target, value, value_size);
}

/*
 * Returns zero for a complete header block, one for a malformed (but bounded)
 * block, -1 for allocation failure, and -2 for a configured hard limit.
 */
static int parse_header_block(const unsigned char *data,
                              size_t size,
                              mime_headers *headers,
                              size_t *body_offset)
{
    size_t position = 0U;
    size_t header_bytes = 0U;
    size_t count = 0U;
    char current_name[64];
    size_t current_name_size = 0U;
    char current_value[LH_MAIL_MAX_HEADER_LINE_BYTES + 1U];
    size_t current_value_size = 0U;
    int have_current = 0;
    int malformed = 0;

    memset(headers, 0, sizeof(*headers));
    while (position < size) {
        size_t line_start = position;
        size_t line_size;
        size_t content_size;

        while (position < size && data[position] != '\n') {
            ++position;
        }
        line_size = position - line_start;
        if (position < size) {
            ++position;
        }
        if (line_size > LH_MAIL_MAX_HEADER_LINE_BYTES) {
            mime_headers_free(headers);
            return -2;
        }
        header_bytes = position;
        if (header_bytes > LH_MAIL_MAX_HEADER_BYTES) {
            mime_headers_free(headers);
            return -2;
        }
        content_size = line_size;
        if (content_size != 0U && data[line_start + content_size - 1U] == '\r') {
            --content_size;
        }
        if (content_size == 0U) {
            if (have_current &&
                assign_header(headers, current_name, current_name_size,
                              current_value, current_value_size) != 0) {
                mime_headers_free(headers);
                return -1;
            }
            *body_offset = position;
            return malformed;
        }
        if (memchr(data + line_start, '\0', content_size) != NULL) {
            malformed = 1;
        }
        if (data[line_start] == ' ' || data[line_start] == '\t') {
            const char *begin;
            size_t folded_size;

            if (!have_current) {
                malformed = 1;
                continue;
            }
            trim_span((const char *)data + line_start, content_size,
                      &begin, &folded_size);
            if (current_value_size + folded_size + 1U >
                LH_MAIL_MAX_HEADER_LINE_BYTES) {
                mime_headers_free(headers);
                return -2;
            }
            current_value[current_value_size++] = ' ';
            memcpy(current_value + current_value_size, begin, folded_size);
            current_value_size += folded_size;
            current_value[current_value_size] = '\0';
            continue;
        }

        if (have_current &&
            assign_header(headers, current_name, current_name_size,
                          current_value, current_value_size) != 0) {
            mime_headers_free(headers);
            return -1;
        }
        have_current = 0;
        ++count;
        if (count > LH_MAIL_MAX_HEADER_COUNT) {
            mime_headers_free(headers);
            return -2;
        }
        {
            const unsigned char *colon =
                memchr(data + line_start, ':', content_size);
            size_t name_size;
            const char *value_begin;
            size_t value_size;

            if (colon == NULL) {
                malformed = 1;
                continue;
            }
            name_size = (size_t)(colon - (data + line_start));
            if (name_size == 0U || name_size >= sizeof(current_name)) {
                malformed = 1;
                continue;
            }
            memcpy(current_name, data + line_start, name_size);
            current_name[name_size] = '\0';
            current_name_size = name_size;
            trim_span((const char *)colon + 1,
                      content_size - name_size - 1U,
                      &value_begin, &value_size);
            memcpy(current_value, value_begin, value_size);
            current_value[value_size] = '\0';
            current_value_size = value_size;
            have_current = 1;
        }
    }

    if (have_current &&
        assign_header(headers, current_name, current_name_size,
                      current_value, current_value_size) != 0) {
        mime_headers_free(headers);
        return -1;
    }
    *body_offset = size;
    return 1;
}

static int text_buffer_append(text_buffer *buffer,
                              const unsigned char *data,
                              size_t size)
{
    size_t required;
    size_t capacity;
    char *expanded;

    if (size == 0U) {
        return 0;
    }
    if (buffer->size > SIZE_MAX - size - 2U) {
        errno = ENOMEM;
        return -1;
    }
    required = buffer->size + size + 2U;
    if (required > buffer->capacity) {
        capacity = (buffer->capacity == 0U) ? 256U : buffer->capacity;
        while (capacity < required) {
            if (capacity > SIZE_MAX / 2U) {
                capacity = required;
                break;
            }
            capacity *= 2U;
        }
        expanded = realloc(buffer->data, capacity);
        if (expanded == NULL) {
            return -1;
        }
        buffer->data = expanded;
        buffer->capacity = capacity;
    }
    if (buffer->size != 0U && buffer->data[buffer->size - 1U] != '\n') {
        buffer->data[buffer->size++] = '\n';
    }
    memcpy(buffer->data + buffer->size, data, size);
    buffer->size += size;
    buffer->data[buffer->size] = '\0';
    return 0;
}

static int hex_digit(unsigned char value)
{
    if (value >= '0' && value <= '9') {
        return (int)(value - '0');
    }
    if (value >= 'a' && value <= 'f') {
        return (int)(value - 'a') + 10;
    }
    if (value >= 'A' && value <= 'F') {
        return (int)(value - 'A') + 10;
    }
    return -1;
}

static int decode_quoted_printable(const unsigned char *input,
                                   size_t input_size,
                                   unsigned char **output,
                                   size_t *output_size)
{
    unsigned char *decoded;
    size_t source = 0U;
    size_t target = 0U;

    decoded = malloc(input_size + 1U);
    if (decoded == NULL) {
        return -1;
    }
    while (source < input_size) {
        if (input[source] == '=' && source + 1U < input_size) {
            if (input[source + 1U] == '\n') {
                source += 2U;
                continue;
            }
            if (input[source + 1U] == '\r' &&
                source + 2U < input_size &&
                input[source + 2U] == '\n') {
                source += 3U;
                continue;
            }
            if (source + 2U < input_size) {
                int high = hex_digit(input[source + 1U]);
                int low = hex_digit(input[source + 2U]);
                if (high >= 0 && low >= 0) {
                    decoded[target++] =
                        (unsigned char)((unsigned int)high * 16U +
                                        (unsigned int)low);
                    source += 3U;
                    continue;
                }
            }
        }
        decoded[target++] = input[source++];
    }
    decoded[target] = '\0';
    *output = decoded;
    *output_size = target;
    return 0;
}

static int base64_value(unsigned char value)
{
    if (value >= 'A' && value <= 'Z') {
        return (int)(value - 'A');
    }
    if (value >= 'a' && value <= 'z') {
        return (int)(value - 'a') + 26;
    }
    if (value >= '0' && value <= '9') {
        return (int)(value - '0') + 52;
    }
    if (value == '+') {
        return 62;
    }
    if (value == '/') {
        return 63;
    }
    return -1;
}

static int decode_base64(const unsigned char *input,
                         size_t input_size,
                         unsigned char **output,
                         size_t *output_size)
{
    unsigned char *decoded;
    unsigned int accumulator = 0U;
    unsigned int bits = 0U;
    size_t source;
    size_t target = 0U;

    decoded = malloc(input_size + 1U);
    if (decoded == NULL) {
        return -1;
    }
    for (source = 0U; source < input_size; ++source) {
        int value;

        if (input[source] == '=') {
            break;
        }
        value = base64_value(input[source]);
        if (value < 0) {
            if (isspace(input[source])) {
                continue;
            }
            free(decoded);
            errno = EINVAL;
            return -1;
        }
        accumulator = (accumulator << 6) | (unsigned int)value;
        bits += 6U;
        if (bits >= 8U) {
            bits -= 8U;
            decoded[target++] =
                (unsigned char)((accumulator >> bits) & 0xffU);
        }
    }
    decoded[target] = '\0';
    *output = decoded;
    *output_size = target;
    return 0;
}

static int decode_body(const char *encoding,
                       const unsigned char *body,
                       size_t body_size,
                       unsigned char **decoded,
                       size_t *decoded_size)
{
    if (encoding != NULL && ascii_equal_ci(encoding, "base64")) {
        return decode_base64(body, body_size, decoded, decoded_size);
    }
    if (encoding != NULL &&
        ascii_equal_ci(encoding, "quoted-printable")) {
        return decode_quoted_printable(body, body_size, decoded, decoded_size);
    }
    *decoded = (unsigned char *)copy_bytes(body, body_size);
    if (*decoded == NULL) {
        return -1;
    }
    *decoded_size = body_size;
    return 0;
}

static char *header_parameter(const char *header, const char *wanted)
{
    const char *cursor;

    if (header == NULL) {
        return NULL;
    }
    cursor = strchr(header, ';');
    while (cursor != NULL) {
        const char *name;
        const char *equals;
        const char *value;
        size_t name_size;
        size_t value_size;

        ++cursor;
        while (*cursor != '\0' && isspace((unsigned char)*cursor)) {
            ++cursor;
        }
        name = cursor;
        equals = strchr(cursor, '=');
        if (equals == NULL) {
            return NULL;
        }
        name_size = (size_t)(equals - name);
        while (name_size != 0U &&
               isspace((unsigned char)name[name_size - 1U])) {
            --name_size;
        }
        value = equals + 1;
        while (*value != '\0' && isspace((unsigned char)*value)) {
            ++value;
        }
        if (*value == '"') {
            const char *end;
            ++value;
            end = strchr(value, '"');
            value_size = (end == NULL) ? strlen(value) :
                                         (size_t)(end - value);
            cursor = (end == NULL) ? NULL : strchr(end + 1, ';');
        } else {
            const char *end = strchr(value, ';');
            value_size = (end == NULL) ? strlen(value) :
                                         (size_t)(end - value);
            while (value_size != 0U &&
                   isspace((unsigned char)value[value_size - 1U])) {
                --value_size;
            }
            cursor = end;
        }
        if (ascii_equal_ci_n(name, name_size, wanted)) {
            return copy_bytes((const unsigned char *)value, value_size);
        }
    }
    return NULL;
}

static int content_type_is(const char *header, const char *type)
{
    const char *end;
    size_t size;

    if (header == NULL) {
        return ascii_equal_ci(type, "text/plain");
    }
    end = strchr(header, ';');
    size = (end == NULL) ? strlen(header) : (size_t)(end - header);
    while (size != 0U && isspace((unsigned char)header[size - 1U])) {
        --size;
    }
    return ascii_equal_ci_n(header, size, type);
}

static int content_type_prefix(const char *header, const char *prefix)
{
    size_t prefix_size = strlen(prefix);
    size_t i;

    if (header == NULL || strlen(header) < prefix_size) {
        return 0;
    }
    for (i = 0U; i < prefix_size; ++i) {
        if (tolower((unsigned char)header[i]) !=
            tolower((unsigned char)prefix[i])) {
            return 0;
        }
    }
    return 1;
}

static int add_attachment(parsed_mail *parsed,
                          const char *filename,
                          const char *content_type,
                          size_t encoded_size,
                          const unsigned char *decoded,
                          size_t decoded_size)
{
    lh_mail_attachment *expanded;
    lh_mail_attachment *attachment;

    if (parsed->attachment_count >= LH_MAIL_MAX_ATTACHMENTS) {
        return -3;
    }
    expanded = realloc(parsed->attachments,
                       (parsed->attachment_count + 1U) *
                           sizeof(*parsed->attachments));
    if (expanded == NULL) {
        return -1;
    }
    parsed->attachments = expanded;
    attachment = &parsed->attachments[parsed->attachment_count];
    memset(attachment, 0, sizeof(*attachment));
    attachment->filename =
        copy_string(filename == NULL ? "(unnamed)" : filename);
    attachment->content_type =
        copy_string(content_type == NULL ?
                    "application/octet-stream" : content_type);
    if (attachment->filename == NULL || attachment->content_type == NULL) {
        free(attachment->filename);
        free(attachment->content_type);
        memset(attachment, 0, sizeof(*attachment));
        return -1;
    }
    attachment->encoded_size = encoded_size;
    attachment->decoded_size = decoded_size;
    attachment->content_hash = lh_mail_content_hash(decoded, decoded_size);
    ++parsed->attachment_count;
    return 0;
}

static int line_is_boundary(const unsigned char *line,
                            size_t line_size,
                            const char *boundary,
                            int *closing)
{
    size_t boundary_size = strlen(boundary);

    while (line_size != 0U &&
           (line[line_size - 1U] == '\r' ||
            line[line_size - 1U] == '\n')) {
        --line_size;
    }
    if (line_size != boundary_size + 2U &&
        line_size != boundary_size + 4U) {
        return 0;
    }
    if (line[0] != '-' || line[1] != '-' ||
        memcmp(line + 2U, boundary, boundary_size) != 0) {
        return 0;
    }
    if (line_size == boundary_size + 4U) {
        if (line[line_size - 2U] != '-' || line[line_size - 1U] != '-') {
            return 0;
        }
        *closing = 1;
    } else {
        *closing = 0;
    }
    return 1;
}

static int process_mime_part(const unsigned char *body,
                             size_t body_size,
                             const mime_headers *headers,
                             unsigned int depth,
                             parsed_mail *parsed,
                             text_buffer *plain);

static int process_multipart(const unsigned char *body,
                             size_t body_size,
                             const char *boundary,
                             unsigned int depth,
                             parsed_mail *parsed,
                             text_buffer *plain)
{
    size_t position = 0U;
    size_t part_start = 0U;
    int in_part = 0;

    while (position < body_size) {
        size_t line_start = position;
        size_t line_size;
        int closing = 0;

        while (position < body_size && body[position] != '\n') {
            ++position;
        }
        if (position < body_size) {
            ++position;
        }
        line_size = position - line_start;
        if (line_is_boundary(body + line_start, line_size,
                             boundary, &closing)) {
            if (in_part) {
                size_t part_end = line_start;
                mime_headers part_headers;
                size_t part_body_offset;
                int header_result;
                int result;

                while (part_end > part_start &&
                       (body[part_end - 1U] == '\r' ||
                        body[part_end - 1U] == '\n')) {
                    --part_end;
                }
                header_result =
                    parse_header_block(body + part_start,
                                       part_end - part_start,
                                       &part_headers, &part_body_offset);
                if (header_result < 0) {
                    return header_result;
                }
                parsed->malformed |= header_result;
                result = process_mime_part(body + part_start +
                                               part_body_offset,
                                           part_end - part_start -
                                               part_body_offset,
                                           &part_headers, depth + 1U,
                                           parsed, plain);
                mime_headers_free(&part_headers);
                if (result != 0) {
                    return result;
                }
            }
            if (closing) {
                return 0;
            }
            in_part = 1;
            part_start = position;
        }
    }

    if (in_part && part_start < body_size) {
        mime_headers part_headers;
        size_t part_body_offset;
        int header_result =
            parse_header_block(body + part_start, body_size - part_start,
                               &part_headers, &part_body_offset);
        int result;

        if (header_result < 0) {
            return header_result;
        }
        parsed->malformed |= header_result;
        result = process_mime_part(body + part_start + part_body_offset,
                                   body_size - part_start - part_body_offset,
                                   &part_headers, depth + 1U, parsed, plain);
        mime_headers_free(&part_headers);
        return result;
    }
    parsed->malformed = 1;
    return 0;
}

static int process_mime_part(const unsigned char *body,
                             size_t body_size,
                             const mime_headers *headers,
                             unsigned int depth,
                             parsed_mail *parsed,
                             text_buffer *plain)
{
    char *boundary = NULL;
    char *filename = NULL;
    unsigned char *decoded = NULL;
    size_t decoded_size = 0U;
    int is_attachment;
    int result;

    if (depth > LH_MAIL_MAX_MIME_DEPTH) {
        return -3;
    }
    if (content_type_prefix(headers->content_type, "multipart/")) {
        boundary = header_parameter(headers->content_type, "boundary");
        if (boundary == NULL || boundary[0] == '\0' ||
            strlen(boundary) > 200U) {
            free(boundary);
            parsed->malformed = 1;
            return 0;
        }
        result = process_multipart(body, body_size, boundary, depth,
                                   parsed, plain);
        free(boundary);
        return result;
    }

    filename = header_parameter(headers->content_disposition, "filename");
    if (filename == NULL) {
        filename = header_parameter(headers->content_type, "name");
    }
    is_attachment =
        filename != NULL ||
        (headers->content_disposition != NULL &&
         content_type_prefix(headers->content_disposition, "attachment")) ||
        (!content_type_is(headers->content_type, "text/plain") &&
         !content_type_is(headers->content_type, "text/html"));

    if (decode_body(headers->transfer_encoding, body, body_size,
                    &decoded, &decoded_size) != 0) {
        parsed->malformed = 1;
        decoded = (unsigned char *)copy_bytes(body, body_size);
        if (decoded == NULL) {
            free(filename);
            return -1;
        }
        decoded_size = body_size;
    }

    if (is_attachment) {
        result = add_attachment(parsed, filename, headers->content_type,
                                body_size, decoded, decoded_size);
    } else if (content_type_is(headers->content_type, "text/plain")) {
        result = text_buffer_append(plain, decoded, decoded_size);
    } else {
        result = 0;
    }
    free(decoded);
    free(filename);
    return result;
}

static void parsed_mail_free(parsed_mail *parsed)
{
    size_t i;

    free(parsed->from);
    free(parsed->to);
    free(parsed->subject);
    free(parsed->date);
    free(parsed->message_id);
    free(parsed->in_reply_to);
    free(parsed->references);
    free(parsed->content_type);
    free(parsed->transfer_encoding);
    free(parsed->content_disposition);
    free(parsed->plain_body);
    for (i = 0U; i < parsed->attachment_count; ++i) {
        free(parsed->attachments[i].filename);
        free(parsed->attachments[i].content_type);
    }
    free(parsed->attachments);
    memset(parsed, 0, sizeof(*parsed));
}

static int parse_message(const unsigned char *raw,
                         size_t raw_size,
                         parsed_mail *parsed)
{
    mime_headers headers;
    size_t body_offset;
    text_buffer plain;
    int header_result;
    int mime_result;

    memset(parsed, 0, sizeof(*parsed));
    memset(&plain, 0, sizeof(plain));
    header_result =
        parse_header_block(raw, raw_size, &headers, &body_offset);
    if (header_result < 0) {
        return header_result;
    }
    parsed->malformed = header_result;
    parsed->from = headers.from;
    parsed->to = headers.to;
    parsed->subject = headers.subject;
    parsed->date = headers.date;
    parsed->message_id = headers.message_id;
    parsed->in_reply_to = headers.in_reply_to;
    parsed->references = headers.references;
    parsed->content_type = headers.content_type;
    parsed->transfer_encoding = headers.transfer_encoding;
    parsed->content_disposition = headers.content_disposition;
    memset(&headers, 0, sizeof(headers));

    {
        mime_headers top;
        memset(&top, 0, sizeof(top));
        top.content_type = parsed->content_type;
        top.transfer_encoding = parsed->transfer_encoding;
        top.content_disposition = parsed->content_disposition;
        mime_result = process_mime_part(raw + body_offset,
                                        raw_size - body_offset,
                                        &top, 0U, parsed, &plain);
    }
    if (mime_result != 0) {
        free(plain.data);
        parsed_mail_free(parsed);
        return mime_result;
    }
    if (plain.data == NULL) {
        plain.data = copy_string("");
        if (plain.data == NULL) {
            parsed_mail_free(parsed);
            return -1;
        }
    }
    parsed->plain_body = plain.data;
    parsed->plain_body_size = plain.size;
    return 0;
}

static char *normalized_subject(const char *subject)
{
    const char *cursor = subject == NULL ? "" : subject;
    char *result;
    size_t size;
    size_t target = 0U;
    int pending_space = 0;

    for (;;) {
        while (isspace((unsigned char)*cursor)) {
            ++cursor;
        }
        if ((tolower((unsigned char)cursor[0]) == 'r' &&
             tolower((unsigned char)cursor[1]) == 'e' &&
             cursor[2] == ':') ||
            (tolower((unsigned char)cursor[0]) == 'f' &&
             tolower((unsigned char)cursor[1]) == 'w' &&
             cursor[2] == ':')) {
            cursor += 3;
            continue;
        }
        if (tolower((unsigned char)cursor[0]) == 'f' &&
            tolower((unsigned char)cursor[1]) == 'w' &&
            tolower((unsigned char)cursor[2]) == 'd' &&
            cursor[3] == ':') {
            cursor += 4;
            continue;
        }
        break;
    }
    size = strlen(cursor);
    result = malloc(size + 1U);
    if (result == NULL) {
        return NULL;
    }
    while (*cursor != '\0') {
        if (isspace((unsigned char)*cursor)) {
            pending_space = (target != 0U);
        } else {
            if (pending_space) {
                result[target++] = ' ';
                pending_space = 0;
            }
            result[target++] = (char)tolower((unsigned char)*cursor);
        }
        ++cursor;
    }
    result[target] = '\0';
    return result;
}

static char *canonical_sender(const char *from)
{
    const char *begin;
    const char *end;
    size_t size;
    size_t i;
    char *result;

    if (from == NULL) {
        return copy_string("");
    }
    begin = strchr(from, '<');
    end = (begin == NULL) ? NULL : strchr(begin + 1, '>');
    if (begin != NULL && end != NULL) {
        ++begin;
        size = (size_t)(end - begin);
    } else {
        begin = from;
        size = strlen(from);
    }
    trim_span(begin, size, &begin, &size);
    result = copy_bytes((const unsigned char *)begin, size);
    if (result == NULL) {
        return NULL;
    }
    for (i = 0U; i < size; ++i) {
        result[i] = (char)tolower((unsigned char)result[i]);
    }
    return result;
}

static int rule_matches(const char *sender, const char *pattern)
{
    size_t sender_size = strlen(sender);
    size_t pattern_size = strlen(pattern);

    if (pattern[0] == '@') {
        return sender_size >= pattern_size &&
               ascii_equal_ci(sender + sender_size - pattern_size, pattern);
    }
    return ascii_equal_ci(sender, pattern);
}

static int explanation_append(char *explanation,
                              size_t capacity,
                              const char *reason)
{
    size_t used = strlen(explanation);
    size_t reason_size = strlen(reason);

    if (used != 0U) {
        if (used + 2U >= capacity) {
            return 0;
        }
        explanation[used++] = ';';
        explanation[used++] = ' ';
        explanation[used] = '\0';
    }
    if (reason_size >= capacity - used) {
        reason_size = capacity - used - 1U;
    }
    memcpy(explanation + used, reason, reason_size);
    explanation[used + reason_size] = '\0';
    return 0;
}

static int has_executable_suffix(const char *filename)
{
    static const char *const suffixes[] = {
        ".exe", ".com", ".bat", ".cmd", ".scr", ".pif", ".vbs"
    };
    size_t filename_size = strlen(filename);
    size_t i;

    for (i = 0U; i < sizeof(suffixes) / sizeof(suffixes[0]); ++i) {
        size_t suffix_size = strlen(suffixes[i]);
        if (filename_size >= suffix_size &&
            ascii_equal_ci(filename + filename_size - suffix_size,
                           suffixes[i])) {
            return 1;
        }
    }
    return 0;
}

static int classify_message(const lh_mail_store *store,
                            const parsed_mail *parsed,
                            char explanation[MAIL_EXPLAIN_BYTES])
{
    static const char *const suspicious[] = {
        "free money", "make money fast", "guaranteed income",
        "urgent offer", "click here", "limited time"
    };
    char *sender;
    int score = 0;
    int allow = 0;
    int deny = 0;
    size_t i;

    explanation[0] = '\0';
    sender = canonical_sender(parsed->from);
    if (sender == NULL) {
        return INT_MIN;
    }
    for (i = 0U; i < store->rule_count; ++i) {
        if (rule_matches(sender, store->rules[i].pattern)) {
            if (store->rules[i].kind == LH_MAIL_RULE_ALLOW) {
                allow = 1;
            } else {
                deny = 1;
            }
        }
    }
    if (allow) {
        explanation_append(explanation, MAIL_EXPLAIN_BYTES,
                           "sender matched allow rule (-100)");
        free(sender);
        return -100;
    }
    if (deny) {
        score += 100;
        explanation_append(explanation, MAIL_EXPLAIN_BYTES,
                           "sender matched deny rule (+100)");
    }
    if (sender[0] == '\0' || strchr(sender, '@') == NULL) {
        score += 25;
        explanation_append(explanation, MAIL_EXPLAIN_BYTES,
                           "missing or invalid From mailbox (+25)");
    }
    if (parsed->malformed) {
        score += 30;
        explanation_append(explanation, MAIL_EXPLAIN_BYTES,
                           "malformed RFC822/MIME structure (+30)");
    }
    for (i = 0U; i < sizeof(suspicious) / sizeof(suspicious[0]); ++i) {
        if ((parsed->subject != NULL &&
             ascii_contains_ci(parsed->subject, suspicious[i])) ||
            (parsed->plain_body != NULL &&
             ascii_contains_ci(parsed->plain_body, suspicious[i]))) {
            score += 20;
            explanation_append(explanation, MAIL_EXPLAIN_BYTES,
                               "suspicious sales phrase (+20)");
        }
    }
    for (i = 0U; i < parsed->attachment_count; ++i) {
        if (has_executable_suffix(parsed->attachments[i].filename)) {
            score += 40;
            explanation_append(explanation, MAIL_EXPLAIN_BYTES,
                               "executable attachment (+40)");
            break;
        }
    }
    if (score == 0) {
        explanation_append(explanation, MAIL_EXPLAIN_BYTES,
                           "no deterministic spam rule matched");
    }
    free(sender);
    return score;
}

static void mail_entry_free(mail_entry *entry)
{
    free(entry->from);
    free(entry->subject);
    free(entry->message_id);
    free(entry->in_reply_to);
    free(entry->references);
    free(entry->normalized_subject);
    free(entry->spam_explanation);
    memset(entry, 0, sizeof(*entry));
}

static mail_entry *find_entry(lh_mail_store *store, uint64_t id)
{
    size_t i;

    for (i = 0U; i < store->entry_count; ++i) {
        if (store->entries[i].id == id) {
            return &store->entries[i];
        }
    }
    return NULL;
}

static const mail_entry *find_entry_const(const lh_mail_store *store,
                                          uint64_t id)
{
    size_t i;

    for (i = 0U; i < store->entry_count; ++i) {
        if (store->entries[i].id == id) {
            return &store->entries[i];
        }
    }
    return NULL;
}

static int reference_contains_id(const char *references,
                                 const char *message_id,
                                 const char **position_out)
{
    const char *match;
    size_t id_size;

    if (references == NULL || message_id == NULL || message_id[0] == '\0') {
        return 0;
    }
    id_size = strlen(message_id);
    match = references;
    while ((match = strstr(match, message_id)) != NULL) {
        int left_ok = (match == references) ||
                      isspace((unsigned char)match[-1]) ||
                      match[-1] == '<';
        unsigned char after = (unsigned char)match[id_size];
        int right_ok = after == '\0' || isspace(after) || after == '>';
        if (left_ok && right_ok) {
            *position_out = match;
            return 1;
        }
        ++match;
    }
    return 0;
}

static uint64_t select_thread(const lh_mail_store *store,
                              const parsed_mail *parsed,
                              const char *normalized,
                              uint64_t fallback)
{
    const mail_entry *best = NULL;
    const char *best_position = NULL;
    size_t i;

    for (i = 0U; i < store->entry_count; ++i) {
        const mail_entry *candidate = &store->entries[i];
        const char *position = NULL;

        if (parsed->references != NULL &&
            reference_contains_id(parsed->references,
                                  candidate->message_id, &position) &&
            (best_position == NULL || position > best_position)) {
            best = candidate;
            best_position = position;
        }
    }
    if (best != NULL) {
        return best->thread_id;
    }
    for (i = 0U; i < store->entry_count; ++i) {
        const mail_entry *candidate = &store->entries[i];
        if (parsed->in_reply_to != NULL &&
            candidate->message_id != NULL &&
            ascii_equal_ci(parsed->in_reply_to, candidate->message_id)) {
            return candidate->thread_id;
        }
    }
    if (normalized[0] != '\0') {
        for (i = 0U; i < store->entry_count; ++i) {
            if (strcmp(normalized,
                       store->entries[i].normalized_subject) == 0) {
                return store->entries[i].thread_id;
            }
        }
    }
    return fallback;
}

static int reserve_entries(lh_mail_store *store)
{
    mail_entry *expanded;
    size_t capacity;

    if (store->entry_count < store->entry_capacity) {
        return 0;
    }
    capacity = (store->entry_capacity == 0U) ? 32U :
               store->entry_capacity * 2U;
    if (capacity < store->entry_capacity ||
        capacity > SIZE_MAX / sizeof(*store->entries)) {
        errno = ENOMEM;
        return -1;
    }
    expanded = realloc(store->entries, capacity * sizeof(*store->entries));
    if (expanded == NULL) {
        return -1;
    }
    store->entries = expanded;
    store->entry_capacity = capacity;
    return 0;
}

static int entry_from_parsed(lh_mail_store *store,
                             uint64_t id,
                             int64_t received_at,
                             off_t raw_offset,
                             size_t raw_size,
                             uint64_t raw_hash,
                             uint32_t flags,
                             parsed_mail *parsed)
{
    mail_entry entry;
    char explanation[MAIL_EXPLAIN_BYTES];
    int score;
    uint64_t thread_id;

    memset(&entry, 0, sizeof(entry));
    entry.normalized_subject =
        normalized_subject(parsed->subject == NULL ? "" : parsed->subject);
    if (entry.normalized_subject == NULL) {
        return -1;
    }
    thread_id = select_thread(store, parsed, entry.normalized_subject, id);
    score = classify_message(store, parsed, explanation);
    if (score == INT_MIN) {
        mail_entry_free(&entry);
        return -1;
    }
    entry.id = id;
    entry.thread_id = thread_id;
    entry.received_at = received_at;
    entry.raw_offset = raw_offset;
    entry.raw_size = raw_size;
    entry.raw_hash = raw_hash;
    entry.from = parsed->from;
    parsed->from = NULL;
    entry.subject = parsed->subject;
    parsed->subject = NULL;
    entry.message_id = parsed->message_id;
    parsed->message_id = NULL;
    entry.in_reply_to = parsed->in_reply_to;
    parsed->in_reply_to = NULL;
    entry.references = parsed->references;
    parsed->references = NULL;
    if (entry.from == NULL) {
        entry.from = copy_string("");
    }
    if (entry.subject == NULL) {
        entry.subject = copy_string("(no subject)");
    }
    if (entry.message_id == NULL) {
        entry.message_id = copy_string("");
    }
    if (entry.in_reply_to == NULL) {
        entry.in_reply_to = copy_string("");
    }
    if (entry.references == NULL) {
        entry.references = copy_string("");
    }
    if (entry.from == NULL || entry.subject == NULL ||
        entry.message_id == NULL || entry.in_reply_to == NULL ||
        entry.references == NULL) {
        mail_entry_free(&entry);
        return -1;
    }
    entry.spam_explanation = copy_string(explanation);
    if (entry.spam_explanation == NULL) {
        mail_entry_free(&entry);
        return -1;
    }
    entry.spam_score = score;
    entry.deleted = (flags & MAIL_FLAG_DELETED) != 0U;
    entry.quarantined = (flags & MAIL_FLAG_QUARANTINED) != 0U;
    entry.spam = (flags & MAIL_FLAG_SPAM) != 0U;
    if (reserve_entries(store) != 0) {
        mail_entry_free(&entry);
        return -1;
    }
    store->entries[store->entry_count++] = entry;
    if (id >= store->next_id) {
        store->next_id = id + 1U;
        if (store->next_id == 0U) {
            errno = EOVERFLOW;
            return -1;
        }
    }
    return 0;
}

static uint32_t entry_flags(const mail_entry *entry)
{
    uint32_t flags = 0U;

    if (entry->deleted) {
        flags |= MAIL_FLAG_DELETED;
    }
    if (entry->quarantined) {
        flags |= MAIL_FLAG_QUARANTINED;
    }
    if (entry->spam) {
        flags |= MAIL_FLAG_SPAM;
    }
    return flags;
}

static int valid_root(const char *root, size_t size)
{
    size_t component_start;
    size_t i;

    if (size == 0U || size > LH_MAIL_MAX_ROOT_BYTES ||
        (size == 1U && root[0] == '/')) {
        return 0;
    }
    component_start = (root[0] == '/') ? 1U : 0U;
    for (i = component_start; i <= size; ++i) {
        if (i == size || root[i] == '/') {
            size_t component_size = i - component_start;
            if (component_size == 2U &&
                root[component_start] == '.' &&
                root[component_start + 1U] == '.') {
                return 0;
            }
            component_start = i + 1U;
        }
    }
    return 1;
}

static int require_directory(const char *path)
{
    struct stat status;

    if (mkdir(path, 0700) == 0) {
        return 0;
    }
    if (errno != EEXIST) {
        return -1;
    }
    if (stat(path, &status) != 0 || !S_ISDIR(status.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }
    return 0;
}

static int make_directories(const char *path)
{
    char partial[LH_MAIL_MAX_ROOT_BYTES + 1U];
    size_t size = strlen(path);
    size_t i;

    memcpy(partial, path, size + 1U);
    for (i = 1U; i < size; ++i) {
        if (partial[i] == '/') {
            partial[i] = '\0';
            if (partial[0] != '\0' && require_directory(partial) != 0) {
                return -1;
            }
            partial[i] = '/';
        }
    }
    return require_directory(partial);
}

static int sync_directory(const char *path)
{
    int fd = open(path, O_RDONLY);
    int result;
    int saved_errno;

    if (fd < 0) {
        return -1;
    }
    result = fsync(fd);
    saved_errno = errno;
    if (close(fd) != 0 && result == 0) {
        return -1;
    }
    errno = saved_errno;
    return result;
}

static int write_all(int fd, const void *data, size_t size)
{
    const unsigned char *cursor = data;

    while (size != 0U) {
        ssize_t count = write(fd, cursor, size);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (count == 0) {
            errno = EIO;
            return -1;
        }
        cursor += (size_t)count;
        size -= (size_t)count;
    }
    return 0;
}

static int pread_all(int fd, void *data, size_t size, off_t offset)
{
    unsigned char *cursor = data;

    while (size != 0U) {
        ssize_t count = pread(fd, cursor, size, offset);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (count == 0) {
            return 1;
        }
        cursor += (size_t)count;
        size -= (size_t)count;
        offset += count;
    }
    return 0;
}

static void encode_log_header(unsigned char header[MAIL_HEADER_BYTES],
                              uint32_t type,
                              uint32_t flags,
                              uint64_t id,
                              int64_t timestamp,
                              size_t payload_size,
                              uint64_t payload_hash)
{
    memset(header, 0, MAIL_HEADER_BYTES);
    memcpy(header, MAIL_MAGIC, 8U);
    put_u32(header + 8U, MAIL_VERSION);
    put_u32(header + 12U, MAIL_HEADER_BYTES);
    put_u32(header + 16U, type);
    put_u32(header + 20U, flags);
    put_u64(header + 24U, id);
    put_u64(header + 32U, (uint64_t)timestamp);
    put_u64(header + 40U, (uint64_t)payload_size);
    put_u64(header + 48U, payload_hash);
}

static int append_record(lh_mail_store *store,
                         uint32_t type,
                         uint32_t flags,
                         uint64_t id,
                         int64_t timestamp,
                         const void *payload,
                         size_t payload_size,
                         off_t *payload_offset_out)
{
    unsigned char header[MAIL_HEADER_BYTES];
    off_t original_size;
    uint64_t hash = lh_mail_content_hash(payload, payload_size);
    int saved_errno;

    original_size = lseek(store->fd, 0, SEEK_END);
    if (original_size < 0) {
        return -1;
    }
    if ((uint64_t)original_size > UINT64_MAX - MAIL_HEADER_BYTES -
                                      (uint64_t)payload_size) {
        errno = EFBIG;
        return -1;
    }
    encode_log_header(header, type, flags, id, timestamp,
                      payload_size, hash);
    if (write_all(store->fd, header, sizeof(header)) != 0 ||
        (payload_size != 0U &&
         write_all(store->fd, payload, payload_size) != 0) ||
        fsync(store->fd) != 0) {
        saved_errno = errno;
        if (ftruncate(store->fd, original_size) == 0) {
            int sync_result = fsync(store->fd);
            (void)sync_result;
        }
        errno = saved_errno;
        return -1;
    }
    if (payload_offset_out != NULL) {
        *payload_offset_out = original_size + (off_t)MAIL_HEADER_BYTES;
    }
    return 0;
}

static int reserve_rules(lh_mail_store *store)
{
    sender_rule *expanded;
    size_t capacity;

    if (store->rule_count < store->rule_capacity) {
        return 0;
    }
    if (store->rule_count >= LH_MAIL_MAX_RULES) {
        errno = ENOSPC;
        return -1;
    }
    capacity = (store->rule_capacity == 0U) ? 16U :
               store->rule_capacity * 2U;
    if (capacity > LH_MAIL_MAX_RULES) {
        capacity = LH_MAIL_MAX_RULES;
    }
    expanded = realloc(store->rules, capacity * sizeof(*store->rules));
    if (expanded == NULL) {
        return -1;
    }
    store->rules = expanded;
    store->rule_capacity = capacity;
    return 0;
}

static int normalize_rule_pattern(const char *pattern, char **normalized_out)
{
    const char *begin;
    size_t size;
    size_t i;
    char *normalized;

    size = bounded_string_size(pattern, LH_MAIL_MAX_RULE_PATTERN_BYTES);
    if (size == 0U || size > LH_MAIL_MAX_RULE_PATTERN_BYTES) {
        errno = EINVAL;
        return -1;
    }
    trim_span(pattern, size, &begin, &size);
    if (size == 0U || (begin[0] == '@' && size == 1U)) {
        errno = EINVAL;
        return -1;
    }
    normalized = copy_bytes((const unsigned char *)begin, size);
    if (normalized == NULL) {
        return -1;
    }
    for (i = 0U; i < size; ++i) {
        normalized[i] =
            (char)tolower((unsigned char)normalized[i]);
    }
    *normalized_out = normalized;
    return 0;
}

static int apply_rule_memory(lh_mail_store *store,
                             lh_mail_rule_kind kind,
                             const char *pattern,
                             int remove)
{
    size_t i;

    for (i = 0U; i < store->rule_count; ++i) {
        if (strcmp(store->rules[i].pattern, pattern) == 0) {
            if (remove) {
                free(store->rules[i].pattern);
                if (i + 1U < store->rule_count) {
                    memmove(&store->rules[i], &store->rules[i + 1U],
                            (store->rule_count - i - 1U) *
                                sizeof(*store->rules));
                }
                --store->rule_count;
            } else {
                store->rules[i].kind = kind;
            }
            return 0;
        }
    }
    if (remove) {
        return 0;
    }
    if (reserve_rules(store) != 0) {
        return -1;
    }
    store->rules[store->rule_count].pattern = copy_string(pattern);
    if (store->rules[store->rule_count].pattern == NULL) {
        return -1;
    }
    store->rules[store->rule_count].kind = kind;
    ++store->rule_count;
    return 0;
}

static int load_log(lh_mail_store *store)
{
    struct stat status;
    off_t offset = 0;
    int truncate_tail = 0;

    if (fstat(store->fd, &status) != 0) {
        return -1;
    }
    while (offset < status.st_size) {
        unsigned char header[MAIL_HEADER_BYTES];
        uint32_t type;
        uint32_t flags;
        uint64_t id;
        int64_t timestamp;
        uint64_t payload_size_u64;
        size_t payload_size;
        uint64_t expected_hash;
        unsigned char *payload = NULL;
        off_t payload_offset;
        int read_result;

        if (status.st_size - offset < (off_t)MAIL_HEADER_BYTES) {
            truncate_tail = 1;
            break;
        }
        read_result = pread_all(store->fd, header, sizeof(header), offset);
        if (read_result != 0 ||
            memcmp(header, MAIL_MAGIC, 8U) != 0 ||
            get_u32(header + 8U) != MAIL_VERSION ||
            get_u32(header + 12U) != MAIL_HEADER_BYTES) {
            if (read_result < 0) {
                return -1;
            }
            truncate_tail = 1;
            break;
        }
        type = get_u32(header + 16U);
        flags = get_u32(header + 20U);
        id = get_u64(header + 24U);
        timestamp = (int64_t)get_u64(header + 32U);
        payload_size_u64 = get_u64(header + 40U);
        expected_hash = get_u64(header + 48U);
        if (payload_size_u64 > SIZE_MAX) {
            truncate_tail = 1;
            break;
        }
        payload_size = (size_t)payload_size_u64;
        if ((type == MAIL_RECORD_MESSAGE &&
             (id == 0U || payload_size == 0U ||
              payload_size > LH_MAIL_MAX_MESSAGE_BYTES)) ||
            (type == MAIL_RECORD_STATE && payload_size != 0U) ||
            (type == MAIL_RECORD_RULE &&
             (payload_size == 0U ||
              payload_size > LH_MAIL_MAX_RULE_PATTERN_BYTES)) ||
            (type != MAIL_RECORD_MESSAGE &&
             type != MAIL_RECORD_STATE &&
             type != MAIL_RECORD_RULE)) {
            truncate_tail = 1;
            break;
        }
        payload_offset = offset + (off_t)MAIL_HEADER_BYTES;
        if (payload_size_u64 >
            (uint64_t)(status.st_size - payload_offset)) {
            truncate_tail = 1;
            break;
        }
        if (payload_size != 0U) {
            payload = malloc(payload_size);
            if (payload == NULL) {
                return -1;
            }
            read_result = pread_all(store->fd, payload, payload_size,
                                    payload_offset);
            if (read_result != 0) {
                free(payload);
                if (read_result < 0) {
                    return -1;
                }
                truncate_tail = 1;
                break;
            }
        }
        if (lh_mail_content_hash(payload, payload_size) != expected_hash) {
            free(payload);
            truncate_tail = 1;
            break;
        }

        if (type == MAIL_RECORD_MESSAGE) {
            parsed_mail parsed;
            int parse_result =
                parse_message(payload, payload_size, &parsed);
            if (parse_result != 0) {
                free(payload);
                if (parse_result == -1) {
                    return -1;
                }
                truncate_tail = 1;
                break;
            }
            if (find_entry(store, id) != NULL ||
                entry_from_parsed(store, id, timestamp, payload_offset,
                                  payload_size, expected_hash, flags,
                                  &parsed) != 0) {
                parsed_mail_free(&parsed);
                free(payload);
                if (find_entry(store, id) != NULL) {
                    truncate_tail = 1;
                    break;
                }
                return -1;
            }
            parsed_mail_free(&parsed);
        } else if (type == MAIL_RECORD_STATE) {
            mail_entry *entry = find_entry(store, id);
            if (entry == NULL) {
                free(payload);
                truncate_tail = 1;
                break;
            }
            entry->deleted = (flags & MAIL_FLAG_DELETED) != 0U;
            entry->quarantined =
                (flags & MAIL_FLAG_QUARANTINED) != 0U;
            entry->spam = (flags & MAIL_FLAG_SPAM) != 0U;
        } else {
            char *pattern =
                copy_bytes(payload, payload_size);
            lh_mail_rule_kind kind =
                (flags & MAIL_FLAG_RULE_DENY) != 0U ?
                LH_MAIL_RULE_DENY : LH_MAIL_RULE_ALLOW;
            int remove = (flags & MAIL_FLAG_RULE_REMOVE) != 0U;
            if (pattern == NULL ||
                apply_rule_memory(store, kind, pattern, remove) != 0) {
                free(pattern);
                free(payload);
                return -1;
            }
            free(pattern);
        }
        free(payload);
        offset = payload_offset + (off_t)payload_size;
    }

    if (truncate_tail || offset != status.st_size) {
        if (ftruncate(store->fd, offset) != 0 || fsync(store->fd) != 0) {
            return -1;
        }
    }
    if (lseek(store->fd, 0, SEEK_END) < 0) {
        return -1;
    }
    return 0;
}

int lh_mail_open(lh_mail_store **out, const lh_mail_options *options)
{
    lh_mail_store *store;
    size_t root_size;
    int count;

    if (out == NULL || options == NULL || options->root == NULL) {
        errno = EINVAL;
        return -1;
    }
    *out = NULL;
    root_size = bounded_string_size(options->root,
                                    LH_MAIL_MAX_ROOT_BYTES);
    if (root_size > LH_MAIL_MAX_ROOT_BYTES) {
        errno = ENAMETOOLONG;
        return -1;
    }
    while (root_size > 1U &&
           options->root[root_size - 1U] == '/') {
        --root_size;
    }
    if (!valid_root(options->root, root_size)) {
        errno = EINVAL;
        return -1;
    }
    if (options->max_message_bytes > LH_MAIL_MAX_MESSAGE_BYTES ||
        options->spam_threshold < 0 ||
        options->spam_threshold > 1000) {
        errno = EINVAL;
        return -1;
    }
    store = calloc(1U, sizeof(*store));
    if (store == NULL) {
        return -1;
    }
    memcpy(store->root, options->root, root_size);
    store->root[root_size] = '\0';
    store->max_message_bytes =
        options->max_message_bytes == 0U ?
        LH_MAIL_DEFAULT_MESSAGE_BYTES : options->max_message_bytes;
    store->spam_threshold =
        options->spam_threshold == 0 ? 50 : options->spam_threshold;
    store->fd = -1;
    store->next_id = 1U;
    count = snprintf(store->log_path, sizeof(store->log_path),
                     "%s/mail.log", store->root);
    if (count < 0 || (size_t)count >= sizeof(store->log_path)) {
        free(store);
        errno = ENAMETOOLONG;
        return -1;
    }
    if (make_directories(store->root) != 0) {
        free(store);
        return -1;
    }
    store->fd = open(store->log_path, O_RDWR | O_CREAT, 0600);
    if (store->fd < 0) {
        free(store);
        return -1;
    }
    if (fchmod(store->fd, 0600) != 0 ||
        sync_directory(store->root) != 0 ||
        load_log(store) != 0) {
        int saved_errno = errno;
        lh_mail_close(store);
        errno = saved_errno;
        return -1;
    }
    *out = store;
    return 0;
}

void lh_mail_close(lh_mail_store *store)
{
    size_t i;

    if (store == NULL) {
        return;
    }
    if (store->fd >= 0) {
        (void)close(store->fd);
    }
    for (i = 0U; i < store->entry_count; ++i) {
        mail_entry_free(&store->entries[i]);
    }
    for (i = 0U; i < store->rule_count; ++i) {
        free(store->rules[i].pattern);
    }
    free(store->entries);
    free(store->rules);
    free(store);
}

lh_mail_receive_result lh_mail_receive(lh_mail_store *store,
                                       const void *raw,
                                       size_t raw_size,
                                       int64_t received_at,
                                       uint64_t *id_out)
{
    parsed_mail parsed;
    char explanation[MAIL_EXPLAIN_BYTES];
    int score;
    uint32_t flags = 0U;
    uint64_t id;
    uint64_t hash;
    off_t raw_offset;
    int parse_result;

    if (store == NULL || raw == NULL || raw_size == 0U) {
        errno = EINVAL;
        return LH_MAIL_RECEIVE_ERROR;
    }
    if (raw_size > store->max_message_bytes) {
        return LH_MAIL_RECEIVE_TOO_LARGE;
    }
    parse_result = parse_message(raw, raw_size, &parsed);
    if (parse_result == -2) {
        return LH_MAIL_RECEIVE_HEADER_LIMIT;
    }
    if (parse_result == -3) {
        return LH_MAIL_RECEIVE_MIME_LIMIT;
    }
    if (parse_result != 0) {
        return LH_MAIL_RECEIVE_ERROR;
    }
    score = classify_message(store, &parsed, explanation);
    if (score == INT_MIN) {
        parsed_mail_free(&parsed);
        return LH_MAIL_RECEIVE_ERROR;
    }
    if (score >= store->spam_threshold) {
        flags |= MAIL_FLAG_SPAM | MAIL_FLAG_QUARANTINED;
    }
    id = store->next_id;
    hash = lh_mail_content_hash(raw, raw_size);
    if (id == 0U ||
        append_record(store, MAIL_RECORD_MESSAGE, flags, id,
                      received_at, raw, raw_size, &raw_offset) != 0) {
        parsed_mail_free(&parsed);
        return LH_MAIL_RECEIVE_ERROR;
    }
    if (entry_from_parsed(store, id, received_at, raw_offset,
                          raw_size, hash, flags, &parsed) != 0) {
        parsed_mail_free(&parsed);
        return LH_MAIL_RECEIVE_ERROR;
    }
    parsed_mail_free(&parsed);
    if (id_out != NULL) {
        *id_out = id;
    }
    return LH_MAIL_RECEIVE_OK;
}

size_t lh_mail_list(const lh_mail_store *store,
                    int include_deleted,
                    lh_mail_summary *out,
                    size_t capacity)
{
    size_t total = 0U;
    size_t i;

    if (store == NULL || (capacity != 0U && out == NULL)) {
        errno = EINVAL;
        return 0U;
    }
    for (i = 0U; i < store->entry_count; ++i) {
        const mail_entry *entry = &store->entries[i];
        if (!include_deleted && entry->deleted) {
            continue;
        }
        if (total < capacity) {
            out[total].id = entry->id;
            out[total].thread_id = entry->thread_id;
            out[total].received_at = entry->received_at;
            out[total].from = entry->from;
            out[total].subject = entry->subject;
            out[total].deleted = entry->deleted;
            out[total].quarantined = entry->quarantined;
            out[total].spam = entry->spam;
            out[total].spam_score = entry->spam_score;
        }
        ++total;
    }
    return total;
}

static int read_entry_raw(lh_mail_store *store,
                          const mail_entry *entry,
                          unsigned char **raw_out)
{
    unsigned char *raw = malloc(entry->raw_size);
    int result;

    if (raw == NULL) {
        return -1;
    }
    result = pread_all(store->fd, raw, entry->raw_size,
                       entry->raw_offset);
    if (result != 0 ||
        lh_mail_content_hash(raw, entry->raw_size) != entry->raw_hash) {
        free(raw);
        errno = (result < 0) ? errno : EIO;
        return -1;
    }
    *raw_out = raw;
    return 0;
}

static char *take_or_empty(char **field)
{
    char *value = *field;

    if (value == NULL) {
        return copy_string("");
    }
    *field = NULL;
    return value;
}

int lh_mail_get(lh_mail_store *store, uint64_t id, lh_mail_message *out)
{
    const mail_entry *entry;
    parsed_mail parsed;
    unsigned char *raw;
    char *explanation;
    int parse_result;

    if (store == NULL || out == NULL || id == 0U) {
        errno = EINVAL;
        return -1;
    }
    memset(out, 0, sizeof(*out));
    entry = find_entry_const(store, id);
    if (entry == NULL) {
        return 0;
    }
    if (read_entry_raw(store, entry, &raw) != 0) {
        return -1;
    }
    parse_result = parse_message(raw, entry->raw_size, &parsed);
    if (parse_result != 0) {
        free(raw);
        errno = (parse_result == -1) ? errno : EIO;
        return -1;
    }
    explanation = copy_string(entry->spam_explanation);
    if (explanation == NULL) {
        parsed_mail_free(&parsed);
        free(raw);
        return -1;
    }
    out->id = entry->id;
    out->thread_id = entry->thread_id;
    out->received_at = entry->received_at;
    out->from = take_or_empty(&parsed.from);
    out->to = take_or_empty(&parsed.to);
    out->subject = take_or_empty(&parsed.subject);
    out->date = take_or_empty(&parsed.date);
    out->message_id = take_or_empty(&parsed.message_id);
    out->in_reply_to = take_or_empty(&parsed.in_reply_to);
    out->references = take_or_empty(&parsed.references);
    out->content_type = take_or_empty(&parsed.content_type);
    out->transfer_encoding =
        take_or_empty(&parsed.transfer_encoding);
    out->raw = raw;
    out->raw_size = entry->raw_size;
    out->plain_body = parsed.plain_body;
    parsed.plain_body = NULL;
    out->attachments = parsed.attachments;
    out->attachment_count = parsed.attachment_count;
    parsed.attachments = NULL;
    parsed.attachment_count = 0U;
    out->deleted = entry->deleted;
    out->quarantined = entry->quarantined;
    out->spam = entry->spam;
    out->spam_score = entry->spam_score;
    out->spam_explanation = explanation;
    if (out->from == NULL || out->to == NULL ||
        out->subject == NULL || out->date == NULL ||
        out->message_id == NULL || out->in_reply_to == NULL ||
        out->references == NULL || out->content_type == NULL ||
        out->transfer_encoding == NULL) {
        parsed_mail_free(&parsed);
        lh_mail_message_free(out);
        return -1;
    }
    parsed_mail_free(&parsed);
    return 1;
}

void lh_mail_message_free(lh_mail_message *message)
{
    size_t i;

    if (message == NULL) {
        return;
    }
    free(message->from);
    free(message->to);
    free(message->subject);
    free(message->date);
    free(message->message_id);
    free(message->in_reply_to);
    free(message->references);
    free(message->content_type);
    free(message->transfer_encoding);
    free(message->raw);
    free(message->plain_body);
    free(message->spam_explanation);
    for (i = 0U; i < message->attachment_count; ++i) {
        free(message->attachments[i].filename);
        free(message->attachments[i].content_type);
    }
    free(message->attachments);
    memset(message, 0, sizeof(*message));
}

static int persist_state(lh_mail_store *store,
                         mail_entry *entry,
                         uint32_t flags)
{
    if (append_record(store, MAIL_RECORD_STATE, flags, entry->id,
                      0, NULL, 0U, NULL) != 0) {
        return -1;
    }
    entry->deleted = (flags & MAIL_FLAG_DELETED) != 0U;
    entry->quarantined =
        (flags & MAIL_FLAG_QUARANTINED) != 0U;
    entry->spam = (flags & MAIL_FLAG_SPAM) != 0U;
    return 0;
}

int lh_mail_delete(lh_mail_store *store, uint64_t id)
{
    mail_entry *entry;
    uint32_t flags;

    if (store == NULL || id == 0U) {
        errno = EINVAL;
        return -1;
    }
    entry = find_entry(store, id);
    if (entry == NULL) {
        errno = ENOENT;
        return -1;
    }
    if (entry->deleted) {
        return 0;
    }
    flags = entry_flags(entry) | MAIL_FLAG_DELETED;
    return persist_state(store, entry, flags);
}

int lh_mail_set_quarantine(lh_mail_store *store, uint64_t id, int enabled)
{
    mail_entry *entry;
    uint32_t flags;

    if (store == NULL || id == 0U) {
        errno = EINVAL;
        return -1;
    }
    entry = find_entry(store, id);
    if (entry == NULL) {
        errno = ENOENT;
        return -1;
    }
    if (entry->quarantined == (enabled != 0)) {
        return 0;
    }
    flags = entry_flags(entry);
    if (enabled) {
        flags |= MAIL_FLAG_QUARANTINED;
    } else {
        flags &= ~MAIL_FLAG_QUARANTINED;
    }
    return persist_state(store, entry, flags);
}

int lh_mail_mark_spam(lh_mail_store *store, uint64_t id)
{
    mail_entry *entry;
    uint32_t flags;

    if (store == NULL || id == 0U) {
        errno = EINVAL;
        return -1;
    }
    entry = find_entry(store, id);
    if (entry == NULL) {
        errno = ENOENT;
        return -1;
    }
    flags = entry_flags(entry) | MAIL_FLAG_SPAM | MAIL_FLAG_QUARANTINED;
    if (flags == entry_flags(entry)) {
        return 0;
    }
    return persist_state(store, entry, flags);
}

int lh_mail_correct_spam(lh_mail_store *store, uint64_t id)
{
    mail_entry *entry;
    uint32_t flags;

    if (store == NULL || id == 0U) {
        errno = EINVAL;
        return -1;
    }
    entry = find_entry(store, id);
    if (entry == NULL) {
        errno = ENOENT;
        return -1;
    }
    flags = entry_flags(entry) &
            ~(MAIL_FLAG_SPAM | MAIL_FLAG_QUARANTINED);
    if (flags == entry_flags(entry)) {
        return 0;
    }
    return persist_state(store, entry, flags);
}

int lh_mail_set_sender_rule(lh_mail_store *store,
                            lh_mail_rule_kind kind,
                            const char *pattern)
{
    char *normalized;
    uint32_t flags;

    if (store == NULL ||
        (kind != LH_MAIL_RULE_ALLOW && kind != LH_MAIL_RULE_DENY) ||
        pattern == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (normalize_rule_pattern(pattern, &normalized) != 0) {
        return -1;
    }
    flags = (kind == LH_MAIL_RULE_DENY) ? MAIL_FLAG_RULE_DENY : 0U;
    if (append_record(store, MAIL_RECORD_RULE, flags, 0U, 0,
                      normalized, strlen(normalized), NULL) != 0) {
        free(normalized);
        return -1;
    }
    if (apply_rule_memory(store, kind, normalized, 0) != 0) {
        free(normalized);
        return -1;
    }
    free(normalized);
    return 0;
}

int lh_mail_remove_sender_rule(lh_mail_store *store, const char *pattern)
{
    char *normalized;

    if (store == NULL || pattern == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (normalize_rule_pattern(pattern, &normalized) != 0) {
        return -1;
    }
    if (append_record(store, MAIL_RECORD_RULE, MAIL_FLAG_RULE_REMOVE,
                      0U, 0, normalized, strlen(normalized), NULL) != 0) {
        free(normalized);
        return -1;
    }
    if (apply_rule_memory(store, LH_MAIL_RULE_ALLOW,
                          normalized, 1) != 0) {
        free(normalized);
        return -1;
    }
    free(normalized);
    return 0;
}

static size_t split_query(const char *query,
                          char terms[MAIL_MAX_QUERY_TERMS]
                                    [MAIL_MAX_TERM_BYTES])
{
    const char *cursor = query;
    size_t count = 0U;

    while (*cursor != '\0' && count < MAIL_MAX_QUERY_TERMS) {
        size_t size = 0U;

        while (*cursor != '\0' &&
               isspace((unsigned char)*cursor)) {
            ++cursor;
        }
        if (*cursor == '\0') {
            break;
        }
        while (*cursor != '\0' &&
               !isspace((unsigned char)*cursor)) {
            if (size + 1U < MAIL_MAX_TERM_BYTES) {
                terms[count][size++] =
                    (char)tolower((unsigned char)*cursor);
            }
            ++cursor;
        }
        if (size != 0U) {
            terms[count][size] = '\0';
            ++count;
        }
    }
    return count;
}

size_t lh_mail_search(lh_mail_store *store,
                      const char *query,
                      lh_mail_search_hit *out,
                      size_t capacity)
{
    char terms[MAIL_MAX_QUERY_TERMS][MAIL_MAX_TERM_BYTES];
    size_t query_size;
    size_t term_count;
    size_t total = 0U;
    size_t i;

    if (store == NULL || query == NULL ||
        (capacity != 0U && out == NULL)) {
        errno = EINVAL;
        return 0U;
    }
    query_size = bounded_string_size(query, MAIL_MAX_QUERY_BYTES);
    if (query_size == 0U || query_size > MAIL_MAX_QUERY_BYTES) {
        errno = EINVAL;
        return 0U;
    }
    term_count = split_query(query, terms);
    if (term_count == 0U) {
        errno = EINVAL;
        return 0U;
    }
    for (i = 0U; i < store->entry_count; ++i) {
        const mail_entry *entry = &store->entries[i];
        lh_mail_message message;
        size_t term;
        int matched = 1;
        int get_result;

        if (entry->deleted) {
            continue;
        }
        get_result = lh_mail_get(store, entry->id, &message);
        if (get_result != 1) {
            return total;
        }
        for (term = 0U; term < term_count; ++term) {
            if (!ascii_contains_ci(message.subject, terms[term]) &&
                !ascii_contains_ci(message.from, terms[term]) &&
                !ascii_contains_ci(message.plain_body, terms[term])) {
                matched = 0;
                break;
            }
        }
        lh_mail_message_free(&message);
        if (!matched) {
            continue;
        }
        if (total < capacity) {
            out[total].id = entry->id;
            out[total].thread_id = entry->thread_id;
            out[total].spam_score = entry->spam_score;
            out[total].from = entry->from;
            out[total].subject = entry->subject;
        }
        ++total;
    }
    return total;
}
