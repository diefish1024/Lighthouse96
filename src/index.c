#define _POSIX_C_SOURCE 200809L

#include "lh_index.h"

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

#define LH_INDEX_LOG_NAME "documents.log"
#define LH_INDEX_LOG_MAGIC "LHIDX001"
#define LH_INDEX_LOG_VERSION 1U
#define LH_INDEX_LOG_HEADER_BYTES 88U
#define LH_INDEX_LOG_OP_UPSERT 1U
#define LH_INDEX_LOG_OP_DELETE 2U
#define LH_INDEX_PATH_BYTES (LH_INDEX_MAX_ROOT_BYTES + 32U)
#define LH_INDEX_INITIAL_DOCUMENT_CAPACITY 16U
#define LH_INDEX_INITIAL_TERM_CAPACITY 64U
#define LH_INDEX_INITIAL_POSTING_CAPACITY 4U
#define LH_INDEX_INITIAL_ID_MAP_CAPACITY 32U
#define LH_INDEX_MAX_RECORD_BYTES \
    (LH_INDEX_LOG_HEADER_BYTES + LH_INDEX_MAX_URL_BYTES + \
     LH_INDEX_MAX_TITLE_BYTES + LH_INDEX_ABSOLUTE_MAX_BODY_BYTES)
#define LH_INDEX_TOKEN_DELIMITER '\x1f'
#define LH_INDEX_FRESHNESS_WINDOW_SECONDS INT64_C(2592000)

typedef struct {
    uint32_t document_slot;
    uint64_t revision;
    uint32_t url_frequency;
    uint32_t title_frequency;
    uint32_t body_frequency;
} lh_posting;

typedef struct {
    char *text;
    uint64_t hash;
    lh_posting *postings;
    size_t posting_count;
    size_t posting_capacity;
} lh_term;

typedef struct {
    lh_term **table;
    size_t table_capacity;
    lh_term **items;
    size_t count;
    size_t item_capacity;
    uint64_t posting_count;
} lh_term_store;

typedef struct {
    int alive;
    uint64_t id;
    uint64_t revision;
    uint32_t visibility_mask;
    lh_index_document_type type;
    int64_t timestamp;
    uint16_t link_score;
    uint16_t community_score;
    uint64_t content_hash;
    char *url;
    char *title;
    char *body;
    char *url_stream;
    char *title_stream;
    char *body_stream;
    uint32_t url_tokens;
    uint32_t title_tokens;
    uint32_t body_tokens;
} lh_stored_document;

struct lh_index {
    char root[LH_INDEX_MAX_ROOT_BYTES + 1U];
    char log_path[LH_INDEX_PATH_BYTES];
    int log_fd;
    int sync_writes;
    size_t max_body_bytes;
    size_t max_documents;
    size_t max_terms;
    lh_stored_document *documents;
    size_t document_slots;
    size_t document_capacity;
    uint32_t *id_map;
    size_t id_map_capacity;
    size_t live_documents;
    uint64_t live_url_tokens;
    uint64_t live_title_tokens;
    uint64_t live_body_tokens;
    uint64_t log_bytes;
    uint64_t recovered_tail_bytes;
    uint64_t next_revision;
    lh_term_store terms;
};

typedef struct {
    char text[LH_INDEX_MAX_TOKEN_BYTES + 1U];
    uint32_t url_frequency;
    uint32_t title_frequency;
    uint32_t body_frequency;
} lh_document_term;

typedef struct {
    lh_document_term *items;
    size_t count;
    size_t capacity;
    uint32_t *table;
    size_t table_capacity;
    uint32_t total_tokens;
} lh_document_terms;

typedef struct {
    char *data;
    size_t size;
    size_t capacity;
    uint32_t token_count;
} lh_token_stream;

typedef enum {
    LH_QUERY_EXACT = 1,
    LH_QUERY_PREFIX = 2,
    LH_QUERY_PHRASE = 3
} lh_query_clause_type;

typedef struct {
    lh_query_clause_type type;
    size_t token_count;
    char tokens[LH_INDEX_MAX_PHRASE_TERMS]
               [LH_INDEX_MAX_TOKEN_BYTES + 1U];
} lh_query_clause;

typedef struct {
    lh_query_clause clauses[LH_INDEX_MAX_QUERY_CLAUSES];
    size_t count;
    size_t phrase_count;
    size_t ordinary_count;
} lh_parsed_query;

typedef struct {
    double text_score;
    uint32_t ordinary_matches;
    unsigned char seen;
    unsigned char eligible;
} lh_candidate;

typedef struct {
    uint32_t document_slot;
    uint64_t content_hash;
    double score;
    size_t duplicate_count;
    lh_index_explanation explanation;
} lh_selected_hit;

typedef int (*lh_token_callback)(const char *token, size_t size, void *context);

typedef struct {
    lh_document_terms *terms;
    lh_token_stream *stream;
    unsigned int field;
} lh_document_token_context;

typedef struct {
    char (*tokens)[LH_INDEX_MAX_TOKEN_BYTES + 1U];
    size_t capacity;
    size_t count;
} lh_query_token_context;

static uint64_t fnv1a64_update(uint64_t value,
                               const unsigned char *data,
                               size_t size)
{
    size_t i;

    for (i = 0U; i < size; ++i) {
        value ^= (uint64_t)data[i];
        value *= UINT64_C(1099511628211);
    }
    return value;
}

static uint64_t fnv1a64(const void *data, size_t size)
{
    return fnv1a64_update(UINT64_C(14695981039346656037),
                          (const unsigned char *)data, size);
}

uint64_t lh_index_document_content_hash(const char *title, const char *body)
{
    if (body != NULL && body[0] != '\0') {
        return fnv1a64(body, strlen(body));
    }
    if (title != NULL) {
        return fnv1a64(title, strlen(title));
    }
    return fnv1a64("", 0U);
}

static size_t bounded_string_size(const char *text, size_t maximum)
{
    const char *end;

    if (text == NULL) {
        return maximum + 1U;
    }
    end = memchr(text, '\0', maximum + 1U);
    if (end == NULL) {
        return maximum + 1U;
    }
    return (size_t)(end - text);
}

static int valid_root(const char *root, size_t size)
{
    size_t component_start;
    size_t i;

    if (size == 0U || size > LH_INDEX_MAX_ROOT_BYTES) {
        return 0;
    }
    if (size == 1U && root[0] == '/') {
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
    struct stat st;

    if (mkdir(path, 0700) == 0) {
        return 0;
    }
    if (errno != EEXIST) {
        return -1;
    }
    if (stat(path, &st) != 0 || !S_ISDIR(st.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }
    return 0;
}

static int make_directories(const char *path)
{
    char partial[LH_INDEX_MAX_ROOT_BYTES + 1U];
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
    int fd = open(path, O_RDONLY | O_CLOEXEC);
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
    return ((uint64_t)get_u32(src) << 32) |
           (uint64_t)get_u32(src + 4U);
}

static int64_t get_i64(const unsigned char *src)
{
    uint64_t bits = get_u64(src);

    if (bits <= (uint64_t)INT64_MAX) {
        return (int64_t)bits;
    }
    return -1 - (int64_t)(UINT64_MAX - bits);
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

/*
 * Returns 1 for a complete read, 0 for EOF before size bytes, and -1 for a
 * system error.  Replay uses the file size too, but this remains short-read
 * safe if the underlying file changes unexpectedly.
 */
static int pread_complete(int fd, void *data, size_t size, off_t offset)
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
            return 0;
        }
        cursor += (size_t)count;
        size -= (size_t)count;
        offset += count;
    }
    return 1;
}

static char *duplicate_bytes(const char *text, size_t size)
{
    char *copy = malloc(size + 1U);

    if (copy == NULL) {
        return NULL;
    }
    if (size != 0U) {
        memcpy(copy, text, size);
    }
    copy[size] = '\0';
    return copy;
}

static int is_ascii_alphanumeric(unsigned char byte)
{
    return (byte >= (unsigned char)'0' && byte <= (unsigned char)'9') ||
           (byte >= (unsigned char)'A' && byte <= (unsigned char)'Z') ||
           (byte >= (unsigned char)'a' && byte <= (unsigned char)'z');
}

static unsigned char ascii_lower(unsigned char byte)
{
    if (byte >= (unsigned char)'A' && byte <= (unsigned char)'Z') {
        return (unsigned char)(byte + ((unsigned char)'a' -
                                      (unsigned char)'A'));
    }
    return byte;
}

static size_t decode_utf8(const unsigned char *input,
                          size_t available,
                          uint32_t *codepoint)
{
    uint32_t value;

    if (available == 0U) {
        return 0U;
    }
    if (input[0] < 0x80U) {
        *codepoint = input[0];
        return 1U;
    }
    if (input[0] >= 0xc2U && input[0] <= 0xdfU && available >= 2U &&
        (input[1] & 0xc0U) == 0x80U) {
        *codepoint = ((uint32_t)(input[0] & 0x1fU) << 6) |
                     (uint32_t)(input[1] & 0x3fU);
        return 2U;
    }
    if (input[0] >= 0xe0U && input[0] <= 0xefU && available >= 3U &&
        (input[1] & 0xc0U) == 0x80U &&
        (input[2] & 0xc0U) == 0x80U &&
        !(input[0] == 0xe0U && input[1] < 0xa0U) &&
        !(input[0] == 0xedU && input[1] >= 0xa0U)) {
        value = ((uint32_t)(input[0] & 0x0fU) << 12) |
                ((uint32_t)(input[1] & 0x3fU) << 6) |
                (uint32_t)(input[2] & 0x3fU);
        *codepoint = value;
        return 3U;
    }
    if (input[0] >= 0xf0U && input[0] <= 0xf4U && available >= 4U &&
        (input[1] & 0xc0U) == 0x80U &&
        (input[2] & 0xc0U) == 0x80U &&
        (input[3] & 0xc0U) == 0x80U &&
        !(input[0] == 0xf0U && input[1] < 0x90U) &&
        !(input[0] == 0xf4U && input[1] >= 0x90U)) {
        value = ((uint32_t)(input[0] & 0x07U) << 18) |
                ((uint32_t)(input[1] & 0x3fU) << 12) |
                ((uint32_t)(input[2] & 0x3fU) << 6) |
                (uint32_t)(input[3] & 0x3fU);
        *codepoint = value;
        return 4U;
    }
    return 0U;
}

static int is_cjk(uint32_t codepoint)
{
    return (codepoint >= UINT32_C(0x3400) &&
            codepoint <= UINT32_C(0x4dbf)) ||
           (codepoint >= UINT32_C(0x4e00) &&
            codepoint <= UINT32_C(0x9fff)) ||
           (codepoint >= UINT32_C(0xf900) &&
            codepoint <= UINT32_C(0xfaff));
}

static size_t encode_utf8(uint32_t codepoint,
                          char output[LH_INDEX_MAX_TOKEN_BYTES + 1U])
{
    if (codepoint <= UINT32_C(0x7f)) {
        output[0] = (char)codepoint;
        return 1U;
    }
    if (codepoint <= UINT32_C(0x7ff)) {
        output[0] = (char)(0xc0U | (codepoint >> 6));
        output[1] = (char)(0x80U | (codepoint & UINT32_C(0x3f)));
        return 2U;
    }
    if (codepoint <= UINT32_C(0xffff)) {
        output[0] = (char)(0xe0U | (codepoint >> 12));
        output[1] = (char)(0x80U | ((codepoint >> 6) &
                                   UINT32_C(0x3f)));
        output[2] = (char)(0x80U | (codepoint & UINT32_C(0x3f)));
        return 3U;
    }
    output[0] = (char)(0xf0U | (codepoint >> 18));
    output[1] = (char)(0x80U | ((codepoint >> 12) &
                               UINT32_C(0x3f)));
    output[2] = (char)(0x80U | ((codepoint >> 6) &
                               UINT32_C(0x3f)));
    output[3] = (char)(0x80U | (codepoint & UINT32_C(0x3f)));
    return 4U;
}

static int tokenize_cjk_run(const unsigned char *input,
                            size_t size,
                            lh_token_callback callback,
                            void *context)
{
    uint32_t previous;
    uint32_t current;
    size_t previous_size;
    size_t offset;
    size_t count = 1U;
    char token[LH_INDEX_MAX_TOKEN_BYTES + 1U];
    size_t token_size;

    previous_size = decode_utf8(input, size, &previous);
    if (previous_size == 0U || !is_cjk(previous)) {
        return -1;
    }
    offset = previous_size;
    while (offset < size) {
        size_t current_size = decode_utf8(input + offset,
                                          size - offset, &current);
        size_t first_size;
        size_t second_size;

        if (current_size == 0U || !is_cjk(current)) {
            return -1;
        }
        first_size = encode_utf8(previous, token);
        second_size = encode_utf8(current, token + first_size);
        token_size = first_size + second_size;
        token[token_size] = '\0';
        if (callback(token, token_size, context) != 0) {
            return -1;
        }
        previous = current;
        offset += current_size;
        count += 1U;
    }
    if (count == 1U) {
        token_size = encode_utf8(previous, token);
        token[token_size] = '\0';
        if (callback(token, token_size, context) != 0) {
            return -1;
        }
    }
    return 0;
}

static int tokenize_text(const char *text,
                         size_t size,
                         lh_token_callback callback,
                         void *context)
{
    size_t offset = 0U;

    while (offset < size) {
        unsigned char byte = (unsigned char)text[offset];

        if (is_ascii_alphanumeric(byte)) {
            char token[LH_INDEX_MAX_TOKEN_BYTES + 1U];
            size_t token_size = 0U;

            do {
                if (token_size < LH_INDEX_MAX_TOKEN_BYTES) {
                    token[token_size] = (char)ascii_lower(
                        (unsigned char)text[offset]);
                    token_size += 1U;
                }
                offset += 1U;
            } while (offset < size &&
                     is_ascii_alphanumeric((unsigned char)text[offset]));
            token[token_size] = '\0';
            if (callback(token, token_size, context) != 0) {
                return -1;
            }
        } else if (byte >= 0x80U) {
            uint32_t codepoint;
            size_t character_size = decode_utf8(
                (const unsigned char *)text + offset, size - offset,
                &codepoint);

            if (character_size != 0U && is_cjk(codepoint)) {
                size_t run_end = offset + character_size;

                while (run_end < size) {
                    uint32_t next_codepoint;
                    size_t next_size = decode_utf8(
                        (const unsigned char *)text + run_end,
                        size - run_end, &next_codepoint);
                    if (next_size == 0U || !is_cjk(next_codepoint)) {
                        break;
                    }
                    run_end += next_size;
                }
                if (tokenize_cjk_run(
                        (const unsigned char *)text + offset,
                        run_end - offset, callback, context) != 0) {
                    return -1;
                }
                offset = run_end;
            } else {
                offset += (character_size == 0U) ? 1U : character_size;
            }
        } else {
            offset += 1U;
        }
    }
    return 0;
}

static int stream_reserve(lh_token_stream *stream, size_t additional)
{
    size_t required;
    size_t capacity;
    char *replacement;

    if (additional > SIZE_MAX - stream->size - 1U) {
        return -1;
    }
    required = stream->size + additional + 1U;
    if (required <= stream->capacity) {
        return 0;
    }
    capacity = (stream->capacity == 0U) ? 64U : stream->capacity;
    while (capacity < required) {
        if (capacity > SIZE_MAX / 2U) {
            capacity = required;
            break;
        }
        capacity *= 2U;
    }
    replacement = realloc(stream->data, capacity);
    if (replacement == NULL) {
        return -1;
    }
    stream->data = replacement;
    stream->capacity = capacity;
    return 0;
}

static int stream_add(lh_token_stream *stream,
                      const char *token,
                      size_t size)
{
    if (stream->token_count >= LH_INDEX_MAX_TOKENS_PER_DOCUMENT ||
        stream_reserve(stream, size + 1U) != 0) {
        return -1;
    }
    stream->data[stream->size] = LH_INDEX_TOKEN_DELIMITER;
    stream->size += 1U;
    memcpy(stream->data + stream->size, token, size);
    stream->size += size;
    stream->data[stream->size] = '\0';
    stream->token_count += 1U;
    return 0;
}

static char *stream_finish(lh_token_stream *stream)
{
    char *result;

    if (stream_reserve(stream, 1U) != 0) {
        return NULL;
    }
    stream->data[stream->size] = LH_INDEX_TOKEN_DELIMITER;
    stream->size += 1U;
    stream->data[stream->size] = '\0';
    result = stream->data;
    stream->data = NULL;
    stream->size = 0U;
    stream->capacity = 0U;
    return result;
}

static void document_terms_free(lh_document_terms *terms)
{
    free(terms->items);
    free(terms->table);
    memset(terms, 0, sizeof(*terms));
}

static int document_terms_rehash(lh_document_terms *terms, size_t capacity)
{
    uint32_t *table = calloc(capacity, sizeof(*table));
    size_t i;

    if (table == NULL) {
        return -1;
    }
    for (i = 0U; i < terms->count; ++i) {
        uint64_t hash = fnv1a64(terms->items[i].text,
                                strlen(terms->items[i].text));
        size_t slot = (size_t)(hash & (uint64_t)(capacity - 1U));
        while (table[slot] != 0U) {
            slot = (slot + 1U) & (capacity - 1U);
        }
        table[slot] = (uint32_t)(i + 1U);
    }
    free(terms->table);
    terms->table = table;
    terms->table_capacity = capacity;
    return 0;
}

static int document_terms_reserve(lh_document_terms *terms)
{
    size_t capacity;
    lh_document_term *replacement;

    if (terms->count < terms->capacity) {
        return 0;
    }
    capacity = (terms->capacity == 0U) ? 16U : terms->capacity * 2U;
    if (capacity > LH_INDEX_MAX_UNIQUE_TERMS_PER_DOCUMENT) {
        capacity = LH_INDEX_MAX_UNIQUE_TERMS_PER_DOCUMENT;
    }
    if (capacity <= terms->count) {
        return -1;
    }
    replacement = realloc(terms->items,
                          capacity * sizeof(*terms->items));
    if (replacement == NULL) {
        return -1;
    }
    terms->items = replacement;
    terms->capacity = capacity;
    return 0;
}

static int document_token_callback(const char *token,
                                   size_t size,
                                   void *context)
{
    lh_document_token_context *state = context;
    lh_document_term *item = NULL;
    uint64_t hash = fnv1a64(token, size);
    size_t slot;

    if (state->terms->total_tokens >=
        LH_INDEX_MAX_TOKENS_PER_DOCUMENT) {
        return -1;
    }
    if (state->terms->table_capacity == 0U) {
        if (document_terms_rehash(state->terms, 32U) != 0) {
            return -1;
        }
    }
    slot = (size_t)(hash &
                    (uint64_t)(state->terms->table_capacity - 1U));
    while (state->terms->table[slot] != 0U) {
        size_t item_index = (size_t)state->terms->table[slot] - 1U;
        if (strcmp(state->terms->items[item_index].text, token) == 0) {
            item = &state->terms->items[item_index];
            break;
        }
        slot = (slot + 1U) & (state->terms->table_capacity - 1U);
    }
    if (item == NULL) {
        if (state->terms->count >=
                LH_INDEX_MAX_UNIQUE_TERMS_PER_DOCUMENT ||
            document_terms_reserve(state->terms) != 0) {
            return -1;
        }
        if ((state->terms->count + 1U) * 10U >=
            state->terms->table_capacity * 7U) {
            if (document_terms_rehash(
                    state->terms,
                    state->terms->table_capacity * 2U) != 0) {
                return -1;
            }
            slot = (size_t)(hash &
                (uint64_t)(state->terms->table_capacity - 1U));
            while (state->terms->table[slot] != 0U) {
                slot = (slot + 1U) &
                       (state->terms->table_capacity - 1U);
            }
        }
        item = &state->terms->items[state->terms->count];
        memset(item, 0, sizeof(*item));
        memcpy(item->text, token, size);
        item->text[size] = '\0';
        state->terms->count += 1U;
        state->terms->table[slot] =
            (uint32_t)state->terms->count;
    }
    if (state->field == 0U) {
        if (item->url_frequency != UINT32_MAX) {
            item->url_frequency += 1U;
        }
    } else if (state->field == 1U) {
        if (item->title_frequency != UINT32_MAX) {
            item->title_frequency += 1U;
        }
    } else if (item->body_frequency != UINT32_MAX) {
        item->body_frequency += 1U;
    }
    state->terms->total_tokens += 1U;
    if (stream_add(state->stream, token, size) != 0) {
        return -1;
    }
    return 0;
}

static int collect_document_field(lh_document_terms *terms,
                                  lh_token_stream *stream,
                                  unsigned int field,
                                  const char *text)
{
    lh_document_token_context context;

    context.terms = terms;
    context.stream = stream;
    context.field = field;
    return tokenize_text(text, strlen(text), document_token_callback,
                         &context);
}

static void stored_document_free(lh_stored_document *document)
{
    if (document == NULL) {
        return;
    }
    free(document->url);
    free(document->title);
    free(document->body);
    free(document->url_stream);
    free(document->title_stream);
    free(document->body_stream);
    memset(document, 0, sizeof(*document));
}

static void stored_document_clear_content(lh_stored_document *document)
{
    free(document->url);
    free(document->title);
    free(document->body);
    free(document->url_stream);
    free(document->title_stream);
    free(document->body_stream);
    document->url = NULL;
    document->title = NULL;
    document->body = NULL;
    document->url_stream = NULL;
    document->title_stream = NULL;
    document->body_stream = NULL;
}

static lh_index_status prepare_document(
    const lh_index *index,
    const lh_index_document *input,
    uint64_t revision,
    lh_stored_document *output,
    lh_document_terms *terms)
{
    size_t url_size;
    size_t title_size;
    size_t body_size;
    lh_token_stream url_stream = {0};
    lh_token_stream title_stream = {0};
    lh_token_stream body_stream = {0};

    memset(output, 0, sizeof(*output));
    memset(terms, 0, sizeof(*terms));
    if (input == NULL || input->id == 0U ||
        input->visibility_mask == 0U ||
        (input->type != LH_INDEX_DOCUMENT_WEB &&
         input->type != LH_INDEX_DOCUMENT_MAIL &&
         input->type != LH_INDEX_DOCUMENT_NEWS) ||
        input->link_score > 1000U ||
        input->community_score > 1000U) {
        return LH_INDEX_INVALID_ARGUMENT;
    }
    url_size = bounded_string_size(input->url, LH_INDEX_MAX_URL_BYTES);
    title_size = bounded_string_size(input->title,
                                     LH_INDEX_MAX_TITLE_BYTES);
    body_size = bounded_string_size(input->body, index->max_body_bytes);
    if (url_size > LH_INDEX_MAX_URL_BYTES ||
        title_size > LH_INDEX_MAX_TITLE_BYTES ||
        body_size > index->max_body_bytes) {
        return LH_INDEX_LIMIT_EXCEEDED;
    }
    output->url = duplicate_bytes(input->url, url_size);
    output->title = duplicate_bytes(input->title, title_size);
    output->body = duplicate_bytes(input->body, body_size);
    if (output->url == NULL || output->title == NULL ||
        output->body == NULL) {
        stored_document_free(output);
        return LH_INDEX_OUT_OF_MEMORY;
    }
    if (collect_document_field(terms, &url_stream, 0U,
                               output->url) != 0 ||
        collect_document_field(terms, &title_stream, 1U,
                               output->title) != 0 ||
        collect_document_field(terms, &body_stream, 2U,
                               output->body) != 0) {
        free(url_stream.data);
        free(title_stream.data);
        free(body_stream.data);
        document_terms_free(terms);
        stored_document_free(output);
        return LH_INDEX_LIMIT_EXCEEDED;
    }
    output->url_stream = stream_finish(&url_stream);
    output->title_stream = stream_finish(&title_stream);
    output->body_stream = stream_finish(&body_stream);
    if (output->url_stream == NULL || output->title_stream == NULL ||
        output->body_stream == NULL) {
        free(url_stream.data);
        free(title_stream.data);
        free(body_stream.data);
        document_terms_free(terms);
        stored_document_free(output);
        return LH_INDEX_OUT_OF_MEMORY;
    }
    output->alive = 1;
    output->id = input->id;
    output->revision = revision;
    output->visibility_mask = input->visibility_mask;
    output->type = input->type;
    output->timestamp = input->timestamp;
    output->link_score = input->link_score;
    output->community_score = input->community_score;
    output->content_hash = lh_index_document_content_hash(output->title,
                                                          output->body);
    output->url_tokens = url_stream.token_count;
    output->title_tokens = title_stream.token_count;
    output->body_tokens = body_stream.token_count;
    return LH_INDEX_OK;
}

static void term_store_free(lh_term_store *store)
{
    size_t i;

    for (i = 0U; i < store->count; ++i) {
        free(store->items[i]->text);
        free(store->items[i]->postings);
        free(store->items[i]);
    }
    free(store->items);
    free(store->table);
    memset(store, 0, sizeof(*store));
}

static int term_store_rehash(lh_term_store *store, size_t capacity)
{
    lh_term **table;
    size_t i;

    table = calloc(capacity, sizeof(*table));
    if (table == NULL) {
        return -1;
    }
    for (i = 0U; i < store->count; ++i) {
        lh_term *term = store->items[i];
        size_t slot = (size_t)(term->hash & (uint64_t)(capacity - 1U));

        while (table[slot] != NULL) {
            slot = (slot + 1U) & (capacity - 1U);
        }
        table[slot] = term;
    }
    free(store->table);
    store->table = table;
    store->table_capacity = capacity;
    return 0;
}

static lh_term *term_store_find(const lh_term_store *store,
                                const char *text,
                                uint64_t hash)
{
    size_t slot;
    size_t start;

    if (store->table_capacity == 0U) {
        return NULL;
    }
    slot = (size_t)(hash & (uint64_t)(store->table_capacity - 1U));
    start = slot;
    while (store->table[slot] != NULL) {
        if (store->table[slot]->hash == hash &&
            strcmp(store->table[slot]->text, text) == 0) {
            return store->table[slot];
        }
        slot = (slot + 1U) & (store->table_capacity - 1U);
        if (slot == start) {
            break;
        }
    }
    return NULL;
}

static lh_index_status term_store_get_or_add(lh_term_store *store,
                                             size_t max_terms,
                                             const char *text,
                                             lh_term **output)
{
    uint64_t hash = fnv1a64(text, strlen(text));
    lh_term *term = term_store_find(store, text, hash);

    if (term != NULL) {
        *output = term;
        return LH_INDEX_OK;
    }
    if (store->count >= max_terms) {
        return LH_INDEX_LIMIT_EXCEEDED;
    }
    if (store->table_capacity == 0U) {
        if (term_store_rehash(store,
                              LH_INDEX_INITIAL_TERM_CAPACITY) != 0) {
            return LH_INDEX_OUT_OF_MEMORY;
        }
    } else if ((store->count + 1U) * 10U >=
               store->table_capacity * 7U) {
        if (store->table_capacity > SIZE_MAX / 2U ||
            term_store_rehash(store, store->table_capacity * 2U) != 0) {
            return LH_INDEX_OUT_OF_MEMORY;
        }
    }
    if (store->count == store->item_capacity) {
        size_t capacity = (store->item_capacity == 0U) ?
            LH_INDEX_INITIAL_TERM_CAPACITY : store->item_capacity * 2U;
        lh_term **replacement = realloc(
            store->items, capacity * sizeof(*replacement));
        if (replacement == NULL) {
            return LH_INDEX_OUT_OF_MEMORY;
        }
        store->items = replacement;
        store->item_capacity = capacity;
    }
    term = calloc(1U, sizeof(*term));
    if (term == NULL) {
        return LH_INDEX_OUT_OF_MEMORY;
    }
    term->text = duplicate_bytes(text, strlen(text));
    if (term->text == NULL) {
        free(term);
        return LH_INDEX_OUT_OF_MEMORY;
    }
    term->hash = hash;
    store->items[store->count] = term;
    store->count += 1U;
    {
        size_t slot = (size_t)(hash &
                               (uint64_t)(store->table_capacity - 1U));
        while (store->table[slot] != NULL) {
            slot = (slot + 1U) & (store->table_capacity - 1U);
        }
        store->table[slot] = term;
    }
    *output = term;
    return LH_INDEX_OK;
}

static lh_index_status term_add_posting(lh_term *term,
                                        const lh_posting *posting)
{
    if (term->posting_count == term->posting_capacity) {
        size_t capacity = (term->posting_capacity == 0U) ?
            LH_INDEX_INITIAL_POSTING_CAPACITY :
            term->posting_capacity * 2U;
        lh_posting *replacement = realloc(
            term->postings, capacity * sizeof(*replacement));
        if (replacement == NULL) {
            return LH_INDEX_OUT_OF_MEMORY;
        }
        term->postings = replacement;
        term->posting_capacity = capacity;
    }
    term->postings[term->posting_count] = *posting;
    term->posting_count += 1U;
    return LH_INDEX_OK;
}

static lh_index_status index_document_terms(lh_index *index,
                                            uint32_t document_slot,
                                            uint64_t revision,
                                            const lh_document_terms *terms)
{
    size_t i;

    for (i = 0U; i < terms->count; ++i) {
        lh_term *term;
        lh_posting posting;
        lh_index_status status = term_store_get_or_add(
            &index->terms, index->max_terms, terms->items[i].text, &term);

        if (status != LH_INDEX_OK) {
            return status;
        }
        posting.document_slot = document_slot;
        posting.revision = revision;
        posting.url_frequency = terms->items[i].url_frequency;
        posting.title_frequency = terms->items[i].title_frequency;
        posting.body_frequency = terms->items[i].body_frequency;
        status = term_add_posting(term, &posting);
        if (status != LH_INDEX_OK) {
            return status;
        }
        index->terms.posting_count += 1U;
    }
    return LH_INDEX_OK;
}

static uint64_t mix_u64(uint64_t value)
{
    value ^= value >> 30;
    value *= UINT64_C(0xbf58476d1ce4e5b9);
    value ^= value >> 27;
    value *= UINT64_C(0x94d049bb133111eb);
    value ^= value >> 31;
    return value;
}

static int id_map_rebuild(lh_index *index, size_t capacity)
{
    uint32_t *map = calloc(capacity, sizeof(*map));
    size_t i;

    if (map == NULL) {
        return -1;
    }
    for (i = 0U; i < index->document_slots; ++i) {
        size_t slot = (size_t)(mix_u64(index->documents[i].id) &
                               (uint64_t)(capacity - 1U));
        while (map[slot] != 0U) {
            slot = (slot + 1U) & (capacity - 1U);
        }
        map[slot] = (uint32_t)(i + 1U);
    }
    free(index->id_map);
    index->id_map = map;
    index->id_map_capacity = capacity;
    return 0;
}

static int ensure_id_map_for_insert(lh_index *index)
{
    size_t capacity;

    if (index->id_map_capacity != 0U &&
        (index->document_slots + 1U) * 10U <
            index->id_map_capacity * 7U) {
        return 0;
    }
    capacity = (index->id_map_capacity == 0U) ?
        LH_INDEX_INITIAL_ID_MAP_CAPACITY : index->id_map_capacity * 2U;
    return id_map_rebuild(index, capacity);
}

static int find_document_slot(const lh_index *index,
                              uint64_t id,
                              size_t *slot_out)
{
    size_t slot;
    size_t start;

    if (id == 0U || index->id_map_capacity == 0U) {
        return 0;
    }
    slot = (size_t)(mix_u64(id) &
                    (uint64_t)(index->id_map_capacity - 1U));
    start = slot;
    while (index->id_map[slot] != 0U) {
        size_t document_slot = (size_t)index->id_map[slot] - 1U;
        if (index->documents[document_slot].id == id) {
            *slot_out = document_slot;
            return 1;
        }
        slot = (slot + 1U) & (index->id_map_capacity - 1U);
        if (slot == start) {
            break;
        }
    }
    return 0;
}

static void id_map_insert(lh_index *index, size_t document_slot)
{
    uint64_t id = index->documents[document_slot].id;
    size_t slot = (size_t)(mix_u64(id) &
                           (uint64_t)(index->id_map_capacity - 1U));

    while (index->id_map[slot] != 0U) {
        slot = (slot + 1U) & (index->id_map_capacity - 1U);
    }
    index->id_map[slot] = (uint32_t)(document_slot + 1U);
}

static int ensure_document_capacity(lh_index *index)
{
    size_t capacity;
    lh_stored_document *replacement;

    if (index->document_slots < index->document_capacity) {
        return 0;
    }
    capacity = (index->document_capacity == 0U) ?
        LH_INDEX_INITIAL_DOCUMENT_CAPACITY :
        index->document_capacity * 2U;
    if (capacity > index->max_documents) {
        capacity = index->max_documents;
    }
    if (capacity <= index->document_slots) {
        return -1;
    }
    replacement = realloc(index->documents,
                          capacity * sizeof(*replacement));
    if (replacement == NULL) {
        return -1;
    }
    memset(replacement + index->document_capacity, 0,
           (capacity - index->document_capacity) * sizeof(*replacement));
    index->documents = replacement;
    index->document_capacity = capacity;
    return 0;
}

static void remove_live_totals(lh_index *index,
                               const lh_stored_document *document)
{
    if (!document->alive) {
        return;
    }
    index->live_documents -= 1U;
    index->live_url_tokens -= document->url_tokens;
    index->live_title_tokens -= document->title_tokens;
    index->live_body_tokens -= document->body_tokens;
}

static void add_live_totals(lh_index *index,
                            const lh_stored_document *document)
{
    index->live_documents += 1U;
    index->live_url_tokens += document->url_tokens;
    index->live_title_tokens += document->title_tokens;
    index->live_body_tokens += document->body_tokens;
}

static void encode_record_header(
    unsigned char header[LH_INDEX_LOG_HEADER_BYTES],
    uint32_t operation,
    const lh_stored_document *document,
    uint32_t url_size,
    uint32_t title_size,
    uint32_t body_size)
{
    uint32_t record_size = LH_INDEX_LOG_HEADER_BYTES +
                           url_size + title_size + body_size;

    memset(header, 0, LH_INDEX_LOG_HEADER_BYTES);
    memcpy(header, LH_INDEX_LOG_MAGIC, 8U);
    put_u32(header + 8U, LH_INDEX_LOG_VERSION);
    put_u32(header + 12U, LH_INDEX_LOG_HEADER_BYTES);
    put_u32(header + 16U, record_size);
    put_u32(header + 20U, operation);
    put_u64(header + 24U, document->id);
    put_u64(header + 32U, (uint64_t)document->timestamp);
    put_u32(header + 40U, document->visibility_mask);
    put_u32(header + 44U, (uint32_t)document->type);
    put_u32(header + 48U, document->link_score);
    put_u32(header + 52U, document->community_score);
    put_u32(header + 56U, url_size);
    put_u32(header + 60U, title_size);
    put_u32(header + 64U, body_size);
    put_u64(header + 72U, document->content_hash);
}

static uint64_t record_checksum(const unsigned char *header,
                                const char *url,
                                size_t url_size,
                                const char *title,
                                size_t title_size,
                                const char *body,
                                size_t body_size)
{
    uint64_t checksum = fnv1a64(header, 80U);

    checksum = fnv1a64_update(checksum, (const unsigned char *)url,
                              url_size);
    checksum = fnv1a64_update(checksum, (const unsigned char *)title,
                              title_size);
    checksum = fnv1a64_update(checksum, (const unsigned char *)body,
                              body_size);
    return checksum;
}

static lh_index_status append_record(lh_index *index,
                                     uint32_t operation,
                                     const lh_stored_document *document)
{
    unsigned char header[LH_INDEX_LOG_HEADER_BYTES];
    size_t url_size = (operation == LH_INDEX_LOG_OP_UPSERT) ?
        strlen(document->url) : 0U;
    size_t title_size = (operation == LH_INDEX_LOG_OP_UPSERT) ?
        strlen(document->title) : 0U;
    size_t body_size = (operation == LH_INDEX_LOG_OP_UPSERT) ?
        strlen(document->body) : 0U;
    uint64_t checksum;
    uint64_t record_size;
    off_t original_end;
    int failed = 0;

    encode_record_header(header, operation, document,
                         (uint32_t)url_size, (uint32_t)title_size,
                         (uint32_t)body_size);
    checksum = record_checksum(header, document->url, url_size,
                               document->title, title_size,
                               document->body, body_size);
    put_u64(header + 80U, checksum);
    original_end = lseek(index->log_fd, 0, SEEK_END);
    if (original_end < 0) {
        return LH_INDEX_IO_ERROR;
    }
    if (write_all(index->log_fd, header, sizeof(header)) != 0 ||
        write_all(index->log_fd, document->url, url_size) != 0 ||
        write_all(index->log_fd, document->title, title_size) != 0 ||
        write_all(index->log_fd, document->body, body_size) != 0 ||
        (index->sync_writes && fsync(index->log_fd) != 0)) {
        failed = 1;
    }
    if (failed) {
        int saved_errno = errno;
        int rollback_result = ftruncate(index->log_fd, original_end);
        if (index->sync_writes && rollback_result == 0) {
            rollback_result = fsync(index->log_fd);
        }
        if (rollback_result == 0) {
            errno = saved_errno;
        }
        return LH_INDEX_IO_ERROR;
    }
    record_size = (uint64_t)LH_INDEX_LOG_HEADER_BYTES +
                  (uint64_t)url_size + (uint64_t)title_size +
                  (uint64_t)body_size;
    index->log_bytes += record_size;
    return LH_INDEX_OK;
}

static lh_index_status replay_upsert(lh_index *index,
                                     const lh_index_document *document,
                                     uint64_t expected_content_hash)
{
    size_t slot;
    int exists = find_document_slot(index, document->id, &slot);
    uint64_t revision;
    lh_stored_document prepared;
    lh_document_terms terms;
    lh_index_status status;

    if (index->next_revision == UINT64_MAX) {
        return LH_INDEX_LIMIT_EXCEEDED;
    }
    index->next_revision += 1U;
    revision = index->next_revision;
    status = prepare_document(index, document, revision, &prepared, &terms);
    document_terms_free(&terms);
    if (status != LH_INDEX_OK) {
        return status;
    }
    if (prepared.content_hash != expected_content_hash) {
        stored_document_free(&prepared);
        return LH_INDEX_CORRUPT;
    }
    if (exists) {
        remove_live_totals(index, &index->documents[slot]);
        stored_document_free(&index->documents[slot]);
        index->documents[slot] = prepared;
    } else {
        if (index->document_slots >= index->max_documents) {
            stored_document_free(&prepared);
            return LH_INDEX_LIMIT_EXCEEDED;
        }
        if (ensure_document_capacity(index) != 0 ||
            ensure_id_map_for_insert(index) != 0) {
            stored_document_free(&prepared);
            return LH_INDEX_OUT_OF_MEMORY;
        }
        slot = index->document_slots;
        index->documents[slot] = prepared;
        index->document_slots += 1U;
        id_map_insert(index, slot);
    }
    add_live_totals(index, &index->documents[slot]);
    return LH_INDEX_OK;
}

static lh_index_status replay_delete(lh_index *index, uint64_t id)
{
    size_t slot;

    if (!find_document_slot(index, id, &slot) ||
        !index->documents[slot].alive ||
        index->next_revision == UINT64_MAX) {
        return LH_INDEX_CORRUPT;
    }
    index->next_revision += 1U;
    remove_live_totals(index, &index->documents[slot]);
    stored_document_clear_content(&index->documents[slot]);
    index->documents[slot].alive = 0;
    index->documents[slot].revision = index->next_revision;
    return LH_INDEX_OK;
}

static int valid_type_value(uint32_t type)
{
    return type == (uint32_t)LH_INDEX_DOCUMENT_WEB ||
           type == (uint32_t)LH_INDEX_DOCUMENT_MAIL ||
           type == (uint32_t)LH_INDEX_DOCUMENT_NEWS;
}

static lh_index_status replay_log(lh_index *index)
{
    struct stat st;
    off_t offset = 0;
    off_t good_offset = 0;
    int tail_corrupt = 0;

    if (fstat(index->log_fd, &st) != 0 || st.st_size < 0) {
        return LH_INDEX_IO_ERROR;
    }
    while (offset < st.st_size) {
        unsigned char header[LH_INDEX_LOG_HEADER_BYTES];
        uint32_t record_size;
        uint32_t operation;
        uint32_t url_size;
        uint32_t title_size;
        uint32_t body_size;
        uint64_t document_id;
        uint64_t expected_hash;
        uint64_t expected_checksum;
        char *payload = NULL;
        lh_index_status status;
        int read_status;

        if ((uint64_t)(st.st_size - offset) <
            (uint64_t)LH_INDEX_LOG_HEADER_BYTES) {
            tail_corrupt = 1;
            break;
        }
        read_status = pread_complete(index->log_fd, header, sizeof(header),
                                     offset);
        if (read_status < 0) {
            return LH_INDEX_IO_ERROR;
        }
        if (read_status == 0 ||
            memcmp(header, LH_INDEX_LOG_MAGIC, 8U) != 0 ||
            get_u32(header + 8U) != LH_INDEX_LOG_VERSION ||
            get_u32(header + 12U) != LH_INDEX_LOG_HEADER_BYTES) {
            tail_corrupt = 1;
            break;
        }
        record_size = get_u32(header + 16U);
        operation = get_u32(header + 20U);
        document_id = get_u64(header + 24U);
        url_size = get_u32(header + 56U);
        title_size = get_u32(header + 60U);
        body_size = get_u32(header + 64U);
        expected_hash = get_u64(header + 72U);
        expected_checksum = get_u64(header + 80U);
        if (record_size < LH_INDEX_LOG_HEADER_BYTES ||
            record_size > LH_INDEX_MAX_RECORD_BYTES ||
            (uint64_t)record_size >
                (uint64_t)(st.st_size - offset) ||
            document_id == 0U ||
            (operation != LH_INDEX_LOG_OP_UPSERT &&
             operation != LH_INDEX_LOG_OP_DELETE) ||
            (uint64_t)url_size + (uint64_t)title_size +
                (uint64_t)body_size !=
                (uint64_t)record_size -
                (uint64_t)LH_INDEX_LOG_HEADER_BYTES ||
            url_size > LH_INDEX_MAX_URL_BYTES ||
            title_size > LH_INDEX_MAX_TITLE_BYTES ||
            body_size > LH_INDEX_ABSOLUTE_MAX_BODY_BYTES ||
            (operation == LH_INDEX_LOG_OP_DELETE &&
             (url_size != 0U || title_size != 0U || body_size != 0U))) {
            tail_corrupt = 1;
            break;
        }
        if (body_size > index->max_body_bytes) {
            return LH_INDEX_LIMIT_EXCEEDED;
        }
        if (record_size > LH_INDEX_LOG_HEADER_BYTES) {
            payload = malloc((size_t)record_size -
                             LH_INDEX_LOG_HEADER_BYTES + 3U);
            if (payload == NULL) {
                return LH_INDEX_OUT_OF_MEMORY;
            }
            read_status = pread_complete(
                index->log_fd, payload,
                (size_t)record_size - LH_INDEX_LOG_HEADER_BYTES,
                offset + (off_t)LH_INDEX_LOG_HEADER_BYTES);
            if (read_status < 0) {
                free(payload);
                return LH_INDEX_IO_ERROR;
            }
            if (read_status == 0) {
                free(payload);
                tail_corrupt = 1;
                break;
            }
        }
        if (record_checksum(
                header,
                (payload == NULL) ? "" : payload, url_size,
                (payload == NULL) ? "" : payload + url_size, title_size,
                (payload == NULL) ? "" :
                    payload + url_size + title_size, body_size) !=
            expected_checksum) {
            free(payload);
            tail_corrupt = 1;
            break;
        }
        if (operation == LH_INDEX_LOG_OP_UPSERT) {
            lh_index_document document;

            if (get_u32(header + 40U) == 0U ||
                !valid_type_value(get_u32(header + 44U)) ||
                get_u32(header + 48U) > 1000U ||
                get_u32(header + 52U) > 1000U) {
                free(payload);
                tail_corrupt = 1;
                break;
            }
            /* Bounded temporary strings also detect embedded NUL bytes. */
            {
                char *url = duplicate_bytes(payload, url_size);
                char *title = duplicate_bytes(payload + url_size,
                                              title_size);
                char *body = duplicate_bytes(
                    payload + url_size + title_size, body_size);
                if (url == NULL || title == NULL || body == NULL) {
                    free(url);
                    free(title);
                    free(body);
                    free(payload);
                    return LH_INDEX_OUT_OF_MEMORY;
                }
                if (strlen(url) != url_size ||
                    strlen(title) != title_size ||
                    strlen(body) != body_size) {
                    free(url);
                    free(title);
                    free(body);
                    free(payload);
                    tail_corrupt = 1;
                    break;
                }
                document.id = document_id;
                document.visibility_mask = get_u32(header + 40U);
                document.type = (lh_index_document_type)
                    get_u32(header + 44U);
                document.url = url;
                document.title = title;
                document.body = body;
                document.timestamp = get_i64(header + 32U);
                document.link_score = (uint16_t)get_u32(header + 48U);
                document.community_score =
                    (uint16_t)get_u32(header + 52U);
                status = replay_upsert(index, &document, expected_hash);
                free(url);
                free(title);
                free(body);
            }
        } else {
            status = replay_delete(index, document_id);
        }
        free(payload);
        if (status == LH_INDEX_CORRUPT ||
            status == LH_INDEX_INVALID_ARGUMENT) {
            tail_corrupt = 1;
            break;
        }
        if (status != LH_INDEX_OK) {
            return status;
        }
        offset += (off_t)record_size;
        good_offset = offset;
    }
    if (tail_corrupt) {
        uint64_t removed = (uint64_t)(st.st_size - good_offset);
        if (ftruncate(index->log_fd, good_offset) != 0 ||
            fsync(index->log_fd) != 0) {
            return LH_INDEX_IO_ERROR;
        }
        index->recovered_tail_bytes = removed;
    }
    index->log_bytes = (uint64_t)good_offset;
    return LH_INDEX_OK;
}

static lh_index_status build_live_terms(lh_index *index)
{
    size_t slot;

    for (slot = 0U; slot < index->document_slots; ++slot) {
        lh_stored_document *document = &index->documents[slot];
        lh_document_terms terms;
        lh_token_stream stream = {0};
        lh_document_token_context context;
        lh_index_status status;

        if (!document->alive) {
            continue;
        }
        memset(&terms, 0, sizeof(terms));
        context.terms = &terms;
        context.stream = &stream;
        context.field = 0U;
        if (tokenize_text(document->url, strlen(document->url),
                          document_token_callback, &context) != 0) {
            free(stream.data);
            document_terms_free(&terms);
            return LH_INDEX_LIMIT_EXCEEDED;
        }
        stream.size = 0U;
        stream.token_count = 0U;
        context.field = 1U;
        if (tokenize_text(document->title, strlen(document->title),
                          document_token_callback, &context) != 0) {
            free(stream.data);
            document_terms_free(&terms);
            return LH_INDEX_LIMIT_EXCEEDED;
        }
        stream.size = 0U;
        stream.token_count = 0U;
        context.field = 2U;
        if (tokenize_text(document->body, strlen(document->body),
                          document_token_callback, &context) != 0) {
            free(stream.data);
            document_terms_free(&terms);
            return LH_INDEX_LIMIT_EXCEEDED;
        }
        free(stream.data);
        status = index_document_terms(index, (uint32_t)slot,
                                      document->revision, &terms);
        document_terms_free(&terms);
        if (status != LH_INDEX_OK) {
            return status;
        }
        free(document->body);
        document->body = NULL;
    }
    return LH_INDEX_OK;
}

static lh_index_status lock_log(int fd)
{
    struct flock lock;

    memset(&lock, 0, sizeof(lock));
    lock.l_type = F_WRLCK;
    lock.l_whence = SEEK_SET;
    lock.l_start = 0;
    lock.l_len = 0;
    if (fcntl(fd, F_SETLK, &lock) != 0) {
        return LH_INDEX_IO_ERROR;
    }
    return LH_INDEX_OK;
}

lh_index_status lh_index_open(lh_index **out,
                              const lh_index_options *options)
{
    lh_index *index;
    size_t root_size;
    int count;
    lh_index_status status;

    if (out == NULL || options == NULL || options->root == NULL) {
        return LH_INDEX_INVALID_ARGUMENT;
    }
    *out = NULL;
    root_size = bounded_string_size(options->root,
                                    LH_INDEX_MAX_ROOT_BYTES);
    if (root_size > LH_INDEX_MAX_ROOT_BYTES ||
        !valid_root(options->root, root_size) ||
        (options->flags & ~LH_INDEX_OPEN_NO_FSYNC) != 0U) {
        return LH_INDEX_INVALID_ARGUMENT;
    }
    index = calloc(1U, sizeof(*index));
    if (index == NULL) {
        return LH_INDEX_OUT_OF_MEMORY;
    }
    index->log_fd = -1;
    index->max_body_bytes = (options->max_body_bytes == 0U) ?
        LH_INDEX_DEFAULT_MAX_BODY_BYTES : options->max_body_bytes;
    index->max_documents = (options->max_documents == 0U) ?
        LH_INDEX_DEFAULT_MAX_DOCUMENTS : options->max_documents;
    index->max_terms = (options->max_terms == 0U) ?
        LH_INDEX_DEFAULT_MAX_TERMS : options->max_terms;
    index->sync_writes =
        (options->flags & LH_INDEX_OPEN_NO_FSYNC) == 0U;
    if (index->max_body_bytes > LH_INDEX_ABSOLUTE_MAX_BODY_BYTES ||
        index->max_documents == 0U ||
        index->max_documents > LH_INDEX_ABSOLUTE_MAX_DOCUMENTS ||
        index->max_terms == 0U ||
        index->max_terms > LH_INDEX_ABSOLUTE_MAX_TERMS ||
        index->max_documents > (size_t)UINT32_MAX - 1U) {
        free(index);
        return LH_INDEX_INVALID_ARGUMENT;
    }
    memcpy(index->root, options->root, root_size + 1U);
    count = snprintf(index->log_path, sizeof(index->log_path),
                     "%s/%s", index->root, LH_INDEX_LOG_NAME);
    if (count < 0 || (size_t)count >= sizeof(index->log_path)) {
        free(index);
        return LH_INDEX_INVALID_ARGUMENT;
    }
    if (make_directories(index->root) != 0) {
        free(index);
        return LH_INDEX_IO_ERROR;
    }
    index->log_fd = open(index->log_path,
                         O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (index->log_fd < 0) {
        free(index);
        return LH_INDEX_IO_ERROR;
    }
    status = lock_log(index->log_fd);
    if (status == LH_INDEX_OK && index->sync_writes &&
        sync_directory(index->root) != 0) {
        status = LH_INDEX_IO_ERROR;
    }
    if (status == LH_INDEX_OK) {
        status = replay_log(index);
    }
    if (status == LH_INDEX_OK) {
        status = build_live_terms(index);
    }
    if (status != LH_INDEX_OK) {
        lh_index_close(index);
        return status;
    }
    *out = index;
    return LH_INDEX_OK;
}

void lh_index_close(lh_index *index)
{
    size_t i;

    if (index == NULL) {
        return;
    }
    for (i = 0U; i < index->document_slots; ++i) {
        stored_document_free(&index->documents[i]);
    }
    free(index->documents);
    free(index->id_map);
    term_store_free(&index->terms);
    if (index->log_fd >= 0) {
        (void)close(index->log_fd);
    }
    free(index);
}

lh_index_status lh_index_upsert(lh_index *index,
                                const lh_index_document *document)
{
    size_t slot = 0U;
    int exists;
    uint64_t revision;
    lh_stored_document prepared;
    lh_document_terms terms;
    lh_index_status status;

    if (index == NULL || document == NULL) {
        return LH_INDEX_INVALID_ARGUMENT;
    }
    exists = find_document_slot(index, document->id, &slot);
    if (!exists && index->document_slots >= index->max_documents) {
        return LH_INDEX_LIMIT_EXCEEDED;
    }
    status = prepare_document(index, document, 0U, &prepared, &terms);
    if (status != LH_INDEX_OK) {
        return status;
    }
    if (index->next_revision == UINT64_MAX) {
        document_terms_free(&terms);
        stored_document_free(&prepared);
        return LH_INDEX_LIMIT_EXCEEDED;
    }
    index->next_revision += 1U;
    revision = index->next_revision;
    prepared.revision = revision;
    if (!exists) {
        if (ensure_document_capacity(index) != 0 ||
            ensure_id_map_for_insert(index) != 0) {
            document_terms_free(&terms);
            stored_document_free(&prepared);
            return LH_INDEX_OUT_OF_MEMORY;
        }
        slot = index->document_slots;
    }
    status = index_document_terms(index, (uint32_t)slot, revision, &terms);
    document_terms_free(&terms);
    if (status != LH_INDEX_OK) {
        stored_document_free(&prepared);
        return status;
    }
    status = append_record(index, LH_INDEX_LOG_OP_UPSERT, &prepared);
    if (status != LH_INDEX_OK) {
        stored_document_free(&prepared);
        return status;
    }
    if (exists) {
        remove_live_totals(index, &index->documents[slot]);
        stored_document_free(&index->documents[slot]);
        index->documents[slot] = prepared;
    } else {
        index->documents[slot] = prepared;
        index->document_slots += 1U;
        id_map_insert(index, slot);
    }
    add_live_totals(index, &index->documents[slot]);
    free(index->documents[slot].body);
    index->documents[slot].body = NULL;
    return LH_INDEX_OK;
}

lh_index_status lh_index_delete(lh_index *index, uint64_t document_id)
{
    size_t slot;
    lh_stored_document tombstone;
    lh_index_status status;

    if (index == NULL || document_id == 0U) {
        return LH_INDEX_INVALID_ARGUMENT;
    }
    if (!find_document_slot(index, document_id, &slot) ||
        !index->documents[slot].alive) {
        return LH_INDEX_NOT_FOUND;
    }
    if (index->next_revision == UINT64_MAX) {
        return LH_INDEX_LIMIT_EXCEEDED;
    }
    memset(&tombstone, 0, sizeof(tombstone));
    tombstone.id = document_id;
    tombstone.url = "";
    tombstone.title = "";
    tombstone.body = "";
    status = append_record(index, LH_INDEX_LOG_OP_DELETE, &tombstone);
    if (status != LH_INDEX_OK) {
        return status;
    }
    index->next_revision += 1U;
    remove_live_totals(index, &index->documents[slot]);
    stored_document_clear_content(&index->documents[slot]);
    index->documents[slot].alive = 0;
    index->documents[slot].revision = index->next_revision;
    return LH_INDEX_OK;
}

static int query_token_callback(const char *token,
                                size_t size,
                                void *context)
{
    lh_query_token_context *tokens = context;

    if (tokens->count >= tokens->capacity) {
        return -1;
    }
    memcpy(tokens->tokens[tokens->count], token, size);
    tokens->tokens[tokens->count][size] = '\0';
    tokens->count += 1U;
    return 0;
}

static lh_index_status add_exact_segment(lh_parsed_query *query,
                                         const char *text,
                                         size_t size)
{
    char tokens[LH_INDEX_MAX_QUERY_CLAUSES]
               [LH_INDEX_MAX_TOKEN_BYTES + 1U];
    lh_query_token_context context;
    size_t i;

    context.tokens = tokens;
    context.capacity = LH_INDEX_MAX_QUERY_CLAUSES;
    context.count = 0U;
    if (tokenize_text(text, size, query_token_callback, &context) != 0) {
        return LH_INDEX_LIMIT_EXCEEDED;
    }
    for (i = 0U; i < context.count; ++i) {
        lh_query_clause *clause;
        if (query->count >= LH_INDEX_MAX_QUERY_CLAUSES) {
            return LH_INDEX_LIMIT_EXCEEDED;
        }
        clause = &query->clauses[query->count];
        memset(clause, 0, sizeof(*clause));
        clause->type = LH_QUERY_EXACT;
        clause->token_count = 1U;
        strcpy(clause->tokens[0], tokens[i]);
        query->count += 1U;
        query->ordinary_count += 1U;
    }
    return LH_INDEX_OK;
}

static lh_index_status add_prefix_segment(lh_parsed_query *query,
                                          const char *text,
                                          size_t size)
{
    char tokens[2][LH_INDEX_MAX_TOKEN_BYTES + 1U];
    lh_query_token_context context;
    lh_query_clause *clause;

    context.tokens = tokens;
    context.capacity = 2U;
    context.count = 0U;
    if (tokenize_text(text, size, query_token_callback, &context) != 0 ||
        context.count != 1U || query->count >=
            LH_INDEX_MAX_QUERY_CLAUSES) {
        return LH_INDEX_INVALID_ARGUMENT;
    }
    clause = &query->clauses[query->count];
    memset(clause, 0, sizeof(*clause));
    clause->type = LH_QUERY_PREFIX;
    clause->token_count = 1U;
    strcpy(clause->tokens[0], tokens[0]);
    query->count += 1U;
    query->ordinary_count += 1U;
    return LH_INDEX_OK;
}

static lh_index_status add_phrase_segment(lh_parsed_query *query,
                                          const char *text,
                                          size_t size)
{
    lh_query_clause *clause;
    lh_query_token_context context;

    if (query->count >= LH_INDEX_MAX_QUERY_CLAUSES) {
        return LH_INDEX_LIMIT_EXCEEDED;
    }
    clause = &query->clauses[query->count];
    memset(clause, 0, sizeof(*clause));
    context.tokens = clause->tokens;
    context.capacity = LH_INDEX_MAX_PHRASE_TERMS;
    context.count = 0U;
    if (tokenize_text(text, size, query_token_callback, &context) != 0) {
        return LH_INDEX_LIMIT_EXCEEDED;
    }
    if (context.count == 0U) {
        return LH_INDEX_INVALID_ARGUMENT;
    }
    clause->type = LH_QUERY_PHRASE;
    clause->token_count = context.count;
    query->count += 1U;
    query->phrase_count += 1U;
    return LH_INDEX_OK;
}

static int ascii_query_space(unsigned char byte)
{
    return byte == (unsigned char)' ' || byte == (unsigned char)'\t' ||
           byte == (unsigned char)'\r' || byte == (unsigned char)'\n' ||
           byte == (unsigned char)'\f' || byte == (unsigned char)'\v';
}

static lh_index_status parse_query(const char *text,
                                   lh_parsed_query *query)
{
    size_t size = bounded_string_size(text, LH_INDEX_MAX_QUERY_BYTES);
    size_t offset = 0U;

    memset(query, 0, sizeof(*query));
    if (size == 0U || size > LH_INDEX_MAX_QUERY_BYTES) {
        return (size == 0U) ? LH_INDEX_INVALID_ARGUMENT :
            LH_INDEX_LIMIT_EXCEEDED;
    }
    while (offset < size) {
        size_t start;
        size_t end;
        lh_index_status status;

        while (offset < size &&
               ascii_query_space((unsigned char)text[offset])) {
            offset += 1U;
        }
        if (offset == size) {
            break;
        }
        if (text[offset] == '"') {
            start = offset + 1U;
            end = start;
            while (end < size && text[end] != '"') {
                end += 1U;
            }
            if (end == size) {
                return LH_INDEX_INVALID_ARGUMENT;
            }
            status = add_phrase_segment(query, text + start, end - start);
            if (status != LH_INDEX_OK) {
                return status;
            }
            offset = end + 1U;
        } else {
            int prefix = 0;
            start = offset;
            while (offset < size &&
                   !ascii_query_space((unsigned char)text[offset]) &&
                   text[offset] != '"') {
                offset += 1U;
            }
            end = offset;
            if (end > start && text[end - 1U] == '*') {
                prefix = 1;
                end -= 1U;
            }
            if (memchr(text + start, '*', end - start) != NULL ||
                end == start) {
                return LH_INDEX_INVALID_ARGUMENT;
            }
            status = prefix ?
                add_prefix_segment(query, text + start, end - start) :
                add_exact_segment(query, text + start, end - start);
            if (status != LH_INDEX_OK) {
                return status;
            }
        }
    }
    return (query->count == 0U) ? LH_INDEX_INVALID_ARGUMENT : LH_INDEX_OK;
}

static uint32_t type_to_mask(lh_index_document_type type)
{
    if (type == LH_INDEX_DOCUMENT_WEB) {
        return LH_INDEX_TYPE_WEB;
    }
    if (type == LH_INDEX_DOCUMENT_MAIL) {
        return LH_INDEX_TYPE_MAIL;
    }
    return LH_INDEX_TYPE_NEWS;
}

static int document_allowed(const lh_stored_document *document,
                            const lh_index_query *query)
{
    uint32_t type_mask = (query->type_mask == 0U) ?
        LH_INDEX_TYPE_ALL : query->type_mask;

    return document->alive &&
           (document->visibility_mask & query->visibility_mask) != 0U &&
           (type_to_mask(document->type) & type_mask) != 0U;
}

static size_t term_document_frequency(const lh_index *index,
                                      const lh_term *term,
                                      const lh_index_query *query)
{
    size_t count = 0U;
    size_t i;

    for (i = 0U; i < term->posting_count; ++i) {
        const lh_posting *posting = &term->postings[i];
        const lh_stored_document *document;

        if ((size_t)posting->document_slot >= index->document_slots) {
            continue;
        }
        document = &index->documents[posting->document_slot];
        if (posting->revision == document->revision &&
            document_allowed(document, query)) {
            count += 1U;
        }
    }
    return count;
}

static double field_bm25(uint32_t frequency,
                         uint32_t length,
                         double average,
                         double weight)
{
    double tf;
    double normalization;

    if (frequency == 0U) {
        return 0.0;
    }
    if (average < 1.0) {
        average = 1.0;
    }
    tf = (double)frequency;
    normalization = 1.2 * (0.25 + 0.75 *
                           ((double)length / average));
    return weight * (tf * 2.2) / (tf + normalization);
}

static void accumulate_term(const lh_index *index,
                            const lh_term *term,
                            const lh_index_query *query,
                            int ordinary,
                            lh_candidate *candidates)
{
    size_t df = term_document_frequency(index, term, query);
    double idf;
    double average_url;
    double average_title;
    double average_body;
    size_t i;

    if (df == 0U) {
        return;
    }
    idf = 1.0 + ((double)(index->live_documents - df) /
                 (double)(df + 1U));
    if (idf > 8.0) {
        idf = 8.0;
    }
    average_url = (index->live_documents == 0U) ? 1.0 :
        (double)index->live_url_tokens / (double)index->live_documents;
    average_title = (index->live_documents == 0U) ? 1.0 :
        (double)index->live_title_tokens / (double)index->live_documents;
    average_body = (index->live_documents == 0U) ? 1.0 :
        (double)index->live_body_tokens / (double)index->live_documents;
    for (i = 0U; i < term->posting_count; ++i) {
        const lh_posting *posting = &term->postings[i];
        const lh_stored_document *document;
        lh_candidate *candidate;

        if ((size_t)posting->document_slot >= index->document_slots) {
            continue;
        }
        document = &index->documents[posting->document_slot];
        if (posting->revision != document->revision ||
            !document_allowed(document, query)) {
            continue;
        }
        candidate = &candidates[posting->document_slot];
        candidate->seen = 1U;
        candidate->text_score += idf *
            (field_bm25(posting->url_frequency,
                        document->url_tokens, average_url, 1.5) +
             field_bm25(posting->title_frequency,
                        document->title_tokens, average_title, 3.0) +
             field_bm25(posting->body_frequency,
                        document->body_tokens, average_body, 1.0));
        if (ordinary) {
            candidate->ordinary_matches += 1U;
        }
    }
}

static int token_has_prefix(const char *token, const char *prefix)
{
    size_t prefix_size = strlen(prefix);
    return strncmp(token, prefix, prefix_size) == 0;
}

static lh_index_status accumulate_query_terms(
    const lh_index *index,
    const lh_parsed_query *parsed,
    const lh_index_query *query,
    lh_candidate *candidates)
{
    size_t clause_index;

    for (clause_index = 0U; clause_index < parsed->count;
         ++clause_index) {
        const lh_query_clause *clause = &parsed->clauses[clause_index];
        if (clause->type == LH_QUERY_EXACT) {
            const char *token = clause->tokens[0];
            lh_term *term = term_store_find(
                &index->terms, token, fnv1a64(token, strlen(token)));
            if (term != NULL) {
                accumulate_term(index, term, query, 1, candidates);
            }
        } else if (clause->type == LH_QUERY_PREFIX) {
            size_t expansions = 0U;
            size_t i;
            for (i = 0U; i < index->terms.count; ++i) {
                if (token_has_prefix(index->terms.items[i]->text,
                                     clause->tokens[0]) &&
                    term_document_frequency(
                        index, index->terms.items[i], query) != 0U) {
                    expansions += 1U;
                    if (expansions > LH_INDEX_MAX_PREFIX_EXPANSIONS) {
                        return LH_INDEX_QUERY_TOO_BROAD;
                    }
                    accumulate_term(index, index->terms.items[i],
                                    query, 1, candidates);
                }
            }
        } else {
            size_t i;
            for (i = 0U; i < clause->token_count; ++i) {
                const char *token = clause->tokens[i];
                lh_term *term = term_store_find(
                    &index->terms, token,
                    fnv1a64(token, strlen(token)));
                if (term != NULL) {
                    accumulate_term(index, term, query, 0, candidates);
                }
            }
        }
    }
    return LH_INDEX_OK;
}

static int stream_contains_phrase(const char *stream,
                                  const lh_query_clause *phrase)
{
    char needle[(LH_INDEX_MAX_TOKEN_BYTES + 1U) *
                LH_INDEX_MAX_PHRASE_TERMS + 2U];
    size_t size = 0U;
    size_t i;

    needle[size] = LH_INDEX_TOKEN_DELIMITER;
    size += 1U;
    for (i = 0U; i < phrase->token_count; ++i) {
        size_t token_size = strlen(phrase->tokens[i]);
        memcpy(needle + size, phrase->tokens[i], token_size);
        size += token_size;
        needle[size] = LH_INDEX_TOKEN_DELIMITER;
        size += 1U;
    }
    needle[size] = '\0';
    return strstr(stream, needle) != NULL;
}

static int document_contains_phrases(const lh_stored_document *document,
                                     const lh_parsed_query *parsed)
{
    size_t i;

    for (i = 0U; i < parsed->count; ++i) {
        const lh_query_clause *clause = &parsed->clauses[i];
        if (clause->type != LH_QUERY_PHRASE) {
            continue;
        }
        if (!stream_contains_phrase(document->url_stream, clause) &&
            !stream_contains_phrase(document->title_stream, clause) &&
            !stream_contains_phrase(document->body_stream, clause)) {
            return 0;
        }
    }
    return 1;
}

static lh_index_explanation score_adjustments(
    const lh_stored_document *document,
    const lh_parsed_query *parsed,
    const lh_index_query *query,
    double text_score)
{
    lh_index_explanation explanation;
    int64_t age;

    memset(&explanation, 0, sizeof(explanation));
    explanation.text_score = text_score;
    explanation.phrase_bonus = (double)parsed->phrase_count * 3.0;
    explanation.link_boost = (double)document->link_score * 0.002;
    explanation.community_boost =
        (double)document->community_score * 0.0015;
    if (query->now != 0 && document->timestamp != 0) {
        age = query->now - document->timestamp;
        if (age <= 0) {
            explanation.freshness_boost = 1.5;
        } else {
            explanation.freshness_boost =
                1.5 / (1.0 +
                       (double)age /
                       (double)LH_INDEX_FRESHNESS_WINDOW_SECONDS);
        }
    }
    return explanation;
}

static double explanation_total(const lh_index_explanation *explanation)
{
    return explanation->text_score + explanation->phrase_bonus +
           explanation->freshness_boost + explanation->link_boost +
           explanation->community_boost;
}

static int hit_is_better(const lh_selected_hit *left,
                         const lh_selected_hit *right,
                         const lh_index *index)
{
    if (left->score > right->score) {
        return 1;
    }
    if (left->score < right->score) {
        return 0;
    }
    return index->documents[left->document_slot].id <
           index->documents[right->document_slot].id;
}

static void select_hit(lh_selected_hit *selected,
                       size_t *selected_count,
                       size_t limit,
                       const lh_selected_hit *hit,
                       const lh_index *index)
{
    size_t i;
    size_t worst = 0U;

    for (i = 0U; i < *selected_count; ++i) {
        if (selected[i].content_hash == hit->content_hash) {
            if (hit_is_better(hit, &selected[i], index)) {
                selected[i] = *hit;
            }
            return;
        }
    }
    if (*selected_count < limit) {
        selected[*selected_count] = *hit;
        *selected_count += 1U;
        return;
    }
    for (i = 1U; i < *selected_count; ++i) {
        if (hit_is_better(&selected[worst], &selected[i], index)) {
            worst = i;
        }
    }
    if (hit_is_better(hit, &selected[worst], index)) {
        selected[worst] = *hit;
    }
}

static const lh_index *sort_index_context;

static int compare_selected_hits(const void *left, const void *right)
{
    const lh_selected_hit *a = left;
    const lh_selected_hit *b = right;

    if (a->score > b->score) {
        return -1;
    }
    if (a->score < b->score) {
        return 1;
    }
    if (sort_index_context->documents[a->document_slot].id <
        sort_index_context->documents[b->document_slot].id) {
        return -1;
    }
    if (sort_index_context->documents[a->document_slot].id >
        sort_index_context->documents[b->document_slot].id) {
        return 1;
    }
    return 0;
}

static lh_index_status materialize_results(
    const lh_index *index,
    const lh_selected_hit *selected,
    size_t selected_count,
    lh_index_result_set *out)
{
    size_t i;

    if (selected_count == 0U) {
        return LH_INDEX_OK;
    }
    out->items = calloc(selected_count, sizeof(*out->items));
    if (out->items == NULL) {
        return LH_INDEX_OUT_OF_MEMORY;
    }
    out->count = selected_count;
    for (i = 0U; i < selected_count; ++i) {
        const lh_stored_document *document =
            &index->documents[selected[i].document_slot];
        lh_index_result *result = &out->items[i];

        result->url = duplicate_bytes(document->url, strlen(document->url));
        result->title = duplicate_bytes(document->title,
                                        strlen(document->title));
        if (result->url == NULL || result->title == NULL) {
            lh_index_result_set_free(out);
            return LH_INDEX_OUT_OF_MEMORY;
        }
        result->document_id = document->id;
        result->content_hash = document->content_hash;
        result->visibility_mask = document->visibility_mask;
        result->type = document->type;
        result->timestamp = document->timestamp;
        result->score = selected[i].score;
        result->duplicate_count = selected[i].duplicate_count;
        result->explanation = selected[i].explanation;
    }
    return LH_INDEX_OK;
}

lh_index_status lh_index_search(lh_index *index,
                                const lh_index_query *query,
                                lh_index_result_set *out)
{
    lh_parsed_query parsed;
    lh_candidate *candidates;
    lh_selected_hit selected[LH_INDEX_MAX_RESULTS];
    size_t selected_count = 0U;
    size_t limit;
    size_t slot;
    size_t i;
    lh_index_status status;

    if (index == NULL || query == NULL || out == NULL ||
        query->query == NULL ||
        (query->type_mask & ~LH_INDEX_TYPE_ALL) != 0U ||
        query->limit > LH_INDEX_MAX_RESULTS) {
        return LH_INDEX_INVALID_ARGUMENT;
    }
    out->items = NULL;
    out->count = 0U;
    status = parse_query(query->query, &parsed);
    if (status != LH_INDEX_OK) {
        return status;
    }
    if (index->document_slots == 0U || query->visibility_mask == 0U) {
        return LH_INDEX_OK;
    }
    limit = (query->limit == 0U) ?
        LH_INDEX_DEFAULT_RESULT_LIMIT : query->limit;
    candidates = calloc(index->document_slots, sizeof(*candidates));
    if (candidates == NULL) {
        return LH_INDEX_OUT_OF_MEMORY;
    }
    status = accumulate_query_terms(index, &parsed, query, candidates);
    if (status != LH_INDEX_OK) {
        free(candidates);
        return status;
    }
    memset(selected, 0, sizeof(selected));
    for (slot = 0U; slot < index->document_slots; ++slot) {
        const lh_stored_document *document = &index->documents[slot];
        lh_selected_hit hit;

        if (!candidates[slot].seen ||
            !document_allowed(document, query) ||
            (parsed.ordinary_count != 0U &&
             candidates[slot].ordinary_matches == 0U) ||
            !document_contains_phrases(document, &parsed)) {
            continue;
        }
        candidates[slot].eligible = 1U;
        memset(&hit, 0, sizeof(hit));
        hit.document_slot = (uint32_t)slot;
        hit.content_hash = document->content_hash;
        hit.explanation = score_adjustments(
            document, &parsed, query, candidates[slot].text_score);
        hit.score = explanation_total(&hit.explanation);
        select_hit(selected, &selected_count, limit, &hit, index);
    }
    for (i = 0U; i < selected_count; ++i) {
        size_t duplicate_count = 0U;
        for (slot = 0U; slot < index->document_slots; ++slot) {
            if (candidates[slot].eligible &&
                index->documents[slot].content_hash ==
                    selected[i].content_hash) {
                duplicate_count += 1U;
            }
        }
        selected[i].duplicate_count =
            (duplicate_count == 0U) ? 0U : duplicate_count - 1U;
    }
    free(candidates);
    sort_index_context = index;
    qsort(selected, selected_count, sizeof(selected[0]),
          compare_selected_hits);
    sort_index_context = NULL;
    return materialize_results(index, selected, selected_count, out);
}

void lh_index_result_set_free(lh_index_result_set *results)
{
    size_t i;

    if (results == NULL) {
        return;
    }
    for (i = 0U; i < results->count; ++i) {
        free(results->items[i].url);
        free(results->items[i].title);
    }
    free(results->items);
    results->items = NULL;
    results->count = 0U;
}

void lh_index_get_stats(const lh_index *index, lh_index_stats *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (index == NULL) {
        return;
    }
    out->live_documents = index->live_documents;
    out->known_document_ids = index->document_slots;
    out->vocabulary_terms = index->terms.count;
    out->postings = index->terms.posting_count;
    out->log_bytes = index->log_bytes;
    out->recovered_tail_bytes = index->recovered_tail_bytes;
}
