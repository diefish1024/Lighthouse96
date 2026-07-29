#define _POSIX_C_SOURCE 200809L

#include "lh_news.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define NEWS_MAGIC "LHNEWS1\0"
#define NEWS_VERSION 1U
#define NEWS_LOG_HEADER_BYTES 64U
#define NEWS_LOG_PATH_BYTES (LH_NEWS_MAX_ROOT_BYTES + 32U)
#define NEWS_RECORD_ARTICLE 1U
#define NEWS_RECORD_STATE 2U
#define NEWS_FLAG_TOMBSTONED UINT32_C(0x01)
#define NEWS_FLAG_EXPIRED UINT32_C(0x02)
#define NEWS_QUERY_TERM_BYTES 64U
#define NEWS_MAX_PROTOCOL_OUTPUT (2U * LH_NEWS_MAX_ARTICLE_BYTES + 65536U)

typedef struct {
    uint64_t id;
    uint64_t thread_id;
    int64_t received_at;
    int64_t expires_at;
    off_t raw_offset;
    size_t raw_size;
    size_t body_offset;
    char *newsgroups;
    char *subject;
    char *normalized_subject;
    char *from;
    char *date;
    char *message_id;
    char *references;
    int tombstoned;
    int expired;
} news_entry;

typedef struct {
    size_t entry_index;
    uint64_t number;
} group_member;

typedef struct {
    char *name;
    group_member *members;
    size_t member_count;
    size_t member_capacity;
    uint64_t high;
} news_group;

struct lh_news_store {
    char root[LH_NEWS_MAX_ROOT_BYTES + 1U];
    char log_path[NEWS_LOG_PATH_BYTES];
    int fd;
    size_t max_article_bytes;
    news_entry *entries;
    size_t entry_count;
    size_t entry_capacity;
    news_group *groups;
    size_t group_count;
    size_t group_capacity;
    uint64_t next_id;
};

struct lh_nntp_session {
    lh_news_store *store;
    char hostname[256U];
    char current_group[LH_NEWS_MAX_GROUP_BYTES + 1U];
    uint64_t current_number;
    lh_nntp_state state;
};

typedef struct {
    char *newsgroups;
    char *subject;
    char *from;
    char *date;
    char *message_id;
    char *references;
    char groups[LH_NEWS_MAX_GROUPS_PER_ARTICLE]
               [LH_NEWS_MAX_GROUP_BYTES + 1U];
    size_t group_count;
    size_t body_offset;
} parsed_article;

typedef struct {
    char *data;
    size_t size;
    size_t capacity;
    int overflow;
} output_buffer;

static uint64_t hash_add(uint64_t hash,
                         const unsigned char *data,
                         size_t size)
{
    size_t i;

    for (i = 0U; i < size; ++i) {
        hash ^= (uint64_t)data[i];
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}

static uint64_t checksum_record(const unsigned char *header,
                                const void *payload,
                                size_t payload_size)
{
    uint64_t hash = UINT64_C(14695981039346656037);

    hash = hash_add(hash, header, NEWS_LOG_HEADER_BYTES - 8U);
    if (payload_size != 0U) {
        hash = hash_add(hash, payload, payload_size);
    }
    return hash;
}

static void put_u32(unsigned char *destination, uint32_t value)
{
    destination[0] = (unsigned char)(value >> 24);
    destination[1] = (unsigned char)(value >> 16);
    destination[2] = (unsigned char)(value >> 8);
    destination[3] = (unsigned char)value;
}

static void put_u64(unsigned char *destination, uint64_t value)
{
    put_u32(destination, (uint32_t)(value >> 32));
    put_u32(destination + 4U, (uint32_t)value);
}

static uint32_t get_u32(const unsigned char *source)
{
    return ((uint32_t)source[0] << 24) |
           ((uint32_t)source[1] << 16) |
           ((uint32_t)source[2] << 8) |
           (uint32_t)source[3];
}

static uint64_t get_u64(const unsigned char *source)
{
    return ((uint64_t)get_u32(source) << 32) |
           (uint64_t)get_u32(source + 4U);
}

static size_t bounded_string_size(const char *text, size_t maximum)
{
    const char *end;

    if (text == NULL) {
        return maximum + 1U;
    }
    end = memchr(text, '\0', maximum + 1U);
    return end == NULL ? maximum + 1U : (size_t)(end - text);
}

static char *copy_bytes(const void *data, size_t size)
{
    char *copy;

    if (size == SIZE_MAX) {
        errno = ENOMEM;
        return NULL;
    }
    copy = malloc(size + 1U);
    if (copy == NULL) {
        return NULL;
    }
    if (size != 0U) {
        memcpy(copy, data, size);
    }
    copy[size] = '\0';
    return copy;
}

static char *copy_string(const char *text)
{
    return copy_bytes(text, strlen(text));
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

static void trim_span(const char *text,
                      size_t size,
                      const char **begin_out,
                      size_t *size_out)
{
    const char *begin = text;
    const char *end = text + size;

    while (begin < end &&
           (*begin == ' ' || *begin == '\t')) {
        ++begin;
    }
    while (end > begin &&
           (end[-1] == ' ' || end[-1] == '\t')) {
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
    if (trimmed_size > LH_NEWS_MAX_FIELD_BYTES) {
        return 1;
    }
    copy = copy_bytes(begin, trimmed_size);
    if (copy == NULL) {
        return -1;
    }
    free(*field);
    *field = copy;
    return 0;
}

static int append_field(char **field,
                        const char *value,
                        size_t size,
                        char separator)
{
    const char *begin;
    size_t append_size;
    size_t old_size;
    char *expanded;

    trim_span(value, size, &begin, &append_size);
    if (*field == NULL) {
        return replace_field(field, begin, append_size);
    }
    old_size = strlen(*field);
    if (old_size + append_size + 1U > LH_NEWS_MAX_FIELD_BYTES) {
        return 1;
    }
    expanded = realloc(*field, old_size + append_size + 2U);
    if (expanded == NULL) {
        return -1;
    }
    expanded[old_size] = separator;
    if (append_size != 0U) {
        memcpy(expanded + old_size + 1U, begin, append_size);
    }
    expanded[old_size + append_size + 1U] = '\0';
    *field = expanded;
    return 0;
}

static void parsed_article_free(parsed_article *parsed)
{
    free(parsed->newsgroups);
    free(parsed->subject);
    free(parsed->from);
    free(parsed->date);
    free(parsed->message_id);
    free(parsed->references);
    memset(parsed, 0, sizeof(*parsed));
}

static int valid_group_name(const char *name, size_t size)
{
    size_t i;
    int component_has_byte = 0;

    if (size == 0U || size > LH_NEWS_MAX_GROUP_BYTES ||
        name[0] == '.' || name[size - 1U] == '.') {
        return 0;
    }
    for (i = 0U; i < size; ++i) {
        unsigned char byte = (unsigned char)name[i];

        if (byte == '.') {
            if (!component_has_byte) {
                return 0;
            }
            component_has_byte = 0;
        } else if (isalnum(byte) || byte == '-' ||
                   byte == '_' || byte == '+') {
            component_has_byte = 1;
        } else {
            return 0;
        }
    }
    return component_has_byte;
}

static int parse_groups(parsed_article *parsed)
{
    const char *cursor = parsed->newsgroups;

    while (*cursor != '\0') {
        const char *comma = strchr(cursor, ',');
        const char *begin;
        size_t size;
        size_t i;

        if (comma == NULL) {
            comma = cursor + strlen(cursor);
        }
        trim_span(cursor, (size_t)(comma - cursor), &begin, &size);
        if (!valid_group_name(begin, size) ||
            parsed->group_count >= LH_NEWS_MAX_GROUPS_PER_ARTICLE) {
            return 1;
        }
        for (i = 0U; i < parsed->group_count; ++i) {
            if (strlen(parsed->groups[i]) == size &&
                memcmp(parsed->groups[i], begin, size) == 0) {
                return 1;
            }
        }
        memcpy(parsed->groups[parsed->group_count], begin, size);
        parsed->groups[parsed->group_count][size] = '\0';
        ++parsed->group_count;
        if (*comma == '\0') {
            break;
        }
        cursor = comma + 1U;
    }
    return parsed->group_count == 0U ? 1 : 0;
}

static int valid_message_id(const char *message_id)
{
    size_t size = strlen(message_id);
    size_t i;

    if (size < 3U || size > LH_NEWS_MAX_MESSAGE_ID_BYTES ||
        message_id[0] != '<' || message_id[size - 1U] != '>') {
        return 0;
    }
    for (i = 1U; i + 1U < size; ++i) {
        unsigned char byte = (unsigned char)message_id[i];

        if (byte <= 0x20U || byte == 0x7fU ||
            byte == '<' || byte == '>') {
            return 0;
        }
    }
    return 1;
}

static int assign_header(parsed_article *parsed,
                         const char *name,
                         size_t name_size,
                         const char *value,
                         size_t value_size,
                         char ***current_out)
{
    char **field = NULL;
    int result;

    if (ascii_equal_ci_n(name, name_size, "Newsgroups")) {
        field = &parsed->newsgroups;
    } else if (ascii_equal_ci_n(name, name_size, "Subject")) {
        field = &parsed->subject;
    } else if (ascii_equal_ci_n(name, name_size, "From")) {
        field = &parsed->from;
    } else if (ascii_equal_ci_n(name, name_size, "Date")) {
        field = &parsed->date;
    } else if (ascii_equal_ci_n(name, name_size, "Message-ID")) {
        field = &parsed->message_id;
    } else if (ascii_equal_ci_n(name, name_size, "References")) {
        field = &parsed->references;
    }

    *current_out = field;
    if (field == NULL) {
        return 0;
    }
    if (*field != NULL) {
        if (field == &parsed->references) {
            return append_field(field, value, value_size, ' ');
        }
        if (field == &parsed->newsgroups) {
            return append_field(field, value, value_size, ',');
        }
        return 2;
    }
    result = replace_field(field, value, value_size);
    return result;
}

/*
 * Returns zero for success, -1 for allocation failure, 1 for malformed input,
 * and 2 for a configured header limit.
 */
static int parse_article(const unsigned char *raw,
                         size_t raw_size,
                         parsed_article *parsed)
{
    size_t position = 0U;
    size_t header_count = 0U;
    size_t header_bytes = 0U;
    char **current = NULL;
    int found_separator = 0;

    memset(parsed, 0, sizeof(*parsed));
    if (raw_size == 0U || memchr(raw, '\0', raw_size) != NULL) {
        return 1;
    }
    while (position < raw_size) {
        const unsigned char *line = raw + position;
        const unsigned char *newline =
            memchr(line, '\n', raw_size - position);
        size_t physical_size;
        size_t line_size;
        size_t i;

        if (newline == NULL) {
            parsed_article_free(parsed);
            return 1;
        }
        physical_size = (size_t)(newline - line) + 1U;
        line_size = physical_size - 1U;
        if (line_size != 0U && line[line_size - 1U] == '\r') {
            --line_size;
        }
        if (line_size > LH_NEWS_MAX_HEADER_LINE_BYTES) {
            parsed_article_free(parsed);
            return 2;
        }
        header_bytes += physical_size;
        if (header_bytes > LH_NEWS_MAX_HEADER_BYTES) {
            parsed_article_free(parsed);
            return 2;
        }
        for (i = 0U; i < line_size; ++i) {
            unsigned char byte = line[i];

            if (byte == '\r' || (byte < 0x20U && byte != '\t') ||
                byte == 0x7fU) {
                parsed_article_free(parsed);
                return 1;
            }
        }
        position += physical_size;
        if (line_size == 0U) {
            found_separator = 1;
            parsed->body_offset = position;
            break;
        }
        if (line[0] == ' ' || line[0] == '\t') {
            int result;

            if (current == NULL) {
                parsed_article_free(parsed);
                return 1;
            }
            result = append_field(current, (const char *)line,
                                  line_size, ' ');
            if (result != 0) {
                parsed_article_free(parsed);
                return result < 0 ? -1 : 2;
            }
            continue;
        }
        {
            const unsigned char *colon = memchr(line, ':', line_size);
            size_t name_size;
            int result;

            if (colon == NULL || colon == line) {
                parsed_article_free(parsed);
                return 1;
            }
            name_size = (size_t)(colon - line);
            for (i = 0U; i < name_size; ++i) {
                if (!isalnum(line[i]) && line[i] != '-') {
                    parsed_article_free(parsed);
                    return 1;
                }
            }
            ++header_count;
            if (header_count > LH_NEWS_MAX_HEADER_COUNT) {
                parsed_article_free(parsed);
                return 2;
            }
            result = assign_header(parsed, (const char *)line, name_size,
                                   (const char *)colon + 1U,
                                   line_size - name_size - 1U,
                                   &current);
            if (result != 0) {
                parsed_article_free(parsed);
                return result < 0 ? -1 : (result == 1 ? 2 : 1);
            }
        }
    }
    if (!found_separator || parsed->newsgroups == NULL ||
        parsed->message_id == NULL ||
        !valid_message_id(parsed->message_id) ||
        parse_groups(parsed) != 0) {
        parsed_article_free(parsed);
        return 1;
    }
    if (parsed->subject == NULL) {
        parsed->subject = copy_string("");
    }
    if (parsed->from == NULL) {
        parsed->from = copy_string("");
    }
    if (parsed->date == NULL) {
        parsed->date = copy_string("");
    }
    if (parsed->references == NULL) {
        parsed->references = copy_string("");
    }
    if (parsed->subject == NULL || parsed->from == NULL ||
        parsed->date == NULL || parsed->references == NULL) {
        parsed_article_free(parsed);
        return -1;
    }
    return 0;
}

static char *normalize_subject(const char *subject)
{
    const char *cursor = subject;
    size_t input_size;
    size_t output_size = 0U;
    int pending_space = 0;
    char *normalized;

    for (;;) {
        while (isspace((unsigned char)*cursor)) {
            ++cursor;
        }
        if (tolower((unsigned char)cursor[0]) == 'r' &&
            tolower((unsigned char)cursor[1]) == 'e' &&
            cursor[2] == ':') {
            cursor += 3;
        } else if (tolower((unsigned char)cursor[0]) == 'f' &&
                   tolower((unsigned char)cursor[1]) == 'w' &&
                   cursor[2] == ':') {
            cursor += 3;
        } else if (tolower((unsigned char)cursor[0]) == 'f' &&
                   tolower((unsigned char)cursor[1]) == 'w' &&
                   tolower((unsigned char)cursor[2]) == 'd' &&
                   cursor[3] == ':') {
            cursor += 4;
        } else {
            break;
        }
    }
    input_size = strlen(cursor);
    normalized = malloc(input_size + 1U);
    if (normalized == NULL) {
        return NULL;
    }
    while (*cursor != '\0') {
        if (isspace((unsigned char)*cursor)) {
            pending_space = output_size != 0U;
        } else {
            if (pending_space) {
                normalized[output_size++] = ' ';
                pending_space = 0;
            }
            normalized[output_size++] =
                (char)tolower((unsigned char)*cursor);
        }
        ++cursor;
    }
    normalized[output_size] = '\0';
    return normalized;
}

static int valid_root(const char *root, size_t size)
{
    size_t component_start;
    size_t i;

    if (size == 0U || size > LH_NEWS_MAX_ROOT_BYTES ||
        (size == 1U && root[0] == '/')) {
        return 0;
    }
    component_start = root[0] == '/' ? 1U : 0U;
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
    char partial[LH_NEWS_MAX_ROOT_BYTES + 1U];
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

static news_entry *find_entry(lh_news_store *store, uint64_t id)
{
    size_t i;

    for (i = 0U; i < store->entry_count; ++i) {
        if (store->entries[i].id == id) {
            return &store->entries[i];
        }
    }
    return NULL;
}

static news_entry *find_message_id(lh_news_store *store,
                                   const char *message_id)
{
    size_t i;

    for (i = 0U; i < store->entry_count; ++i) {
        if (strcmp(store->entries[i].message_id, message_id) == 0) {
            return &store->entries[i];
        }
    }
    return NULL;
}

static const news_entry *find_message_id_const(const lh_news_store *store,
                                               const char *message_id)
{
    size_t i;

    for (i = 0U; i < store->entry_count; ++i) {
        if (strcmp(store->entries[i].message_id, message_id) == 0) {
            return &store->entries[i];
        }
    }
    return NULL;
}

static news_group *find_group(lh_news_store *store, const char *name)
{
    size_t i;

    for (i = 0U; i < store->group_count; ++i) {
        if (strcmp(store->groups[i].name, name) == 0) {
            return &store->groups[i];
        }
    }
    return NULL;
}

static const news_group *find_group_const(const lh_news_store *store,
                                          const char *name)
{
    size_t i;

    for (i = 0U; i < store->group_count; ++i) {
        if (strcmp(store->groups[i].name, name) == 0) {
            return &store->groups[i];
        }
    }
    return NULL;
}

static uint64_t choose_thread_id(const lh_news_store *store,
                                 const parsed_article *parsed,
                                 const char *normalized,
                                 uint64_t own_id)
{
    const char *cursor = parsed->references;
    uint64_t referenced_thread = 0U;
    size_t i;

    while (*cursor != '\0') {
        const char *begin = strchr(cursor, '<');
        const char *end;

        if (begin == NULL) {
            break;
        }
        end = strchr(begin + 1U, '>');
        if (end == NULL) {
            break;
        }
        {
            size_t size = (size_t)(end - begin) + 1U;
            if (size <= LH_NEWS_MAX_MESSAGE_ID_BYTES) {
                char candidate[LH_NEWS_MAX_MESSAGE_ID_BYTES + 1U];
                const news_entry *parent;

                memcpy(candidate, begin, size);
                candidate[size] = '\0';
                parent = find_message_id_const(store, candidate);
                if (parent != NULL) {
                    referenced_thread = parent->thread_id;
                }
            }
        }
        cursor = end + 1U;
    }
    if (referenced_thread != 0U) {
        return referenced_thread;
    }
    if (normalized[0] != '\0') {
        for (i = 0U; i < store->entry_count; ++i) {
            if (strcmp(store->entries[i].normalized_subject,
                       normalized) == 0) {
                return store->entries[i].thread_id;
            }
        }
    }
    return own_id;
}

static int reserve_entries(lh_news_store *store)
{
    news_entry *expanded;
    size_t capacity;

    if (store->entry_count < store->entry_capacity) {
        return 0;
    }
    capacity = store->entry_capacity == 0U ?
               64U : store->entry_capacity * 2U;
    if (capacity < store->entry_capacity ||
        capacity > SIZE_MAX / sizeof(*store->entries)) {
        errno = ENOMEM;
        return -1;
    }
    expanded = realloc(store->entries,
                       capacity * sizeof(*store->entries));
    if (expanded == NULL) {
        return -1;
    }
    store->entries = expanded;
    store->entry_capacity = capacity;
    return 0;
}

static int reserve_groups(lh_news_store *store)
{
    news_group *expanded;
    size_t capacity;

    if (store->group_count < store->group_capacity) {
        return 0;
    }
    capacity = store->group_capacity == 0U ?
               16U : store->group_capacity * 2U;
    if (capacity < store->group_capacity ||
        capacity > SIZE_MAX / sizeof(*store->groups)) {
        errno = ENOMEM;
        return -1;
    }
    expanded = realloc(store->groups,
                       capacity * sizeof(*store->groups));
    if (expanded == NULL) {
        return -1;
    }
    store->groups = expanded;
    store->group_capacity = capacity;
    return 0;
}

static news_group *get_or_create_group(lh_news_store *store,
                                       const char *name)
{
    news_group *group = find_group(store, name);

    if (group != NULL) {
        return group;
    }
    if (reserve_groups(store) != 0) {
        return NULL;
    }
    group = &store->groups[store->group_count];
    memset(group, 0, sizeof(*group));
    group->name = copy_string(name);
    if (group->name == NULL) {
        return NULL;
    }
    ++store->group_count;
    return group;
}

static int append_group_member(news_group *group, size_t entry_index)
{
    group_member *expanded;
    size_t capacity;

    if (group->member_count == group->member_capacity) {
        capacity = group->member_capacity == 0U ?
                   64U : group->member_capacity * 2U;
        if (capacity < group->member_capacity ||
            capacity > SIZE_MAX / sizeof(*group->members)) {
            errno = ENOMEM;
            return -1;
        }
        expanded = realloc(group->members,
                           capacity * sizeof(*group->members));
        if (expanded == NULL) {
            return -1;
        }
        group->members = expanded;
        group->member_capacity = capacity;
    }
    if (group->high == UINT64_MAX) {
        errno = EOVERFLOW;
        return -1;
    }
    ++group->high;
    group->members[group->member_count].entry_index = entry_index;
    group->members[group->member_count].number = group->high;
    ++group->member_count;
    return 0;
}

static void news_entry_free(news_entry *entry)
{
    free(entry->newsgroups);
    free(entry->subject);
    free(entry->normalized_subject);
    free(entry->from);
    free(entry->date);
    free(entry->message_id);
    free(entry->references);
    memset(entry, 0, sizeof(*entry));
}

static int add_entry_memory(lh_news_store *store,
                            uint64_t id,
                            int64_t received_at,
                            int64_t expires_at,
                            off_t raw_offset,
                            size_t raw_size,
                            uint32_t flags,
                            const parsed_article *parsed)
{
    news_entry entry;
    size_t entry_index;
    size_t i;

    memset(&entry, 0, sizeof(entry));
    entry.id = id;
    entry.received_at = received_at;
    entry.expires_at = expires_at;
    entry.raw_offset = raw_offset;
    entry.raw_size = raw_size;
    entry.body_offset = parsed->body_offset;
    entry.newsgroups = copy_string(parsed->newsgroups);
    entry.subject = copy_string(parsed->subject);
    entry.from = copy_string(parsed->from);
    entry.date = copy_string(parsed->date);
    entry.message_id = copy_string(parsed->message_id);
    entry.references = copy_string(parsed->references);
    entry.normalized_subject = normalize_subject(parsed->subject);
    entry.tombstoned = (flags & NEWS_FLAG_TOMBSTONED) != 0U;
    entry.expired = (flags & NEWS_FLAG_EXPIRED) != 0U;
    if (entry.newsgroups == NULL || entry.subject == NULL ||
        entry.from == NULL || entry.date == NULL ||
        entry.message_id == NULL || entry.references == NULL ||
        entry.normalized_subject == NULL) {
        news_entry_free(&entry);
        return -1;
    }
    entry.thread_id =
        choose_thread_id(store, parsed, entry.normalized_subject, id);
    if (reserve_entries(store) != 0) {
        news_entry_free(&entry);
        return -1;
    }
    entry_index = store->entry_count;
    store->entries[store->entry_count++] = entry;
    for (i = 0U; i < parsed->group_count; ++i) {
        news_group *group =
            get_or_create_group(store, parsed->groups[i]);

        if (group == NULL ||
            append_group_member(group, entry_index) != 0) {
            return -1;
        }
    }
    if (id >= store->next_id) {
        if (id == UINT64_MAX) {
            errno = EOVERFLOW;
            return -1;
        }
        store->next_id = id + 1U;
    }
    return 0;
}

static void encode_log_header(unsigned char header[NEWS_LOG_HEADER_BYTES],
                              uint32_t type,
                              uint32_t flags,
                              uint64_t id,
                              int64_t timestamp,
                              int64_t expires_at,
                              size_t payload_size,
                              const void *payload)
{
    uint64_t checksum;

    memset(header, 0, NEWS_LOG_HEADER_BYTES);
    memcpy(header, NEWS_MAGIC, 8U);
    put_u32(header + 8U, NEWS_VERSION);
    put_u32(header + 12U, NEWS_LOG_HEADER_BYTES);
    put_u32(header + 16U, type);
    put_u32(header + 20U, flags);
    put_u64(header + 24U, id);
    put_u64(header + 32U, (uint64_t)timestamp);
    put_u64(header + 40U, (uint64_t)expires_at);
    put_u64(header + 48U, (uint64_t)payload_size);
    checksum = checksum_record(header, payload, payload_size);
    put_u64(header + 56U, checksum);
}

static int append_record(lh_news_store *store,
                         uint32_t type,
                         uint32_t flags,
                         uint64_t id,
                         int64_t timestamp,
                         int64_t expires_at,
                         const void *payload,
                         size_t payload_size,
                         off_t *payload_offset_out)
{
    unsigned char header[NEWS_LOG_HEADER_BYTES];
    off_t original_size;
    int saved_errno;

    original_size = lseek(store->fd, 0, SEEK_END);
    if (original_size < 0) {
        return -1;
    }
    if ((uint64_t)original_size >
        UINT64_MAX - NEWS_LOG_HEADER_BYTES - (uint64_t)payload_size) {
        errno = EFBIG;
        return -1;
    }
    encode_log_header(header, type, flags, id, timestamp,
                      expires_at, payload_size, payload);
    if (write_all(store->fd, header, sizeof(header)) != 0 ||
        (payload_size != 0U &&
         write_all(store->fd, payload, payload_size) != 0) ||
        fsync(store->fd) != 0) {
        saved_errno = errno;
        if (ftruncate(store->fd, original_size) == 0) {
            (void)fsync(store->fd);
        }
        errno = saved_errno;
        return -1;
    }
    if (payload_offset_out != NULL) {
        *payload_offset_out =
            original_size + (off_t)NEWS_LOG_HEADER_BYTES;
    }
    return 0;
}

static int load_log(lh_news_store *store)
{
    struct stat status;
    off_t offset = 0;
    int truncate_tail = 0;

    if (fstat(store->fd, &status) != 0) {
        return -1;
    }
    while (offset < status.st_size) {
        unsigned char header[NEWS_LOG_HEADER_BYTES];
        uint32_t type;
        uint32_t flags;
        uint64_t id;
        int64_t timestamp;
        int64_t expires_at;
        uint64_t payload_size_u64;
        size_t payload_size;
        uint64_t expected_checksum;
        unsigned char *payload = NULL;
        off_t payload_offset;
        int read_result;

        if (status.st_size - offset <
            (off_t)NEWS_LOG_HEADER_BYTES) {
            truncate_tail = 1;
            break;
        }
        read_result = pread_all(store->fd, header, sizeof(header), offset);
        if (read_result != 0 ||
            memcmp(header, NEWS_MAGIC, 8U) != 0 ||
            get_u32(header + 8U) != NEWS_VERSION ||
            get_u32(header + 12U) != NEWS_LOG_HEADER_BYTES) {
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
        expires_at = (int64_t)get_u64(header + 40U);
        payload_size_u64 = get_u64(header + 48U);
        expected_checksum = get_u64(header + 56U);
        if (payload_size_u64 > SIZE_MAX) {
            truncate_tail = 1;
            break;
        }
        payload_size = (size_t)payload_size_u64;
        if (id == 0U ||
            (type == NEWS_RECORD_ARTICLE &&
             (payload_size == 0U ||
              payload_size > LH_NEWS_MAX_ARTICLE_BYTES)) ||
            (type == NEWS_RECORD_STATE && payload_size != 0U) ||
            (type != NEWS_RECORD_ARTICLE &&
             type != NEWS_RECORD_STATE) ||
            (flags & ~(NEWS_FLAG_TOMBSTONED |
                       NEWS_FLAG_EXPIRED)) != 0U) {
            truncate_tail = 1;
            break;
        }
        payload_offset = offset + (off_t)NEWS_LOG_HEADER_BYTES;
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
        if (checksum_record(header, payload, payload_size) !=
            expected_checksum) {
            free(payload);
            truncate_tail = 1;
            break;
        }
        if (type == NEWS_RECORD_ARTICLE) {
            parsed_article parsed;
            int parse_result;

            if (find_entry(store, id) != NULL) {
                free(payload);
                truncate_tail = 1;
                break;
            }
            parse_result = parse_article(payload, payload_size, &parsed);
            if (parse_result != 0 ||
                find_message_id(store, parsed.message_id) != NULL) {
                if (parse_result == 0) {
                    parsed_article_free(&parsed);
                }
                free(payload);
                if (parse_result < 0) {
                    return -1;
                }
                truncate_tail = 1;
                break;
            }
            if (add_entry_memory(store, id, timestamp, expires_at,
                                 payload_offset, payload_size,
                                 flags, &parsed) != 0) {
                parsed_article_free(&parsed);
                free(payload);
                return -1;
            }
            parsed_article_free(&parsed);
        } else {
            news_entry *entry = find_entry(store, id);

            if (entry == NULL) {
                free(payload);
                truncate_tail = 1;
                break;
            }
            entry->expires_at = expires_at;
            entry->tombstoned =
                (flags & NEWS_FLAG_TOMBSTONED) != 0U;
            entry->expired =
                (flags & NEWS_FLAG_EXPIRED) != 0U;
        }
        free(payload);
        offset = payload_offset + (off_t)payload_size;
    }
    if (truncate_tail || offset != status.st_size) {
        if (ftruncate(store->fd, offset) != 0 ||
            fsync(store->fd) != 0) {
            return -1;
        }
    }
    if (lseek(store->fd, 0, SEEK_END) < 0) {
        return -1;
    }
    return 0;
}

int lh_news_open(lh_news_store **out, const lh_news_options *options)
{
    lh_news_store *store;
    size_t root_size;
    int count;

    if (out == NULL || options == NULL || options->root == NULL) {
        errno = EINVAL;
        return -1;
    }
    *out = NULL;
    root_size = bounded_string_size(options->root,
                                    LH_NEWS_MAX_ROOT_BYTES);
    if (root_size > LH_NEWS_MAX_ROOT_BYTES) {
        errno = ENAMETOOLONG;
        return -1;
    }
    while (root_size > 1U &&
           options->root[root_size - 1U] == '/') {
        --root_size;
    }
    if (!valid_root(options->root, root_size) ||
        options->max_article_bytes > LH_NEWS_MAX_ARTICLE_BYTES) {
        errno = EINVAL;
        return -1;
    }
    store = calloc(1U, sizeof(*store));
    if (store == NULL) {
        return -1;
    }
    memcpy(store->root, options->root, root_size);
    store->root[root_size] = '\0';
    store->max_article_bytes =
        options->max_article_bytes == 0U ?
        LH_NEWS_DEFAULT_ARTICLE_BYTES : options->max_article_bytes;
    store->fd = -1;
    store->next_id = 1U;
    count = snprintf(store->log_path, sizeof(store->log_path),
                     "%s/news.log", store->root);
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

        lh_news_close(store);
        errno = saved_errno;
        return -1;
    }
    *out = store;
    return 0;
}

void lh_news_close(lh_news_store *store)
{
    size_t i;

    if (store == NULL) {
        return;
    }
    if (store->fd >= 0) {
        (void)close(store->fd);
    }
    for (i = 0U; i < store->entry_count; ++i) {
        news_entry_free(&store->entries[i]);
    }
    for (i = 0U; i < store->group_count; ++i) {
        free(store->groups[i].name);
        free(store->groups[i].members);
    }
    free(store->entries);
    free(store->groups);
    free(store);
}

lh_news_store_result lh_news_store_article(lh_news_store *store,
                                           const void *raw,
                                           size_t raw_size,
                                           int64_t received_at,
                                           int64_t expires_at,
                                           uint64_t *id_out)
{
    parsed_article parsed;
    off_t raw_offset;
    uint64_t id;
    int parse_result;

    if (store == NULL || raw == NULL || raw_size == 0U) {
        errno = EINVAL;
        return LH_NEWS_STORE_ERROR;
    }
    if (raw_size > store->max_article_bytes) {
        return LH_NEWS_STORE_TOO_LARGE;
    }
    parse_result = parse_article(raw, raw_size, &parsed);
    if (parse_result < 0) {
        return LH_NEWS_STORE_ERROR;
    }
    if (parse_result == 1) {
        return LH_NEWS_STORE_MALFORMED;
    }
    if (parse_result == 2) {
        return LH_NEWS_STORE_HEADER_LIMIT;
    }
    if (find_message_id(store, parsed.message_id) != NULL) {
        parsed_article_free(&parsed);
        return LH_NEWS_STORE_DUPLICATE;
    }
    id = store->next_id;
    if (id == 0U || id == UINT64_MAX) {
        parsed_article_free(&parsed);
        errno = EOVERFLOW;
        return LH_NEWS_STORE_ERROR;
    }
    if (append_record(store, NEWS_RECORD_ARTICLE, 0U, id,
                      received_at, expires_at, raw, raw_size,
                      &raw_offset) != 0 ||
        add_entry_memory(store, id, received_at, expires_at,
                         raw_offset, raw_size, 0U, &parsed) != 0) {
        parsed_article_free(&parsed);
        return LH_NEWS_STORE_ERROR;
    }
    parsed_article_free(&parsed);
    if (id_out != NULL) {
        *id_out = id;
    }
    return LH_NEWS_STORE_OK;
}

static int entry_available(const news_entry *entry)
{
    return !entry->tombstoned && !entry->expired;
}

static void fill_summary(const news_entry *entry,
                         uint64_t number,
                         lh_news_summary *summary)
{
    summary->id = entry->id;
    summary->thread_id = entry->thread_id;
    summary->number = number;
    summary->received_at = entry->received_at;
    summary->expires_at = entry->expires_at;
    summary->newsgroups = entry->newsgroups;
    summary->subject = entry->subject;
    summary->from = entry->from;
    summary->date = entry->date;
    summary->message_id = entry->message_id;
    summary->references = entry->references;
    summary->raw_size = entry->raw_size;
    summary->tombstoned = entry->tombstoned;
    summary->expired = entry->expired;
}

size_t lh_news_list(const lh_news_store *store,
                    const char *group_name,
                    int include_unavailable,
                    lh_news_summary *out,
                    size_t capacity)
{
    const news_group *group;
    size_t total = 0U;
    size_t i;

    if (store == NULL || group_name == NULL ||
        (capacity != 0U && out == NULL)) {
        errno = EINVAL;
        return 0U;
    }
    group = find_group_const(store, group_name);
    if (group == NULL) {
        return 0U;
    }
    for (i = 0U; i < group->member_count; ++i) {
        const news_entry *entry =
            &store->entries[group->members[i].entry_index];

        if (!include_unavailable && !entry_available(entry)) {
            continue;
        }
        if (total < capacity) {
            fill_summary(entry, group->members[i].number, &out[total]);
        }
        ++total;
    }
    return total;
}

static int read_entry_raw(lh_news_store *store,
                          const news_entry *entry,
                          unsigned char **raw_out)
{
    unsigned char *raw = malloc(entry->raw_size + 1U);
    int read_result;

    if (raw == NULL) {
        return -1;
    }
    read_result = pread_all(store->fd, raw, entry->raw_size,
                            entry->raw_offset);
    if (read_result != 0) {
        free(raw);
        errno = read_result > 0 ? EIO : errno;
        return -1;
    }
    raw[entry->raw_size] = '\0';
    *raw_out = raw;
    return 0;
}

static int get_entry_article(lh_news_store *store,
                             const news_entry *entry,
                             lh_news_article *out)
{
    unsigned char *raw;

    if (!entry_available(entry)) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    if (read_entry_raw(store, entry, &raw) != 0) {
        return -1;
    }
    out->newsgroups = copy_string(entry->newsgroups);
    out->subject = copy_string(entry->subject);
    out->from = copy_string(entry->from);
    out->date = copy_string(entry->date);
    out->message_id = copy_string(entry->message_id);
    out->references = copy_string(entry->references);
    out->body = copy_bytes(raw + entry->body_offset,
                           entry->raw_size - entry->body_offset);
    if (out->newsgroups == NULL || out->subject == NULL ||
        out->from == NULL || out->date == NULL ||
        out->message_id == NULL || out->references == NULL ||
        out->body == NULL) {
        free(raw);
        lh_news_article_free(out);
        return -1;
    }
    out->id = entry->id;
    out->thread_id = entry->thread_id;
    out->received_at = entry->received_at;
    out->expires_at = entry->expires_at;
    out->raw = raw;
    out->raw_size = entry->raw_size;
    out->body_size = entry->raw_size - entry->body_offset;
    out->tombstoned = entry->tombstoned;
    out->expired = entry->expired;
    return 1;
}

int lh_news_get(lh_news_store *store, uint64_t id, lh_news_article *out)
{
    news_entry *entry;

    if (store == NULL || id == 0U || out == NULL) {
        errno = EINVAL;
        return -1;
    }
    entry = find_entry(store, id);
    return entry == NULL ? 0 : get_entry_article(store, entry, out);
}

int lh_news_get_by_message_id(lh_news_store *store,
                              const char *message_id,
                              lh_news_article *out)
{
    news_entry *entry;
    size_t size;

    if (store == NULL || message_id == NULL || out == NULL) {
        errno = EINVAL;
        return -1;
    }
    size = bounded_string_size(message_id,
                               LH_NEWS_MAX_MESSAGE_ID_BYTES);
    if (size > LH_NEWS_MAX_MESSAGE_ID_BYTES ||
        !valid_message_id(message_id)) {
        errno = EINVAL;
        return -1;
    }
    entry = find_message_id(store, message_id);
    return entry == NULL ? 0 : get_entry_article(store, entry, out);
}

void lh_news_article_free(lh_news_article *article)
{
    if (article == NULL) {
        return;
    }
    free(article->newsgroups);
    free(article->subject);
    free(article->from);
    free(article->date);
    free(article->message_id);
    free(article->references);
    free(article->raw);
    free(article->body);
    memset(article, 0, sizeof(*article));
}

static void calculate_group_stats(const lh_news_store *store,
                                  const news_group *group,
                                  lh_news_group_stats *out)
{
    size_t i;

    memset(out, 0, sizeof(*out));
    memcpy(out->name, group->name, strlen(group->name) + 1U);
    out->high = group->high;
    for (i = 0U; i < group->member_count; ++i) {
        const news_entry *entry =
            &store->entries[group->members[i].entry_index];

        if (entry_available(entry)) {
            if (out->low == 0U) {
                out->low = group->members[i].number;
            }
            ++out->count;
        }
    }
}

size_t lh_news_group_count(const lh_news_store *store)
{
    return store == NULL ? 0U : store->group_count;
}

size_t lh_news_list_groups(const lh_news_store *store,
                           lh_news_group_stats *out,
                           size_t capacity)
{
    size_t i;

    if (store == NULL || (capacity != 0U && out == NULL)) {
        errno = EINVAL;
        return 0U;
    }
    for (i = 0U; i < store->group_count && i < capacity; ++i) {
        calculate_group_stats(store, &store->groups[i], &out[i]);
    }
    return store->group_count;
}

int lh_news_get_group_stats(const lh_news_store *store,
                            const char *group_name,
                            lh_news_group_stats *out)
{
    const news_group *group;

    if (store == NULL || group_name == NULL || out == NULL) {
        errno = EINVAL;
        return -1;
    }
    group = find_group_const(store, group_name);
    if (group == NULL) {
        return 0;
    }
    calculate_group_stats(store, group, out);
    return 1;
}

static size_t parse_query(const char *query,
                          char terms[LH_NEWS_MAX_QUERY_TERMS]
                                    [NEWS_QUERY_TERM_BYTES + 1U])
{
    const char *cursor = query;
    size_t count = 0U;

    while (*cursor != '\0' && count < LH_NEWS_MAX_QUERY_TERMS) {
        const char *begin;
        size_t size;
        size_t i;

        while (isspace((unsigned char)*cursor)) {
            ++cursor;
        }
        if (*cursor == '\0') {
            break;
        }
        begin = cursor;
        while (*cursor != '\0' &&
               !isspace((unsigned char)*cursor)) {
            ++cursor;
        }
        size = (size_t)(cursor - begin);
        if (size > NEWS_QUERY_TERM_BYTES) {
            size = NEWS_QUERY_TERM_BYTES;
        }
        for (i = 0U; i < size; ++i) {
            terms[count][i] =
                (char)tolower((unsigned char)begin[i]);
        }
        terms[count][size] = '\0';
        ++count;
    }
    return count;
}

static uint64_t group_number_for_entry(const news_group *group,
                                       size_t entry_index)
{
    size_t i;

    if (group == NULL) {
        return 0U;
    }
    for (i = 0U; i < group->member_count; ++i) {
        if (group->members[i].entry_index == entry_index) {
            return group->members[i].number;
        }
    }
    return 0U;
}

size_t lh_news_search(lh_news_store *store,
                      const char *group_name,
                      const char *query,
                      lh_news_search_hit *out,
                      size_t capacity)
{
    char terms[LH_NEWS_MAX_QUERY_TERMS][NEWS_QUERY_TERM_BYTES + 1U];
    const news_group *group = NULL;
    size_t query_size;
    size_t term_count;
    size_t total = 0U;
    size_t i;

    if (store == NULL || query == NULL ||
        (capacity != 0U && out == NULL)) {
        errno = EINVAL;
        return 0U;
    }
    query_size = bounded_string_size(query, LH_NEWS_MAX_QUERY_BYTES);
    if (query_size > LH_NEWS_MAX_QUERY_BYTES) {
        errno = EINVAL;
        return 0U;
    }
    if (group_name != NULL) {
        group = find_group_const(store, group_name);
        if (group == NULL) {
            return 0U;
        }
    }
    term_count = parse_query(query, terms);
    if (term_count == 0U) {
        return 0U;
    }
    for (i = 0U; i < store->entry_count; ++i) {
        const news_entry *entry = &store->entries[i];
        unsigned char *raw;
        const char *body;
        size_t term;
        uint64_t number;

        if (!entry_available(entry)) {
            continue;
        }
        number = group_number_for_entry(group, i);
        if (group != NULL && number == 0U) {
            continue;
        }
        if (read_entry_raw(store, entry, &raw) != 0) {
            return total;
        }
        body = (const char *)raw + entry->body_offset;
        for (term = 0U; term < term_count; ++term) {
            if (!ascii_contains_ci(entry->subject, terms[term]) &&
                !ascii_contains_ci(entry->from, terms[term]) &&
                !ascii_contains_ci(body, terms[term])) {
                break;
            }
        }
        free(raw);
        if (term != term_count) {
            continue;
        }
        if (total < capacity) {
            out[total].id = entry->id;
            out[total].thread_id = entry->thread_id;
            out[total].number = number;
            out[total].group = group == NULL ? NULL : group->name;
            out[total].subject = entry->subject;
            out[total].from = entry->from;
            out[total].message_id = entry->message_id;
        }
        ++total;
    }
    return total;
}

static uint32_t entry_state_flags(const news_entry *entry)
{
    uint32_t flags = 0U;

    if (entry->tombstoned) {
        flags |= NEWS_FLAG_TOMBSTONED;
    }
    if (entry->expired) {
        flags |= NEWS_FLAG_EXPIRED;
    }
    return flags;
}

static int append_entry_state(lh_news_store *store,
                              news_entry *entry,
                              int64_t expires_at,
                              uint32_t flags)
{
    if (append_record(store, NEWS_RECORD_STATE, flags, entry->id,
                      0, expires_at, NULL, 0U, NULL) != 0) {
        return -1;
    }
    entry->expires_at = expires_at;
    entry->tombstoned =
        (flags & NEWS_FLAG_TOMBSTONED) != 0U;
    entry->expired =
        (flags & NEWS_FLAG_EXPIRED) != 0U;
    return 0;
}

int lh_news_tombstone(lh_news_store *store, uint64_t id)
{
    news_entry *entry;
    uint32_t flags;

    if (store == NULL || id == 0U) {
        errno = EINVAL;
        return -1;
    }
    entry = find_entry(store, id);
    if (entry == NULL) {
        return 0;
    }
    if (entry->tombstoned) {
        return 1;
    }
    flags = entry_state_flags(entry) | NEWS_FLAG_TOMBSTONED;
    return append_entry_state(store, entry, entry->expires_at, flags) == 0 ?
           1 : -1;
}

int lh_news_set_expiry(lh_news_store *store,
                       uint64_t id,
                       int64_t expires_at)
{
    news_entry *entry;
    uint32_t flags;

    if (store == NULL || id == 0U) {
        errno = EINVAL;
        return -1;
    }
    entry = find_entry(store, id);
    if (entry == NULL) {
        return 0;
    }
    flags = entry_state_flags(entry);
    if (expires_at <= 0) {
        flags &= ~NEWS_FLAG_EXPIRED;
    }
    return append_entry_state(store, entry, expires_at, flags) == 0 ?
           1 : -1;
}

int lh_news_expire(lh_news_store *store,
                   int64_t now,
                   size_t *expired_out)
{
    size_t expired = 0U;
    size_t i;

    if (store == NULL) {
        errno = EINVAL;
        return -1;
    }
    for (i = 0U; i < store->entry_count; ++i) {
        news_entry *entry = &store->entries[i];

        if (!entry->expired && entry->expires_at > 0 &&
            entry->expires_at <= now) {
            uint32_t flags =
                entry_state_flags(entry) | NEWS_FLAG_EXPIRED;

            if (append_entry_state(store, entry, entry->expires_at,
                                   flags) != 0) {
                return -1;
            }
            ++expired;
        }
    }
    if (expired_out != NULL) {
        *expired_out = expired;
    }
    return 0;
}

static void output_append(output_buffer *output,
                          const void *data,
                          size_t size)
{
    if (output->overflow) {
        return;
    }
    if (size > output->capacity - output->size) {
        output->overflow = 1;
        return;
    }
    if (size != 0U) {
        memcpy(output->data + output->size, data, size);
    }
    output->size += size;
}

static void output_text(output_buffer *output, const char *text)
{
    output_append(output, text, strlen(text));
}

static void output_format(output_buffer *output,
                          const char *format,
                          ...)
{
    va_list arguments;
    int count;
    size_t remaining;

    if (output->overflow) {
        return;
    }
    remaining = output->capacity - output->size;
    va_start(arguments, format);
    count = vsnprintf(output->data + output->size,
                      remaining, format, arguments);
    va_end(arguments);
    if (count < 0 || (size_t)count >= remaining) {
        output->overflow = 1;
        return;
    }
    output->size += (size_t)count;
}

static void output_dot_stuffed(output_buffer *output,
                               const unsigned char *data,
                               size_t size)
{
    size_t position = 0U;
    int line_start = 1;

    while (position < size) {
        unsigned char byte = data[position];

        if (line_start && byte == '.') {
            output_text(output, ".");
        }
        if (byte == '\r') {
            if (position + 1U < size &&
                data[position + 1U] == '\n') {
                ++position;
            }
            output_text(output, "\r\n");
            line_start = 1;
        } else if (byte == '\n') {
            output_text(output, "\r\n");
            line_start = 1;
        } else {
            output_append(output, &byte, 1U);
            line_start = 0;
        }
        ++position;
    }
    if (!line_start) {
        output_text(output, "\r\n");
    }
    output_text(output, ".\r\n");
}

static int copy_protocol_reply(const output_buffer *output,
                               char *reply,
                               size_t reply_capacity,
                               size_t *reply_size)
{
    if (output->overflow || output->size > reply_capacity) {
        if (reply_capacity != 0U) {
            reply[0] = '\0';
        }
        *reply_size = 0U;
        errno = EMSGSIZE;
        return -1;
    }
    if (output->size != 0U) {
        memcpy(reply, output->data, output->size);
    }
    if (output->size < reply_capacity) {
        reply[output->size] = '\0';
    }
    *reply_size = output->size;
    return 0;
}

static int safe_hostname(const char *hostname, size_t size)
{
    size_t i;

    if (size == 0U || size > 255U) {
        return 0;
    }
    for (i = 0U; i < size; ++i) {
        unsigned char byte = (unsigned char)hostname[i];

        if (byte <= 0x20U || byte == 0x7fU) {
            return 0;
        }
    }
    return 1;
}

int lh_nntp_open(lh_nntp_session **out,
                 const lh_nntp_options *options,
                 char *reply,
                 size_t reply_capacity,
                 size_t *reply_size)
{
    lh_nntp_session *session;
    size_t hostname_size;
    int count;

    if (out == NULL || options == NULL ||
        options->hostname == NULL || options->store == NULL ||
        options->posting_enabled != 0 ||
        reply == NULL || reply_capacity == 0U ||
        reply_size == NULL) {
        errno = EINVAL;
        return -1;
    }
    *out = NULL;
    *reply_size = 0U;
    hostname_size = bounded_string_size(options->hostname, 255U);
    if (!safe_hostname(options->hostname, hostname_size)) {
        errno = EINVAL;
        return -1;
    }
    session = calloc(1U, sizeof(*session));
    if (session == NULL) {
        return -1;
    }
    session->store = options->store;
    memcpy(session->hostname, options->hostname, hostname_size + 1U);
    session->state = LH_NNTP_STATE_READER;
    count = snprintf(reply, reply_capacity,
                     "201 %s Lighthouse96 news ready - no posting\r\n",
                     session->hostname);
    if (count < 0 || (size_t)count >= reply_capacity) {
        free(session);
        errno = EMSGSIZE;
        return -1;
    }
    *reply_size = (size_t)count;
    *out = session;
    return 0;
}

void lh_nntp_close(lh_nntp_session *session)
{
    free(session);
}

lh_nntp_state lh_nntp_get_state(const lh_nntp_session *session)
{
    return session == NULL ? LH_NNTP_STATE_CLOSED : session->state;
}

static int command_copy(const void *line,
                        size_t line_size,
                        char command[LH_NEWS_MAX_COMMAND_LINE_BYTES + 1U])
{
    const unsigned char *bytes = line;
    size_t size;

    if (line == NULL || line_size < 2U ||
        bytes[line_size - 2U] != '\r' ||
        bytes[line_size - 1U] != '\n') {
        errno = EINVAL;
        return -1;
    }
    if (line_size > LH_NEWS_MAX_COMMAND_LINE_BYTES) {
        return 1;
    }
    size = line_size - 2U;
    if (memchr(bytes, '\0', size) != NULL ||
        memchr(bytes, '\r', size) != NULL ||
        memchr(bytes, '\n', size) != NULL) {
        return 1;
    }
    memcpy(command, bytes, size);
    command[size] = '\0';
    return 0;
}

static char *split_command(char *line, char **argument_out)
{
    char *cursor = line;

    while (*cursor != '\0' &&
           !isspace((unsigned char)*cursor)) {
        ++cursor;
    }
    if (*cursor == '\0') {
        *argument_out = cursor;
        return line;
    }
    *cursor++ = '\0';
    while (*cursor != '\0' &&
           isspace((unsigned char)*cursor)) {
        ++cursor;
    }
    *argument_out = cursor;
    return line;
}

static int argument_is_single(const char *argument)
{
    const char *cursor;

    if (*argument == '\0') {
        return 0;
    }
    for (cursor = argument; *cursor != '\0'; ++cursor) {
        if (isspace((unsigned char)*cursor)) {
            return 0;
        }
    }
    return 1;
}

static int parse_u64(const char *text, uint64_t *value_out)
{
    uint64_t value = 0U;
    const unsigned char *cursor =
        (const unsigned char *)text;

    if (*cursor == '\0') {
        return 0;
    }
    while (*cursor != '\0') {
        unsigned int digit;

        if (!isdigit(*cursor)) {
            return 0;
        }
        digit = (unsigned int)(*cursor - (unsigned char)'0');
        if (value > (UINT64_MAX - digit) / 10U) {
            return 0;
        }
        value = value * 10U + digit;
        ++cursor;
    }
    if (value == 0U) {
        return 0;
    }
    *value_out = value;
    return 1;
}

static const group_member *find_group_number(const lh_news_store *store,
                                             const news_group *group,
                                             uint64_t number)
{
    size_t i;

    for (i = 0U; i < group->member_count; ++i) {
        if (group->members[i].number == number &&
            entry_available(
                &store->entries[group->members[i].entry_index])) {
            return &group->members[i];
        }
    }
    return NULL;
}

static uint64_t number_in_named_group(const lh_news_store *store,
                                      const char *group_name,
                                      size_t entry_index)
{
    const news_group *group =
        find_group_const(store, group_name);

    return group_number_for_entry(group, entry_index);
}

static int select_article(lh_nntp_session *session,
                          const char *argument,
                          const news_entry **entry_out,
                          uint64_t *number_out,
                          int *by_message_id_out)
{
    const news_group *group;

    *by_message_id_out = 0;
    if (*argument == '\0') {
        const group_member *member;

        if (session->current_group[0] == '\0') {
            return 412;
        }
        if (session->current_number == 0U) {
            return 420;
        }
        group = find_group_const(session->store,
                                 session->current_group);
        member = group == NULL ? NULL :
                 find_group_number(session->store, group,
                                   session->current_number);
        if (member == NULL) {
            return 420;
        }
        *entry_out = &session->store->entries[member->entry_index];
        *number_out = member->number;
        return 0;
    }
    if (!argument_is_single(argument)) {
        return 501;
    }
    if (argument[0] == '<') {
        const news_entry *entry =
            find_message_id_const(session->store, argument);
        size_t entry_index;

        *by_message_id_out = 1;
        if (entry == NULL || !entry_available(entry)) {
            return 430;
        }
        entry_index =
            (size_t)(entry - session->store->entries);
        *entry_out = entry;
        *number_out = session->current_group[0] == '\0' ?
                      0U :
                      number_in_named_group(session->store,
                                            session->current_group,
                                            entry_index);
        return 0;
    }
    {
        uint64_t number;
        const group_member *member;

        if (session->current_group[0] == '\0') {
            return 412;
        }
        if (!parse_u64(argument, &number)) {
            return 501;
        }
        group = find_group_const(session->store,
                                 session->current_group);
        member = group == NULL ? NULL :
                 find_group_number(session->store, group, number);
        if (member == NULL) {
            return 423;
        }
        *entry_out =
            &session->store->entries[member->entry_index];
        *number_out = number;
        session->current_number = number;
        return 0;
    }
}

static void protocol_error(output_buffer *output, int code)
{
    switch (code) {
    case 412:
        output_text(output, "412 No newsgroup selected\r\n");
        break;
    case 420:
        output_text(output, "420 No current article selected\r\n");
        break;
    case 423:
        output_text(output, "423 No such article number\r\n");
        break;
    case 430:
        output_text(output, "430 No such article\r\n");
        break;
    default:
        output_text(output, "501 Command syntax error\r\n");
        break;
    }
}

static void command_list(lh_nntp_session *session,
                         const char *argument,
                         output_buffer *output)
{
    size_t i;

    if (*argument != '\0' && !ascii_equal_ci(argument, "ACTIVE")) {
        output_text(output, "501 Unsupported LIST argument\r\n");
        return;
    }
    output_text(output, "215 List of newsgroups follows\r\n");
    for (i = 0U; i < session->store->group_count; ++i) {
        lh_news_group_stats stats;

        calculate_group_stats(session->store,
                              &session->store->groups[i], &stats);
        output_format(output, "%s %llu %llu n\r\n", stats.name,
                      (unsigned long long)stats.high,
                      (unsigned long long)stats.low);
    }
    output_text(output, ".\r\n");
}

static void command_group(lh_nntp_session *session,
                          const char *argument,
                          output_buffer *output)
{
    const news_group *group;
    lh_news_group_stats stats;

    if (!argument_is_single(argument) ||
        strlen(argument) > LH_NEWS_MAX_GROUP_BYTES) {
        output_text(output, "501 Command syntax error\r\n");
        return;
    }
    group = find_group_const(session->store, argument);
    if (group == NULL) {
        output_text(output, "411 No such newsgroup\r\n");
        return;
    }
    calculate_group_stats(session->store, group, &stats);
    memcpy(session->current_group, argument, strlen(argument) + 1U);
    session->current_number = stats.low;
    output_format(output, "211 %llu %llu %llu %s\r\n",
                  (unsigned long long)stats.count,
                  (unsigned long long)stats.low,
                  (unsigned long long)stats.high, stats.name);
}

static void command_listgroup(lh_nntp_session *session,
                              const char *argument,
                              output_buffer *output)
{
    const news_group *group;
    lh_news_group_stats stats;
    size_t i;

    if (*argument != '\0') {
        if (!argument_is_single(argument) ||
            strlen(argument) > LH_NEWS_MAX_GROUP_BYTES) {
            output_text(output, "501 Command syntax error\r\n");
            return;
        }
        group = find_group_const(session->store, argument);
        if (group == NULL) {
            output_text(output, "411 No such newsgroup\r\n");
            return;
        }
        memcpy(session->current_group, argument,
               strlen(argument) + 1U);
    } else {
        if (session->current_group[0] == '\0') {
            output_text(output, "412 No newsgroup selected\r\n");
            return;
        }
        group = find_group_const(session->store,
                                 session->current_group);
    }
    calculate_group_stats(session->store, group, &stats);
    session->current_number = stats.low;
    output_format(output, "211 %llu %llu %llu %s\r\n",
                  (unsigned long long)stats.count,
                  (unsigned long long)stats.low,
                  (unsigned long long)stats.high, stats.name);
    for (i = 0U; i < group->member_count; ++i) {
        const news_entry *entry =
            &session->store->entries[group->members[i].entry_index];

        if (entry_available(entry)) {
            output_format(output, "%llu\r\n",
                          (unsigned long long)
                              group->members[i].number);
        }
    }
    output_text(output, ".\r\n");
}

static void command_article(lh_nntp_session *session,
                            const char *command,
                            const char *argument,
                            output_buffer *output)
{
    const news_entry *entry = NULL;
    uint64_t number = 0U;
    int by_message_id;
    int selected =
        select_article(session, argument, &entry,
                       &number, &by_message_id);
    unsigned char *raw;

    (void)by_message_id;
    if (selected != 0) {
        protocol_error(output, selected);
        return;
    }
    if (ascii_equal_ci(command, "STAT")) {
        output_format(output, "223 %llu %s\r\n",
                      (unsigned long long)number,
                      entry->message_id);
        return;
    }
    if (read_entry_raw(session->store, entry, &raw) != 0) {
        output_text(output, "503 Internal archive error\r\n");
        return;
    }
    if (ascii_equal_ci(command, "ARTICLE")) {
        output_format(output, "220 %llu %s article follows\r\n",
                      (unsigned long long)number,
                      entry->message_id);
        output_dot_stuffed(output, raw, entry->raw_size);
    } else if (ascii_equal_ci(command, "HEAD")) {
        size_t header_size = entry->body_offset;

        while (header_size != 0U &&
               (raw[header_size - 1U] == '\r' ||
                raw[header_size - 1U] == '\n')) {
            --header_size;
        }
        output_format(output, "221 %llu %s headers follow\r\n",
                      (unsigned long long)number,
                      entry->message_id);
        output_dot_stuffed(output, raw, header_size);
    } else {
        output_format(output, "222 %llu %s body follows\r\n",
                      (unsigned long long)number,
                      entry->message_id);
        output_dot_stuffed(output, raw + entry->body_offset,
                           entry->raw_size - entry->body_offset);
    }
    free(raw);
}

static void command_move(lh_nntp_session *session,
                         int direction,
                         output_buffer *output)
{
    const news_group *group;
    size_t i;
    const group_member *selected = NULL;

    if (session->current_group[0] == '\0') {
        output_text(output, "412 No newsgroup selected\r\n");
        return;
    }
    if (session->current_number == 0U) {
        output_text(output, "420 No current article selected\r\n");
        return;
    }
    group = find_group_const(session->store,
                             session->current_group);
    for (i = 0U; i < group->member_count; ++i) {
        const group_member *member = &group->members[i];
        const news_entry *entry =
            &session->store->entries[member->entry_index];

        if (!entry_available(entry)) {
            continue;
        }
        if (direction > 0 &&
            member->number > session->current_number) {
            selected = member;
            break;
        }
        if (direction < 0 &&
            member->number < session->current_number) {
            selected = member;
        }
    }
    if (selected == NULL) {
        output_text(output,
                    direction > 0 ?
                    "421 No next article in this group\r\n" :
                    "422 No previous article in this group\r\n");
        return;
    }
    session->current_number = selected->number;
    output_format(
        output, "223 %llu %s\r\n",
        (unsigned long long)selected->number,
        session->store->entries[selected->entry_index].message_id);
}

static int parse_range(const char *argument,
                       uint64_t current,
                       uint64_t *low_out,
                       uint64_t *high_out)
{
    const char *dash;
    char low_text[32U];
    size_t low_size;

    if (*argument == '\0') {
        if (current == 0U) {
            return 420;
        }
        *low_out = current;
        *high_out = current;
        return 0;
    }
    if (!argument_is_single(argument)) {
        return 501;
    }
    dash = strchr(argument, '-');
    if (dash == NULL) {
        if (!parse_u64(argument, low_out)) {
            return 501;
        }
        *high_out = *low_out;
        return 0;
    }
    if (strchr(dash + 1U, '-') != NULL) {
        return 501;
    }
    low_size = (size_t)(dash - argument);
    if (low_size == 0U || low_size >= sizeof(low_text)) {
        return 501;
    }
    memcpy(low_text, argument, low_size);
    low_text[low_size] = '\0';
    if (!parse_u64(low_text, low_out) ||
        !parse_u64(dash + 1U, high_out) ||
        *high_out < *low_out) {
        return 501;
    }
    if (*high_out - *low_out >= LH_NEWS_MAX_XOVER_ARTICLES) {
        return 502;
    }
    return 0;
}

static void output_overview_field(output_buffer *output,
                                  const char *text)
{
    const unsigned char *cursor =
        (const unsigned char *)text;

    while (*cursor != '\0') {
        unsigned char byte = *cursor++;

        if (byte == '\t' || byte == '\r' || byte == '\n' ||
            byte < 0x20U || byte == 0x7fU) {
            byte = ' ';
        }
        output_append(output, &byte, 1U);
    }
}

static size_t article_body_lines(lh_news_store *store,
                                 const news_entry *entry)
{
    unsigned char *raw;
    size_t lines = 0U;
    size_t i;

    if (read_entry_raw(store, entry, &raw) != 0) {
        return 0U;
    }
    for (i = entry->body_offset; i < entry->raw_size; ++i) {
        if (raw[i] == '\n') {
            ++lines;
        }
    }
    if (entry->raw_size > entry->body_offset &&
        raw[entry->raw_size - 1U] != '\n') {
        ++lines;
    }
    free(raw);
    return lines;
}

static void command_xover(lh_nntp_session *session,
                          const char *argument,
                          output_buffer *output)
{
    const news_group *group;
    uint64_t low;
    uint64_t high;
    int range_result;
    size_t i;

    if (session->current_group[0] == '\0') {
        output_text(output, "412 No newsgroup selected\r\n");
        return;
    }
    range_result = parse_range(argument, session->current_number,
                               &low, &high);
    if (range_result != 0) {
        if (range_result == 420) {
            protocol_error(output, range_result);
        } else if (range_result == 502) {
            output_text(output, "502 XOVER range is too large\r\n");
        } else {
            output_text(output, "501 Command syntax error\r\n");
        }
        return;
    }
    group = find_group_const(session->store,
                             session->current_group);
    output_text(output, "224 Overview information follows\r\n");
    for (i = 0U; i < group->member_count; ++i) {
        const group_member *member = &group->members[i];
        const news_entry *entry =
            &session->store->entries[member->entry_index];
        size_t lines;

        if (member->number < low || member->number > high ||
            !entry_available(entry)) {
            continue;
        }
        lines = article_body_lines(session->store, entry);
        output_format(output, "%llu\t",
                      (unsigned long long)member->number);
        output_overview_field(output, entry->subject);
        output_text(output, "\t");
        output_overview_field(output, entry->from);
        output_text(output, "\t");
        output_overview_field(output, entry->date);
        output_text(output, "\t");
        output_overview_field(output, entry->message_id);
        output_text(output, "\t");
        output_overview_field(output, entry->references);
        output_format(output, "\t%llu\t%llu\r\n",
                      (unsigned long long)entry->raw_size,
                      (unsigned long long)lines);
    }
    output_text(output, ".\r\n");
}

int lh_nntp_feed(lh_nntp_session *session,
                 const void *line,
                 size_t line_size,
                 char *reply,
                 size_t reply_capacity,
                 size_t *reply_size,
                 lh_nntp_action *action)
{
    char command_line[LH_NEWS_MAX_COMMAND_LINE_BYTES + 1U];
    char *argument;
    char *command;
    char *temporary;
    output_buffer output;
    int copy_result;

    if (session == NULL || reply == NULL ||
        reply_capacity == 0U || reply_size == NULL ||
        action == NULL) {
        errno = EINVAL;
        return -1;
    }
    *reply_size = 0U;
    *action = LH_NNTP_ACTION_NONE;
    if (session->state == LH_NNTP_STATE_CLOSED) {
        errno = EPIPE;
        return -1;
    }
    copy_result = command_copy(line, line_size, command_line);
    if (copy_result < 0) {
        return -1;
    }
    if (reply_capacity > NEWS_MAX_PROTOCOL_OUTPUT) {
        errno = EINVAL;
        return -1;
    }
    temporary = malloc(reply_capacity);
    if (temporary == NULL) {
        return -1;
    }
    output.data = temporary;
    output.size = 0U;
    output.capacity = reply_capacity;
    output.overflow = 0;
    if (copy_result > 0) {
        output_text(&output, "500 Command line too long\r\n");
        goto finished;
    }
    command = split_command(command_line, &argument);
    if (ascii_equal_ci(command, "MODE")) {
        if (!ascii_equal_ci(argument, "READER")) {
            output_text(&output, "501 MODE READER expected\r\n");
        } else {
            output_format(&output,
                          "201 %s Lighthouse96 reader mode - no posting\r\n",
                          session->hostname);
        }
    } else if (ascii_equal_ci(command, "LIST")) {
        command_list(session, argument, &output);
    } else if (ascii_equal_ci(command, "GROUP")) {
        command_group(session, argument, &output);
    } else if (ascii_equal_ci(command, "LISTGROUP")) {
        command_listgroup(session, argument, &output);
    } else if (ascii_equal_ci(command, "ARTICLE") ||
               ascii_equal_ci(command, "HEAD") ||
               ascii_equal_ci(command, "BODY") ||
               ascii_equal_ci(command, "STAT")) {
        command_article(session, command, argument, &output);
    } else if (ascii_equal_ci(command, "NEXT")) {
        if (*argument != '\0') {
            output_text(&output, "501 Command syntax error\r\n");
        } else {
            command_move(session, 1, &output);
        }
    } else if (ascii_equal_ci(command, "LAST")) {
        if (*argument != '\0') {
            output_text(&output, "501 Command syntax error\r\n");
        } else {
            command_move(session, -1, &output);
        }
    } else if (ascii_equal_ci(command, "XOVER")) {
        command_xover(session, argument, &output);
    } else if (ascii_equal_ci(command, "POST")) {
        if (*argument != '\0') {
            output_text(&output, "501 Command syntax error\r\n");
        } else {
            output_text(&output, "440 Posting not permitted\r\n");
        }
    } else if (ascii_equal_ci(command, "QUIT")) {
        if (*argument != '\0') {
            output_text(&output, "501 Command syntax error\r\n");
        } else {
            output_text(&output, "205 Closing connection\r\n");
            session->state = LH_NNTP_STATE_CLOSED;
            *action = LH_NNTP_ACTION_QUIT;
        }
    } else {
        output_text(&output, "500 Command not recognized\r\n");
    }

finished:
    copy_result = copy_protocol_reply(&output, reply, reply_capacity,
                                      reply_size);
    free(temporary);
    return copy_result;
}
