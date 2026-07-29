#define _POSIX_C_SOURCE 200809L

#include "lh_watch.h"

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

#define WATCH_HEADER_BYTES 20U
#define WATCH_FORMAT_VERSION 1U
#define WATCH_RECORD_UPSERT 1U
#define WATCH_RECORD_DELETE 2U
#define WATCH_MAX_PAYLOAD_BYTES \
    (LH_WATCH_MAX_TEXT_BYTES + LH_WATCH_MAX_URL_BYTES + \
     LH_WATCH_MAX_USER_BYTES + LH_WATCH_MAX_LAST_MODIFIED_BYTES + \
     LH_WATCH_MAX_TITLE_BYTES + 128U)
#define WATCH_DIFF_LOOKAHEAD 8U

typedef struct {
    uint64_t id;
    char *user_id;
    char *url;
    lh_watch_interval interval;
    int64_t next_due;
    int64_t last_checked;
    char *last_modified;
    uint64_t last_body_hash;
    char *last_title;
    uint64_t normalized_hash;
    char *normalized_text;
} watch_item;

struct lh_watch {
    int fd;
    char *path;
    watch_item **items;
    size_t count;
    size_t capacity;
    size_t max_subscriptions;
    uint64_t next_id;
    lh_watch_stats stats;
};

typedef struct {
    unsigned char *data;
    size_t length;
    size_t capacity;
} byte_builder;

typedef struct {
    const unsigned char *data;
    size_t length;
    size_t offset;
} byte_reader;

typedef struct {
    char *text;
    char *line_storage;
    char **lines;
    size_t line_count;
} normalized_text;

static void put_u16(unsigned char *output, uint16_t value)
{
    output[0] = (unsigned char)(value & UINT16_C(0xff));
    output[1] = (unsigned char)((value >> 8) & UINT16_C(0xff));
}

static void put_u32(unsigned char *output, uint32_t value)
{
    output[0] = (unsigned char)(value & UINT32_C(0xff));
    output[1] = (unsigned char)((value >> 8) & UINT32_C(0xff));
    output[2] = (unsigned char)((value >> 16) & UINT32_C(0xff));
    output[3] = (unsigned char)((value >> 24) & UINT32_C(0xff));
}

static void put_u64(unsigned char *output, uint64_t value)
{
    unsigned int index;

    for (index = 0U; index < 8U; ++index) {
        output[index] =
            (unsigned char)((value >> (index * 8U)) & UINT64_C(0xff));
    }
}

static uint16_t get_u16(const unsigned char *input)
{
    return (uint16_t)((uint16_t)input[0] |
                      (uint16_t)((uint16_t)input[1] << 8));
}

static uint32_t get_u32(const unsigned char *input)
{
    return (uint32_t)input[0] |
           ((uint32_t)input[1] << 8) |
           ((uint32_t)input[2] << 16) |
           ((uint32_t)input[3] << 24);
}

static uint64_t get_u64(const unsigned char *input)
{
    uint64_t value = 0U;
    unsigned int index;

    for (index = 0U; index < 8U; ++index) {
        value |= (uint64_t)input[index] << (index * 8U);
    }
    return value;
}

static uint32_t checksum_start(uint16_t type)
{
    uint32_t hash = UINT32_C(2166136261);

    hash ^= (uint32_t)(type & UINT16_C(0xff));
    hash *= UINT32_C(16777619);
    hash ^= (uint32_t)((type >> 8) & UINT16_C(0xff));
    hash *= UINT32_C(16777619);
    return hash;
}

static uint32_t checksum_add(uint32_t hash,
                             const unsigned char *data,
                             size_t length)
{
    size_t index;

    for (index = 0U; index < length; ++index) {
        hash ^= (uint32_t)data[index];
        hash *= UINT32_C(16777619);
    }
    return hash;
}

static uint64_t stable_hash(const char *text)
{
    uint64_t hash = UINT64_C(1469598103934665603);
    const unsigned char *cursor = (const unsigned char *)text;

    while (*cursor != '\0') {
        hash ^= (uint64_t)*cursor;
        hash *= UINT64_C(1099511628211);
        ++cursor;
    }
    return hash;
}

static char *duplicate_string(const char *value)
{
    size_t length;
    char *copy;

    if (value == NULL) {
        return NULL;
    }
    length = strlen(value);
    copy = malloc(length + 1U);
    if (copy != NULL) {
        memcpy(copy, value, length + 1U);
    }
    return copy;
}

static int string_is_bounded(const char *value, size_t maximum)
{
    return value != NULL && strnlen(value, maximum + 1U) <= maximum;
}

static int user_is_valid(const char *user_id)
{
    size_t index;
    size_t length;

    if (!string_is_bounded(user_id, LH_WATCH_MAX_USER_BYTES)) {
        return 0;
    }
    length = strlen(user_id);
    if (length == 0U) {
        return 0;
    }
    for (index = 0U; index < length; ++index) {
        unsigned char byte = (unsigned char)user_id[index];
        if (byte < 0x21U || byte == 0x7fU) {
            return 0;
        }
    }
    return 1;
}

static int starts_with_http(const char *url)
{
    static const char prefix[] = "http://";
    size_t index;

    for (index = 0U; index < sizeof(prefix) - 1U; ++index) {
        if (url[index] == '\0' ||
            tolower((unsigned char)url[index]) != prefix[index]) {
            return 0;
        }
    }
    return 1;
}

static int url_is_valid(const char *url)
{
    size_t index;
    size_t length;

    if (!string_is_bounded(url, LH_WATCH_MAX_URL_BYTES) ||
        !starts_with_http(url)) {
        return 0;
    }
    length = strlen(url);
    if (length <= sizeof("http://") - 1U) {
        return 0;
    }
    for (index = 0U; index < length; ++index) {
        unsigned char byte = (unsigned char)url[index];
        if (byte < 0x21U || byte == 0x7fU) {
            return 0;
        }
    }
    return 1;
}

static int interval_is_valid(lh_watch_interval interval)
{
    return interval == LH_WATCH_IMMEDIATE ||
           interval == LH_WATCH_DAILY ||
           interval == LH_WATCH_WEEKLY;
}

static int64_t next_check_time(lh_watch_interval interval, int64_t checked_at)
{
    int64_t seconds;

    if (interval == LH_WATCH_IMMEDIATE) {
        seconds = LH_WATCH_IMMEDIATE_SECONDS;
    } else if (interval == LH_WATCH_DAILY) {
        seconds = LH_WATCH_DAILY_SECONDS;
    } else {
        seconds = LH_WATCH_WEEKLY_SECONDS;
    }
    if (checked_at > INT64_MAX - seconds) {
        return INT64_MAX;
    }
    return checked_at + seconds;
}

static void item_free(watch_item *item)
{
    if (item == NULL) {
        return;
    }
    free(item->user_id);
    free(item->url);
    free(item->last_modified);
    free(item->last_title);
    free(item->normalized_text);
    free(item);
}

static watch_item *item_clone(const watch_item *source)
{
    watch_item *copy = calloc(1U, sizeof(*copy));

    if (copy == NULL) {
        return NULL;
    }
    *copy = *source;
    copy->user_id = duplicate_string(source->user_id);
    copy->url = duplicate_string(source->url);
    copy->last_modified = duplicate_string(source->last_modified);
    copy->last_title = duplicate_string(source->last_title);
    copy->normalized_text = duplicate_string(source->normalized_text);
    if (copy->user_id == NULL || copy->url == NULL ||
        copy->last_modified == NULL || copy->last_title == NULL ||
        (source->normalized_text != NULL &&
         copy->normalized_text == NULL)) {
        item_free(copy);
        return NULL;
    }
    return copy;
}

static ssize_t item_index_by_id(const lh_watch *watch, uint64_t id)
{
    size_t index;

    for (index = 0U; index < watch->count; ++index) {
        if (watch->items[index]->id == id) {
            return (ssize_t)index;
        }
    }
    return -1;
}

static lh_watch_result ensure_capacity(lh_watch *watch, size_t needed)
{
    watch_item **resized;
    size_t capacity;

    if (needed <= watch->capacity) {
        return LH_WATCH_OK;
    }
    capacity = watch->capacity == 0U ? 16U : watch->capacity;
    while (capacity < needed) {
        if (capacity > SIZE_MAX / 2U) {
            return LH_WATCH_NO_MEMORY;
        }
        capacity *= 2U;
    }
    if (capacity > watch->max_subscriptions) {
        capacity = watch->max_subscriptions;
    }
    if (capacity < needed || capacity > SIZE_MAX / sizeof(*watch->items)) {
        return LH_WATCH_LIMIT;
    }
    resized = realloc(watch->items, capacity * sizeof(*watch->items));
    if (resized == NULL) {
        return LH_WATCH_NO_MEMORY;
    }
    watch->items = resized;
    watch->capacity = capacity;
    return LH_WATCH_OK;
}

static void view_from_item(const watch_item *item,
                           lh_watch_subscription *view)
{
    view->id = item->id;
    view->user_id = item->user_id;
    view->url = item->url;
    view->interval = item->interval;
    view->next_due = item->next_due;
    view->last_checked = item->last_checked;
    view->last_modified = item->last_modified;
    view->last_body_hash = item->last_body_hash;
    view->last_title = item->last_title;
}

static int builder_reserve(byte_builder *builder, size_t extra)
{
    unsigned char *resized;
    size_t capacity;

    if (extra > SIZE_MAX - builder->length) {
        return 0;
    }
    if (builder->length + extra <= builder->capacity) {
        return 1;
    }
    capacity = builder->capacity == 0U ? 256U : builder->capacity;
    while (capacity < builder->length + extra) {
        if (capacity > SIZE_MAX / 2U) {
            capacity = builder->length + extra;
            break;
        }
        capacity *= 2U;
    }
    resized = realloc(builder->data, capacity);
    if (resized == NULL) {
        return 0;
    }
    builder->data = resized;
    builder->capacity = capacity;
    return 1;
}

static int builder_bytes(byte_builder *builder,
                         const void *data,
                         size_t length)
{
    if (!builder_reserve(builder, length)) {
        return 0;
    }
    memcpy(builder->data + builder->length, data, length);
    builder->length += length;
    return 1;
}

static int builder_u32(byte_builder *builder, uint32_t value)
{
    unsigned char bytes[4];

    put_u32(bytes, value);
    return builder_bytes(builder, bytes, sizeof(bytes));
}

static int builder_u64(byte_builder *builder, uint64_t value)
{
    unsigned char bytes[8];

    put_u64(bytes, value);
    return builder_bytes(builder, bytes, sizeof(bytes));
}

static int builder_string(byte_builder *builder, const char *value)
{
    size_t length = strlen(value);

    if (length > UINT32_MAX ||
        !builder_u32(builder, (uint32_t)length)) {
        return 0;
    }
    return builder_bytes(builder, value, length);
}

static int builder_nullable_string(byte_builder *builder, const char *value)
{
    if (value == NULL) {
        return builder_u32(builder, UINT32_MAX);
    }
    return builder_string(builder, value);
}

static int reader_bytes(byte_reader *reader, void *output, size_t length)
{
    if (length > reader->length - reader->offset) {
        return 0;
    }
    memcpy(output, reader->data + reader->offset, length);
    reader->offset += length;
    return 1;
}

static int reader_u32(byte_reader *reader, uint32_t *value)
{
    unsigned char bytes[4];

    if (!reader_bytes(reader, bytes, sizeof(bytes))) {
        return 0;
    }
    *value = get_u32(bytes);
    return 1;
}

static int reader_u64(byte_reader *reader, uint64_t *value)
{
    unsigned char bytes[8];

    if (!reader_bytes(reader, bytes, sizeof(bytes))) {
        return 0;
    }
    *value = get_u64(bytes);
    return 1;
}

static int reader_string(byte_reader *reader,
                         size_t maximum,
                         int nullable,
                         char **output)
{
    uint32_t encoded_length;
    size_t length;
    char *value;

    *output = NULL;
    if (!reader_u32(reader, &encoded_length)) {
        return 0;
    }
    if (nullable && encoded_length == UINT32_MAX) {
        return 1;
    }
    length = (size_t)encoded_length;
    if (length > maximum || length > reader->length - reader->offset) {
        return 0;
    }
    value = malloc(length + 1U);
    if (value == NULL) {
        return -1;
    }
    if (memchr(reader->data + reader->offset, '\0', length) != NULL) {
        free(value);
        return 0;
    }
    memcpy(value, reader->data + reader->offset, length);
    value[length] = '\0';
    reader->offset += length;
    *output = value;
    return 1;
}

static int make_upsert_payload(const watch_item *item, byte_builder *builder)
{
    return builder_u64(builder, item->id) &&
           builder_u32(builder, (uint32_t)item->interval) &&
           builder_u64(builder, (uint64_t)item->next_due) &&
           builder_u64(builder, (uint64_t)item->last_checked) &&
           builder_u64(builder, item->last_body_hash) &&
           builder_u64(builder, item->normalized_hash) &&
           builder_string(builder, item->user_id) &&
           builder_string(builder, item->url) &&
           builder_string(builder, item->last_modified) &&
           builder_string(builder, item->last_title) &&
           builder_nullable_string(builder, item->normalized_text);
}

static int write_all(int fd, const unsigned char *data, size_t length)
{
    size_t written = 0U;

    while (written < length) {
        ssize_t result = write(fd, data + written, length - written);
        if (result > 0) {
            written += (size_t)result;
        } else if (result < 0 && errno == EINTR) {
            continue;
        } else {
            return 0;
        }
    }
    return 1;
}

static int pread_all(int fd,
                     unsigned char *data,
                     size_t length,
                     off_t offset)
{
    size_t received = 0U;

    while (received < length) {
        ssize_t result = pread(fd, data + received, length - received,
                               offset + (off_t)received);
        if (result > 0) {
            received += (size_t)result;
        } else if (result < 0 && errno == EINTR) {
            continue;
        } else {
            return 0;
        }
    }
    return 1;
}

static lh_watch_result append_record_fd(int fd,
                                        uint16_t type,
                                        const unsigned char *payload,
                                        size_t payload_length)
{
    unsigned char header[WATCH_HEADER_BYTES];
    uint32_t checksum;
    off_t start;

    if (payload_length > UINT32_MAX) {
        return LH_WATCH_INVALID;
    }
    start = lseek(fd, 0, SEEK_END);
    if (start < 0) {
        return LH_WATCH_IO_ERROR;
    }
    memcpy(header, "LHW1", 4U);
    put_u16(header + 4U, WATCH_FORMAT_VERSION);
    put_u16(header + 6U, type);
    put_u32(header + 8U, (uint32_t)payload_length);
    checksum = checksum_add(checksum_start(type), payload, payload_length);
    put_u32(header + 12U, checksum);
    put_u32(header + 16U, 0U);

    if (!write_all(fd, header, sizeof(header)) ||
        !write_all(fd, payload, payload_length) ||
        fdatasync(fd) != 0) {
        int saved_errno = errno;
        int truncate_result = ftruncate(fd, start);
        int sync_result = fdatasync(fd);
        (void)truncate_result;
        (void)sync_result;
        errno = saved_errno;
        return LH_WATCH_IO_ERROR;
    }
    return LH_WATCH_OK;
}

static lh_watch_result append_upsert_fd(int fd, const watch_item *item)
{
    byte_builder builder = {0};
    lh_watch_result result;

    if (!make_upsert_payload(item, &builder)) {
        free(builder.data);
        return LH_WATCH_NO_MEMORY;
    }
    result = append_record_fd(fd, WATCH_RECORD_UPSERT,
                              builder.data, builder.length);
    free(builder.data);
    return result;
}

static lh_watch_result append_delete(lh_watch *watch,
                                     uint64_t id,
                                     const char *user_id)
{
    byte_builder builder = {0};
    lh_watch_result result;

    if (!builder_u64(&builder, id) ||
        !builder_string(&builder, user_id)) {
        free(builder.data);
        return LH_WATCH_NO_MEMORY;
    }
    result = append_record_fd(watch->fd, WATCH_RECORD_DELETE,
                              builder.data, builder.length);
    free(builder.data);
    if (result == LH_WATCH_OK) {
        ++watch->stats.appended_records;
    }
    return result;
}

static watch_item *decode_upsert(const unsigned char *payload,
                                 size_t payload_length,
                                 int *allocation_failed)
{
    byte_reader reader = {payload, payload_length, 0U};
    watch_item *item = calloc(1U, sizeof(*item));
    uint32_t encoded_interval;
    uint64_t encoded_time;
    int state;

    *allocation_failed = 0;
    if (item == NULL) {
        *allocation_failed = 1;
        return NULL;
    }
    if (!reader_u64(&reader, &item->id) ||
        !reader_u32(&reader, &encoded_interval) ||
        !reader_u64(&reader, &encoded_time)) {
        item_free(item);
        return NULL;
    }
    item->interval = (lh_watch_interval)encoded_interval;
    item->next_due = (int64_t)encoded_time;
    if (!reader_u64(&reader, &encoded_time)) {
        item_free(item);
        return NULL;
    }
    item->last_checked = (int64_t)encoded_time;
    if (!reader_u64(&reader, &item->last_body_hash) ||
        !reader_u64(&reader, &item->normalized_hash)) {
        item_free(item);
        return NULL;
    }
    state = reader_string(&reader, LH_WATCH_MAX_USER_BYTES, 0,
                          &item->user_id);
    if (state == 1) {
        state = reader_string(&reader, LH_WATCH_MAX_URL_BYTES, 0,
                              &item->url);
    }
    if (state == 1) {
        state = reader_string(&reader,
                              LH_WATCH_MAX_LAST_MODIFIED_BYTES, 0,
                              &item->last_modified);
    }
    if (state == 1) {
        state = reader_string(&reader, LH_WATCH_MAX_TITLE_BYTES, 0,
                              &item->last_title);
    }
    if (state == 1) {
        state = reader_string(&reader, LH_WATCH_MAX_TEXT_BYTES, 1,
                              &item->normalized_text);
    }
    if (state != 1 || reader.offset != reader.length ||
        item->id == 0U || !interval_is_valid(item->interval) ||
        item->next_due < 0 || item->last_checked < 0 ||
        !user_is_valid(item->user_id) || !url_is_valid(item->url) ||
        (item->normalized_text == NULL && item->normalized_hash != 0U) ||
        (item->normalized_text != NULL &&
         stable_hash(item->normalized_text) != item->normalized_hash)) {
        if (state < 0) {
            *allocation_failed = 1;
        }
        item_free(item);
        return NULL;
    }
    return item;
}

static int replay_upsert(lh_watch *watch, watch_item *item)
{
    ssize_t existing = item_index_by_id(watch, item->id);
    lh_watch_result result;

    if (existing >= 0) {
        item_free(watch->items[(size_t)existing]);
        watch->items[(size_t)existing] = item;
    } else {
        if (watch->count >= watch->max_subscriptions) {
            return 0;
        }
        result = ensure_capacity(watch, watch->count + 1U);
        if (result != LH_WATCH_OK) {
            return -1;
        }
        watch->items[watch->count++] = item;
    }
    if (item->id >= watch->next_id) {
        watch->next_id = item->id == UINT64_MAX ? UINT64_MAX :
                         item->id + 1U;
    }
    return 1;
}

static int replay_delete(lh_watch *watch,
                         const unsigned char *payload,
                         size_t payload_length,
                         int *allocation_failed)
{
    byte_reader reader = {payload, payload_length, 0U};
    uint64_t id;
    char *user_id = NULL;
    ssize_t index;
    int state;

    *allocation_failed = 0;
    if (!reader_u64(&reader, &id)) {
        return 0;
    }
    state = reader_string(&reader, LH_WATCH_MAX_USER_BYTES, 0, &user_id);
    if (state != 1 || reader.offset != reader.length ||
        !user_is_valid(user_id)) {
        if (state < 0) {
            *allocation_failed = 1;
        }
        free(user_id);
        return 0;
    }
    index = item_index_by_id(watch, id);
    if (index >= 0 &&
        strcmp(watch->items[(size_t)index]->user_id, user_id) == 0) {
        size_t position = (size_t)index;
        item_free(watch->items[position]);
        memmove(watch->items + position, watch->items + position + 1U,
                (watch->count - position - 1U) * sizeof(*watch->items));
        --watch->count;
    }
    free(user_id);
    return 1;
}

static lh_watch_result recover_log(lh_watch *watch)
{
    struct stat status;
    off_t offset = 0;
    off_t original_size;

    if (fstat(watch->fd, &status) != 0 || !S_ISREG(status.st_mode)) {
        return LH_WATCH_IO_ERROR;
    }
    original_size = status.st_size;
    while (offset < original_size) {
        unsigned char header[WATCH_HEADER_BYTES];
        unsigned char *payload;
        uint16_t version;
        uint16_t type;
        uint32_t payload_length;
        uint32_t expected_checksum;
        uint32_t actual_checksum;
        off_t record_size;
        int allocation_failed = 0;
        int applied = 0;

        if (original_size - offset < (off_t)sizeof(header) ||
            !pread_all(watch->fd, header, sizeof(header), offset)) {
            break;
        }
        version = get_u16(header + 4U);
        type = get_u16(header + 6U);
        payload_length = get_u32(header + 8U);
        expected_checksum = get_u32(header + 12U);
        record_size = (off_t)sizeof(header) + (off_t)payload_length;
        if (memcmp(header, "LHW1", 4U) != 0 ||
            version != WATCH_FORMAT_VERSION ||
            (type != WATCH_RECORD_UPSERT &&
             type != WATCH_RECORD_DELETE) ||
            get_u32(header + 16U) != 0U ||
            payload_length > WATCH_MAX_PAYLOAD_BYTES ||
            record_size > original_size - offset) {
            break;
        }
        payload = malloc(payload_length == 0U ? 1U :
                         (size_t)payload_length);
        if (payload == NULL) {
            return LH_WATCH_NO_MEMORY;
        }
        if (!pread_all(watch->fd, payload, (size_t)payload_length,
                       offset + (off_t)sizeof(header))) {
            free(payload);
            break;
        }
        actual_checksum = checksum_add(checksum_start(type), payload,
                                       (size_t)payload_length);
        if (actual_checksum != expected_checksum) {
            free(payload);
            break;
        }
        if (type == WATCH_RECORD_UPSERT) {
            watch_item *item =
                decode_upsert(payload, (size_t)payload_length,
                              &allocation_failed);
            if (item != NULL) {
                applied = replay_upsert(watch, item);
                if (applied <= 0) {
                    item_free(item);
                }
            }
        } else {
            applied = replay_delete(watch, payload,
                                    (size_t)payload_length,
                                    &allocation_failed);
        }
        free(payload);
        if (allocation_failed || applied < 0) {
            return LH_WATCH_NO_MEMORY;
        }
        if (applied == 0) {
            break;
        }
        offset += record_size;
    }
    if (offset != original_size) {
        watch->stats.recovered_tail_bytes =
            (uint64_t)(original_size - offset);
        if (ftruncate(watch->fd, offset) != 0 ||
            fdatasync(watch->fd) != 0) {
            return LH_WATCH_IO_ERROR;
        }
    }
    return LH_WATCH_OK;
}

static int lock_file(int fd)
{
    struct flock lock;

    memset(&lock, 0, sizeof(lock));
    lock.l_type = F_WRLCK;
    lock.l_whence = SEEK_SET;
    return fcntl(fd, F_SETLK, &lock) == 0;
}

static int prefix_case_equal(const char *text, const char *prefix)
{
    while (*prefix != '\0') {
        if (*text == '\0' ||
            tolower((unsigned char)*text) !=
                tolower((unsigned char)*prefix)) {
            return 0;
        }
        ++text;
        ++prefix;
    }
    return 1;
}

static int line_is_noise(const char *line)
{
    static const char *const prefixes[] = {
        "last updated:", "last modified:", "generated at:",
        "generated on:", "page generated:", "current time:",
        "visitor count:", "visitors:", "counter:", "hits:"
    };
    size_t index;

    for (index = 0U;
         index < sizeof(prefixes) / sizeof(prefixes[0]);
         ++index) {
        if (prefix_case_equal(line, prefixes[index])) {
            return 1;
        }
    }
    return 0;
}

static void normalized_text_free(normalized_text *normalized)
{
    free(normalized->lines);
    free(normalized->line_storage);
    free(normalized->text);
    normalized->lines = NULL;
    normalized->line_storage = NULL;
    normalized->text = NULL;
    normalized->line_count = 0U;
}

static lh_watch_result normalize_text(const char *input,
                                      normalized_text *output)
{
    size_t input_length;
    char *processed;
    char *canonical;
    char *line_storage;
    size_t source = 0U;
    size_t target = 0U;
    size_t line_start = 0U;
    int in_tag = 0;
    int pending_space = 0;
    char **lines = NULL;
    size_t line_count = 0U;
    size_t cursor;
    size_t canonical_length = 0U;
    size_t line_index;

    memset(output, 0, sizeof(*output));
    if (!string_is_bounded(input, LH_WATCH_MAX_TEXT_BYTES)) {
        return LH_WATCH_INVALID;
    }
    input_length = strlen(input);
    processed = malloc(input_length + 1U);
    canonical = malloc(input_length + 1U);
    if (processed == NULL || canonical == NULL) {
        free(processed);
        free(canonical);
        return LH_WATCH_NO_MEMORY;
    }
    while (source < input_length) {
        unsigned char byte = (unsigned char)input[source++];

        if (byte == '<') {
            in_tag = 1;
            pending_space = target > line_start;
            continue;
        }
        if (in_tag) {
            if (byte == '>') {
                in_tag = 0;
            }
            continue;
        }
        if (byte == '\r' || byte == '\n') {
            while (target > line_start && processed[target - 1U] == ' ') {
                --target;
            }
            if (target > line_start) {
                processed[target++] = '\n';
            }
            line_start = target;
            pending_space = 0;
            if (byte == '\r' && source < input_length &&
                input[source] == '\n') {
                ++source;
            }
        } else if (isspace(byte) != 0) {
            if (target > line_start) {
                pending_space = 1;
            }
        } else {
            if (pending_space && target > line_start) {
                processed[target++] = ' ';
            }
            processed[target++] = (char)byte;
            pending_space = 0;
        }
    }
    while (target > line_start && processed[target - 1U] == ' ') {
        --target;
    }
    if (target > 0U && processed[target - 1U] == '\n') {
        --target;
    }
    processed[target] = '\0';

    cursor = 0U;
    while (cursor < target) {
        size_t end = cursor;
        size_t line_length;

        while (end < target && processed[end] != '\n') {
            ++end;
        }
        line_length = end - cursor;
        processed[end] = '\0';
        if (line_length > 0U && !line_is_noise(processed + cursor)) {
            if (canonical_length > 0U) {
                canonical[canonical_length++] = '\n';
            }
            memcpy(canonical + canonical_length, processed + cursor,
                   line_length);
            canonical_length += line_length;
            ++line_count;
        }
        cursor = end + 1U;
    }
    canonical[canonical_length] = '\0';
    free(processed);

    line_storage = duplicate_string(canonical);
    if (line_storage == NULL) {
        free(canonical);
        return LH_WATCH_NO_MEMORY;
    }
    if (line_count > 0U) {
        lines = malloc(line_count * sizeof(*lines));
        if (lines == NULL) {
            free(line_storage);
            free(canonical);
            return LH_WATCH_NO_MEMORY;
        }
        lines[0] = line_storage;
        line_index = 1U;
        for (cursor = 0U; cursor < canonical_length; ++cursor) {
            if (line_storage[cursor] == '\n') {
                line_storage[cursor] = '\0';
                lines[line_index++] = line_storage + cursor + 1U;
            }
        }
    }
    output->text = canonical;
    output->line_storage = line_storage;
    output->lines = lines;
    output->line_count = line_count;
    return LH_WATCH_OK;
}

static void summary_append(lh_watch_change *change,
                           const char *prefix,
                           const char *first,
                           const char *middle,
                           const char *second)
{
    size_t used = strlen(change->text);
    const char *parts[5];
    size_t part_index;

    parts[0] = prefix;
    parts[1] = first;
    parts[2] = middle;
    parts[3] = second;
    parts[4] = "\n";
    for (part_index = 0U; part_index < 5U; ++part_index) {
        const char *part = parts[part_index];
        size_t length;
        size_t available;

        if (part == NULL) {
            continue;
        }
        length = strlen(part);
        available = sizeof(change->text) - 1U - used;
        if (length > available) {
            if (available > 0U) {
                memcpy(change->text + used, part, available);
                used += available;
                change->text[used] = '\0';
            }
            change->truncated = 1;
            return;
        }
        memcpy(change->text + used, part, length);
        used += length;
        change->text[used] = '\0';
    }
}

static size_t find_line(char *const *lines,
                        size_t start,
                        size_t count,
                        const char *needle)
{
    size_t limit = start + WATCH_DIFF_LOOKAHEAD;
    size_t index;

    if (limit < start || limit > count) {
        limit = count;
    }
    for (index = start; index < limit; ++index) {
        if (strcmp(lines[index], needle) == 0) {
            return index;
        }
    }
    return SIZE_MAX;
}

static void compare_normalized(const normalized_text *old_value,
                               const normalized_text *new_value,
                               lh_watch_change *change)
{
    size_t old_index = 0U;
    size_t new_index = 0U;

    memset(change, 0, sizeof(*change));
    while (old_index < old_value->line_count &&
           new_index < new_value->line_count) {
        size_t old_match;
        size_t new_match;

        if (strcmp(old_value->lines[old_index],
                   new_value->lines[new_index]) == 0) {
            ++old_index;
            ++new_index;
            continue;
        }
        new_match = find_line(new_value->lines, new_index + 1U,
                              new_value->line_count,
                              old_value->lines[old_index]);
        old_match = find_line(old_value->lines, old_index + 1U,
                              old_value->line_count,
                              new_value->lines[new_index]);
        if (new_match != SIZE_MAX &&
            (old_match == SIZE_MAX ||
             new_match - new_index <= old_match - old_index)) {
            while (new_index < new_match) {
                ++change->added_lines;
                summary_append(change, "+ ", new_value->lines[new_index],
                               NULL, NULL);
                ++new_index;
            }
        } else if (old_match != SIZE_MAX) {
            while (old_index < old_match) {
                ++change->deleted_lines;
                summary_append(change, "- ", old_value->lines[old_index],
                               NULL, NULL);
                ++old_index;
            }
        } else {
            ++change->changed_lines;
            summary_append(change, "~ ", old_value->lines[old_index],
                           " -> ", new_value->lines[new_index]);
            ++old_index;
            ++new_index;
        }
    }
    while (old_index < old_value->line_count) {
        ++change->deleted_lines;
        summary_append(change, "- ", old_value->lines[old_index],
                       NULL, NULL);
        ++old_index;
    }
    while (new_index < new_value->line_count) {
        ++change->added_lines;
        summary_append(change, "+ ", new_value->lines[new_index],
                       NULL, NULL);
        ++new_index;
    }
    if (change->changed_lines > 0U ||
        (change->added_lines > 0U && change->deleted_lines > 0U)) {
        change->kind = LH_WATCH_CHANGE_CHANGED;
    } else if (change->added_lines > 0U) {
        change->kind = LH_WATCH_CHANGE_ADDED;
    } else if (change->deleted_lines > 0U) {
        change->kind = LH_WATCH_CHANGE_DELETED;
    } else {
        change->kind = LH_WATCH_CHANGE_UNCHANGED;
    }
}

static lh_watch_result normalized_from_stored(const char *stored,
                                              normalized_text *output)
{
    if (stored == NULL) {
        return LH_WATCH_INVALID;
    }
    return normalize_text(stored, output);
}

lh_watch_result lh_watch_open(lh_watch **out,
                              const lh_watch_options *options)
{
    lh_watch *watch;
    lh_watch_result result;
    size_t path_length;
    int flags;

    if (out == NULL || options == NULL || options->path == NULL ||
        options->path[0] == '\0') {
        return LH_WATCH_INVALID;
    }
    *out = NULL;
    path_length = strlen(options->path);
    if (path_length > 4095U) {
        return LH_WATCH_INVALID;
    }
    watch = calloc(1U, sizeof(*watch));
    if (watch == NULL) {
        return LH_WATCH_NO_MEMORY;
    }
    watch->fd = -1;
    watch->max_subscriptions =
        options->max_subscriptions == 0U ?
        LH_WATCH_DEFAULT_MAX_SUBSCRIPTIONS : options->max_subscriptions;
    if (watch->max_subscriptions == 0U) {
        free(watch);
        return LH_WATCH_INVALID;
    }
    watch->path = duplicate_string(options->path);
    if (watch->path == NULL) {
        free(watch);
        return LH_WATCH_NO_MEMORY;
    }
    flags = O_RDWR | O_CREAT | O_APPEND;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    watch->fd = open(options->path, flags, 0600);
    if (watch->fd < 0 || fchmod(watch->fd, 0600) != 0 ||
        !lock_file(watch->fd)) {
        lh_watch_close(watch);
        return LH_WATCH_IO_ERROR;
    }
#ifndef O_CLOEXEC
    if (fcntl(watch->fd, F_SETFD, FD_CLOEXEC) != 0) {
        lh_watch_close(watch);
        return LH_WATCH_IO_ERROR;
    }
#endif
    watch->next_id = 1U;
    result = recover_log(watch);
    if (result != LH_WATCH_OK) {
        lh_watch_close(watch);
        return result;
    }
    watch->stats.active_subscriptions = watch->count;
    *out = watch;
    return LH_WATCH_OK;
}

void lh_watch_close(lh_watch *watch)
{
    size_t index;

    if (watch == NULL) {
        return;
    }
    if (watch->fd >= 0) {
        (void)close(watch->fd);
    }
    for (index = 0U; index < watch->count; ++index) {
        item_free(watch->items[index]);
    }
    free(watch->items);
    free(watch->path);
    free(watch);
}

lh_watch_result lh_watch_add(lh_watch *watch,
                             const char *user_id,
                             const char *url,
                             lh_watch_interval interval,
                             int64_t now,
                             uint64_t *id_out)
{
    watch_item *item;
    lh_watch_result result;
    size_t index;

    if (watch == NULL || !user_is_valid(user_id) ||
        !url_is_valid(url) || !interval_is_valid(interval) ||
        now < 0 || id_out == NULL) {
        return LH_WATCH_INVALID;
    }
    for (index = 0U; index < watch->count; ++index) {
        if (strcmp(watch->items[index]->user_id, user_id) == 0 &&
            strcmp(watch->items[index]->url, url) == 0) {
            return LH_WATCH_EXISTS;
        }
    }
    if (watch->count >= watch->max_subscriptions ||
        watch->next_id == UINT64_MAX) {
        return LH_WATCH_LIMIT;
    }
    result = ensure_capacity(watch, watch->count + 1U);
    if (result != LH_WATCH_OK) {
        return result;
    }
    item = calloc(1U, sizeof(*item));
    if (item == NULL) {
        return LH_WATCH_NO_MEMORY;
    }
    item->id = watch->next_id;
    item->user_id = duplicate_string(user_id);
    item->url = duplicate_string(url);
    item->interval = interval;
    item->next_due = now;
    item->last_modified = duplicate_string("");
    item->last_title = duplicate_string("");
    if (item->user_id == NULL || item->url == NULL ||
        item->last_modified == NULL || item->last_title == NULL) {
        item_free(item);
        return LH_WATCH_NO_MEMORY;
    }
    result = append_upsert_fd(watch->fd, item);
    if (result != LH_WATCH_OK) {
        item_free(item);
        return result;
    }
    watch->items[watch->count++] = item;
    ++watch->next_id;
    ++watch->stats.appended_records;
    watch->stats.active_subscriptions = watch->count;
    *id_out = item->id;
    return LH_WATCH_OK;
}

lh_watch_result lh_watch_remove(lh_watch *watch,
                                const char *user_id,
                                uint64_t id)
{
    ssize_t index;
    size_t position;
    lh_watch_result result;

    if (watch == NULL || !user_is_valid(user_id) || id == 0U) {
        return LH_WATCH_INVALID;
    }
    index = item_index_by_id(watch, id);
    if (index < 0) {
        return LH_WATCH_NOT_FOUND;
    }
    position = (size_t)index;
    if (strcmp(watch->items[position]->user_id, user_id) != 0) {
        return LH_WATCH_FORBIDDEN;
    }
    result = append_delete(watch, id, user_id);
    if (result != LH_WATCH_OK) {
        return result;
    }
    item_free(watch->items[position]);
    memmove(watch->items + position, watch->items + position + 1U,
            (watch->count - position - 1U) * sizeof(*watch->items));
    --watch->count;
    watch->stats.active_subscriptions = watch->count;
    return LH_WATCH_OK;
}

lh_watch_result lh_watch_get(const lh_watch *watch,
                             const char *user_id,
                             uint64_t id,
                             lh_watch_subscription *out)
{
    ssize_t index;

    if (watch == NULL || !user_is_valid(user_id) ||
        id == 0U || out == NULL) {
        return LH_WATCH_INVALID;
    }
    index = item_index_by_id(watch, id);
    if (index < 0) {
        return LH_WATCH_NOT_FOUND;
    }
    if (strcmp(watch->items[(size_t)index]->user_id, user_id) != 0) {
        return LH_WATCH_FORBIDDEN;
    }
    view_from_item(watch->items[(size_t)index], out);
    return LH_WATCH_OK;
}

static size_t list_matching(const lh_watch *watch,
                            const char *user_id,
                            int use_due,
                            int64_t now,
                            lh_watch_subscription *out,
                            size_t capacity)
{
    size_t index;
    size_t count = 0U;

    for (index = 0U; index < watch->count; ++index) {
        watch_item *item = watch->items[index];
        if ((user_id == NULL || strcmp(item->user_id, user_id) == 0) &&
            (!use_due || item->next_due <= now)) {
            if (out != NULL && count < capacity) {
                view_from_item(item, &out[count]);
            }
            ++count;
        }
    }
    return count;
}

size_t lh_watch_list(const lh_watch *watch,
                     const char *user_id,
                     lh_watch_subscription *out,
                     size_t capacity)
{
    if (watch == NULL || !user_is_valid(user_id) ||
        (capacity > 0U && out == NULL)) {
        return 0U;
    }
    return list_matching(watch, user_id, 0, 0, out, capacity);
}

size_t lh_watch_list_due(const lh_watch *watch,
                         const char *user_id,
                         int64_t now,
                         lh_watch_subscription *out,
                         size_t capacity)
{
    if (watch == NULL || !user_is_valid(user_id) || now < 0 ||
        (capacity > 0U && out == NULL)) {
        return 0U;
    }
    return list_matching(watch, user_id, 1, now, out, capacity);
}

size_t lh_watch_list_due_admin(const lh_watch *watch,
                               int64_t now,
                               lh_watch_subscription *out,
                               size_t capacity)
{
    if (watch == NULL || now < 0 ||
        (capacity > 0U && out == NULL)) {
        return 0U;
    }
    return list_matching(watch, NULL, 1, now, out, capacity);
}

lh_watch_result lh_watch_compare_text(const char *old_text,
                                      const char *new_text,
                                      lh_watch_change *out)
{
    normalized_text old_value;
    normalized_text new_value;
    lh_watch_result result;

    if (new_text == NULL || out == NULL) {
        return LH_WATCH_INVALID;
    }
    memset(out, 0, sizeof(*out));
    result = normalize_text(new_text, &new_value);
    if (result != LH_WATCH_OK) {
        return result;
    }
    if (old_text == NULL) {
        out->kind = LH_WATCH_CHANGE_INITIAL;
        normalized_text_free(&new_value);
        return LH_WATCH_OK;
    }
    result = normalize_text(old_text, &old_value);
    if (result != LH_WATCH_OK) {
        normalized_text_free(&new_value);
        return result;
    }
    compare_normalized(&old_value, &new_value, out);
    normalized_text_free(&old_value);
    normalized_text_free(&new_value);
    return LH_WATCH_OK;
}

uint64_t lh_watch_normalized_hash(const char *text)
{
    normalized_text normalized;
    uint64_t hash;

    if (normalize_text(text, &normalized) != LH_WATCH_OK) {
        return 0U;
    }
    hash = stable_hash(normalized.text);
    normalized_text_free(&normalized);
    return hash;
}

lh_watch_result lh_watch_record_fetch(lh_watch *watch,
                                      const char *user_id,
                                      uint64_t id,
                                      int64_t checked_at,
                                      const lh_watch_fetch_result *result,
                                      lh_watch_change *change_out)
{
    ssize_t index;
    watch_item *old_item;
    watch_item *new_item;
    lh_watch_result status;
    normalized_text normalized = {0};
    normalized_text previous = {0};
    char *replacement;

    if (watch == NULL || !user_is_valid(user_id) || id == 0U ||
        checked_at < 0 || result == NULL || change_out == NULL ||
        (result->kind != LH_WATCH_FETCH_FAILED &&
         result->kind != LH_WATCH_FETCH_NOT_MODIFIED &&
         result->kind != LH_WATCH_FETCH_CONTENT)) {
        return LH_WATCH_INVALID;
    }
    if ((result->last_modified != NULL &&
         !string_is_bounded(result->last_modified,
                            LH_WATCH_MAX_LAST_MODIFIED_BYTES)) ||
        (result->title != NULL &&
         !string_is_bounded(result->title, LH_WATCH_MAX_TITLE_BYTES)) ||
        (result->kind == LH_WATCH_FETCH_CONTENT &&
         !string_is_bounded(result->text, LH_WATCH_MAX_TEXT_BYTES))) {
        return LH_WATCH_INVALID;
    }
    index = item_index_by_id(watch, id);
    if (index < 0) {
        return LH_WATCH_NOT_FOUND;
    }
    old_item = watch->items[(size_t)index];
    if (strcmp(old_item->user_id, user_id) != 0) {
        return LH_WATCH_FORBIDDEN;
    }
    memset(change_out, 0, sizeof(*change_out));
    change_out->kind = LH_WATCH_CHANGE_UNCHANGED;
    new_item = item_clone(old_item);
    if (new_item == NULL) {
        return LH_WATCH_NO_MEMORY;
    }
    new_item->last_checked = checked_at;
    new_item->next_due = next_check_time(new_item->interval, checked_at);

    if (result->kind != LH_WATCH_FETCH_FAILED) {
        if (result->last_modified != NULL) {
            replacement = duplicate_string(result->last_modified);
            if (replacement == NULL) {
                item_free(new_item);
                return LH_WATCH_NO_MEMORY;
            }
            free(new_item->last_modified);
            new_item->last_modified = replacement;
        }
        if (result->title != NULL) {
            replacement = duplicate_string(result->title);
            if (replacement == NULL) {
                item_free(new_item);
                return LH_WATCH_NO_MEMORY;
            }
            free(new_item->last_title);
            new_item->last_title = replacement;
        }
    }
    if (result->kind == LH_WATCH_FETCH_CONTENT) {
        status = normalize_text(result->text, &normalized);
        if (status != LH_WATCH_OK) {
            item_free(new_item);
            return status;
        }
        if (old_item->normalized_text == NULL) {
            change_out->kind = LH_WATCH_CHANGE_INITIAL;
        } else {
            status = normalized_from_stored(old_item->normalized_text,
                                            &previous);
            if (status != LH_WATCH_OK) {
                normalized_text_free(&normalized);
                item_free(new_item);
                return status;
            }
            compare_normalized(&previous, &normalized, change_out);
            normalized_text_free(&previous);
        }
        replacement = duplicate_string(normalized.text);
        if (replacement == NULL) {
            normalized_text_free(&normalized);
            item_free(new_item);
            return LH_WATCH_NO_MEMORY;
        }
        free(new_item->normalized_text);
        new_item->normalized_text = replacement;
        new_item->normalized_hash = stable_hash(normalized.text);
        new_item->last_body_hash =
            result->body_hash == 0U ? stable_hash(result->text) :
            result->body_hash;
        normalized_text_free(&normalized);
    }
    status = append_upsert_fd(watch->fd, new_item);
    if (status != LH_WATCH_OK) {
        item_free(new_item);
        return status;
    }
    watch->items[(size_t)index] = new_item;
    item_free(old_item);
    ++watch->stats.appended_records;
    return LH_WATCH_OK;
}

lh_watch_result lh_watch_compact(lh_watch *watch)
{
    char *temporary;
    size_t temporary_capacity;
    int temporary_fd = -1;
    unsigned int attempt;
    size_t index;
    lh_watch_result result = LH_WATCH_OK;

    if (watch == NULL) {
        return LH_WATCH_INVALID;
    }
    temporary_capacity = strlen(watch->path) + 64U;
    temporary = malloc(temporary_capacity);
    if (temporary == NULL) {
        return LH_WATCH_NO_MEMORY;
    }
    for (attempt = 0U; attempt < 100U; ++attempt) {
        int count = snprintf(temporary, temporary_capacity,
                             "%s.compact.%ld.%u", watch->path,
                             (long)getpid(), attempt);
        if (count < 0 || (size_t)count >= temporary_capacity) {
            free(temporary);
            return LH_WATCH_INVALID;
        }
        temporary_fd = open(temporary,
                            O_RDWR | O_CREAT | O_EXCL | O_APPEND,
                            0600);
        if (temporary_fd >= 0 || errno != EEXIST) {
            break;
        }
    }
    if (temporary_fd < 0) {
        free(temporary);
        return LH_WATCH_IO_ERROR;
    }
    if (fchmod(temporary_fd, 0600) != 0 || !lock_file(temporary_fd)) {
        (void)close(temporary_fd);
        (void)unlink(temporary);
        free(temporary);
        return LH_WATCH_IO_ERROR;
    }
    for (index = 0U; index < watch->count; ++index) {
        result = append_upsert_fd(temporary_fd, watch->items[index]);
        if (result != LH_WATCH_OK) {
            break;
        }
    }
    if (result == LH_WATCH_OK && fdatasync(temporary_fd) != 0) {
        result = LH_WATCH_IO_ERROR;
    }
    if (result == LH_WATCH_OK &&
        rename(temporary, watch->path) != 0) {
        result = LH_WATCH_IO_ERROR;
    }
    if (result == LH_WATCH_OK) {
        int old_fd = watch->fd;
        watch->fd = temporary_fd;
        temporary_fd = -1;
        (void)close(old_fd);
    } else {
        (void)unlink(temporary);
    }
    if (temporary_fd >= 0) {
        (void)close(temporary_fd);
    }
    free(temporary);
    return result;
}

void lh_watch_get_stats(const lh_watch *watch, lh_watch_stats *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (watch != NULL) {
        *out = watch->stats;
        out->active_subscriptions = watch->count;
    }
}

const char *lh_watch_strerror(lh_watch_result result)
{
    switch (result) {
    case LH_WATCH_OK:
        return "success";
    case LH_WATCH_INVALID:
        return "invalid argument";
    case LH_WATCH_IO_ERROR:
        return "input/output error";
    case LH_WATCH_NO_MEMORY:
        return "out of memory";
    case LH_WATCH_NOT_FOUND:
        return "subscription not found";
    case LH_WATCH_FORBIDDEN:
        return "subscription belongs to another user";
    case LH_WATCH_EXISTS:
        return "subscription already exists";
    case LH_WATCH_LIMIT:
        return "subscription limit reached";
    default:
        return "unknown watch error";
    }
}
