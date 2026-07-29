#define _POSIX_C_SOURCE 200809L

#include "lh_cache.h"

#include <dirent.h>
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

#define LH_PATH_BYTES (LH_CACHE_MAX_ROOT_BYTES + 80U)
#define LH_META_HEADER_BYTES 112U
#define LH_META_MAX_BYTES 4096U
#define LH_OBJECT_HEADER_BYTES 32U
#define LH_JOURNAL_HEADER_BYTES 32U
#define LH_JOURNAL_MAX_RECORD_BYTES \
    (LH_JOURNAL_HEADER_BYTES + LH_META_MAX_BYTES)
#define LH_FORMAT_VERSION 1U
#define LH_META_MAGIC "LHMETA01"
#define LH_OBJECT_MAGIC "LHOBJ001"
#define LH_JOURNAL_MAGIC "LHJRNL01"
#define LH_JOURNAL_PUT 1U
#define LH_JOURNAL_REMOVE 2U
#define LH_META_FLAG_PINNED 1U
#define LH_TEMP_ATTEMPTS 100U

typedef struct {
    const unsigned char *blob;
    size_t blob_size;
    uint64_t key_hash;
    uint64_t url_hash;
    uint64_t content_hash;
    uint64_t body_size;
    int64_t stored_at;
    int64_t expires_at;
    int64_t accessed_at;
    uint32_t status_code;
    lh_cache_scope scope;
    uint32_t flags;
    const unsigned char *url;
    size_t url_size;
    const unsigned char *content_type;
    size_t content_type_size;
    const unsigned char *identity;
    size_t identity_size;
    const unsigned char *etag;
    size_t etag_size;
    const unsigned char *last_modified;
    size_t last_modified_size;
} lh_meta_view;

typedef struct {
    uint64_t hash;
    uint64_t size;
} lh_object_ref;

typedef struct {
    lh_object_ref *items;
    size_t size;
    size_t capacity;
} lh_ref_list;

typedef int (*lh_meta_visitor)(lh_cache *cache,
                               const char *path,
                               const lh_meta_view *meta,
                               void *context);

typedef int (*lh_object_visitor)(lh_cache *cache,
                                 const char *path,
                                 uint64_t hash,
                                 uint64_t body_size,
                                 uint64_t file_size,
                                 void *context);

struct lh_cache {
    char root[LH_CACHE_MAX_ROOT_BYTES + 1U];
    char metadata_root[LH_PATH_BYTES];
    char objects_root[LH_PATH_BYTES];
    char journal_path[LH_PATH_BYTES];
    size_t max_body_bytes;
    uint64_t capacity_bytes;
    lh_cache_stats stats;
    unsigned long temp_sequence;
};

static uint64_t hash_begin(void)
{
    return UINT64_C(14695981039346656037);
}

static uint64_t hash_continue(uint64_t value,
                              const unsigned char *data,
                              size_t size)
{
    size_t index;

    for (index = 0U; index < size; ++index) {
        value ^= (uint64_t)data[index];
        value *= UINT64_C(1099511628211);
    }
    return value;
}

static uint64_t fnv1a64(const unsigned char *data, size_t size)
{
    return hash_continue(hash_begin(), data, size);
}

uint64_t lh_cache_url_hash(const char *url)
{
    if (url == NULL) {
        return 0U;
    }
    return fnv1a64((const unsigned char *)url, strlen(url));
}

uint64_t lh_cache_content_hash(const void *data, size_t size)
{
    if (size != 0U && data == NULL) {
        return 0U;
    }
    return fnv1a64((const unsigned char *)data, size);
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

static uint64_t key_hash_parts(lh_cache_scope scope,
                               const unsigned char *identity,
                               size_t identity_size,
                               const unsigned char *url,
                               size_t url_size)
{
    unsigned char scope_byte = (unsigned char)scope;
    unsigned char separator = 0U;
    uint64_t value = hash_begin();

    value = hash_continue(value, &scope_byte, 1U);
    value = hash_continue(value, identity, identity_size);
    value = hash_continue(value, &separator, 1U);
    return hash_continue(value, url, url_size);
}

static int namespace_parts(const lh_cache_namespace *name_space,
                           const unsigned char **identity,
                           size_t *identity_size)
{
    size_t size;

    if (name_space == NULL || identity == NULL || identity_size == NULL ||
        name_space->scope < LH_CACHE_SCOPE_PUBLIC ||
        name_space->scope > LH_CACHE_SCOPE_ADMIN) {
        errno = EINVAL;
        return -1;
    }
    if (name_space->identity == NULL) {
        size = 0U;
    } else {
        size = bounded_string_size(name_space->identity,
                                   LH_CACHE_MAX_IDENTITY_BYTES);
        if (size > LH_CACHE_MAX_IDENTITY_BYTES) {
            errno = EINVAL;
            return -1;
        }
    }
    if ((name_space->scope == LH_CACHE_SCOPE_PUBLIC && size != 0U) ||
        (name_space->scope != LH_CACHE_SCOPE_PUBLIC && size == 0U)) {
        errno = EINVAL;
        return -1;
    }
    *identity = (const unsigned char *)
        (name_space->identity == NULL ? "" : name_space->identity);
    *identity_size = size;
    return 0;
}

uint64_t lh_cache_key_hash(const lh_cache_namespace *name_space,
                           const char *url)
{
    const unsigned char *identity;
    size_t identity_size;
    size_t url_size;

    if (namespace_parts(name_space, &identity, &identity_size) != 0 ||
        url == NULL) {
        return 0U;
    }
    url_size = bounded_string_size(url, LH_CACHE_MAX_URL_BYTES);
    if (url_size == 0U || url_size > LH_CACHE_MAX_URL_BYTES) {
        return 0U;
    }
    return key_hash_parts(name_space->scope, identity, identity_size,
                          (const unsigned char *)url, url_size);
}

static int valid_root(const char *root, size_t size)
{
    size_t component_start;
    size_t index;

    if (size == 0U || size > LH_CACHE_MAX_ROOT_BYTES ||
        (size == 1U && root[0] == '/')) {
        return 0;
    }
    component_start = root[0] == '/' ? 1U : 0U;
    for (index = component_start; index <= size; ++index) {
        if (index == size || root[index] == '/') {
            size_t component_size = index - component_start;
            if (component_size == 2U &&
                root[component_start] == '.' &&
                root[component_start + 1U] == '.') {
                return 0;
            }
            component_start = index + 1U;
        }
    }
    return 1;
}

static int require_directory(const char *path, mode_t mode)
{
    struct stat status;

    if (mkdir(path, mode) == 0) {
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
    char partial[LH_CACHE_MAX_ROOT_BYTES + 1U];
    size_t size = strlen(path);
    size_t index;

    if (size > LH_CACHE_MAX_ROOT_BYTES) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(partial, path, size + 1U);
    for (index = 1U; index < size; ++index) {
        if (partial[index] == '/') {
            partial[index] = '\0';
            if (partial[0] != '\0' &&
                require_directory(partial, 0700) != 0) {
                return -1;
            }
            partial[index] = '/';
        }
    }
    return require_directory(partial, 0700);
}

static int sync_directory(const char *path)
{
    int descriptor;
    int result;
    int saved_errno;

    descriptor = open(path, O_RDONLY);
    if (descriptor < 0) {
        return -1;
    }
    result = fsync(descriptor);
    saved_errno = errno;
    if (close(descriptor) != 0 && result == 0) {
        return -1;
    }
    errno = saved_errno;
    return result;
}

static int write_all(int descriptor, const void *data, size_t size)
{
    const unsigned char *cursor = data;

    while (size != 0U) {
        ssize_t count = write(descriptor, cursor, size);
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

static int read_all(int descriptor, void *data, size_t size)
{
    unsigned char *cursor = data;

    while (size != 0U) {
        ssize_t count = read(descriptor, cursor, size);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (count == 0) {
            errno = EINVAL;
            return -1;
        }
        cursor += (size_t)count;
        size -= (size_t)count;
    }
    return 0;
}

static int format_hash_path(const char *base,
                            uint64_t hash,
                            const char *suffix,
                            char *shard,
                            size_t shard_capacity,
                            char *path,
                            size_t path_capacity)
{
    int count;

    count = snprintf(shard, shard_capacity, "%s/%02x", base,
                     (unsigned int)(hash >> 56));
    if (count < 0 || (size_t)count >= shard_capacity) {
        errno = ENAMETOOLONG;
        return -1;
    }
    count = snprintf(path, path_capacity, "%s/%016llx%s", shard,
                     (unsigned long long)hash, suffix);
    if (count < 0 || (size_t)count >= path_capacity) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

static int metadata_paths(const lh_cache *cache,
                          uint64_t key_hash,
                          char *shard,
                          size_t shard_capacity,
                          char *path,
                          size_t path_capacity)
{
    return format_hash_path(cache->metadata_root, key_hash, ".lhm",
                            shard, shard_capacity, path, path_capacity);
}

static int object_paths(const lh_cache *cache,
                        uint64_t content_hash,
                        char *shard,
                        size_t shard_capacity,
                        char *path,
                        size_t path_capacity)
{
    return format_hash_path(cache->objects_root, content_hash, ".lho",
                            shard, shard_capacity, path, path_capacity);
}

static int create_temporary(lh_cache *cache,
                            const char *directory,
                            char *path,
                            size_t capacity)
{
    unsigned int attempt;

    for (attempt = 0U; attempt < LH_TEMP_ATTEMPTS; ++attempt) {
        int count = snprintf(path, capacity, "%s/.tmp-%ld-%lu",
                             directory, (long)getpid(),
                             cache->temp_sequence++);
        int descriptor;

        if (count < 0 || (size_t)count >= capacity) {
            errno = ENAMETOOLONG;
            return -1;
        }
        descriptor = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (descriptor >= 0) {
            return descriptor;
        }
        if (errno != EEXIST) {
            return -1;
        }
    }
    errno = EEXIST;
    return -1;
}

static int commit_temporary(int descriptor,
                            const char *temporary,
                            const char *target,
                            const char *directory)
{
    int saved_errno;

    if (fsync(descriptor) != 0) {
        saved_errno = errno;
        (void)close(descriptor);
        (void)unlink(temporary);
        errno = saved_errno;
        return -1;
    }
    if (close(descriptor) != 0) {
        saved_errno = errno;
        (void)unlink(temporary);
        errno = saved_errno;
        return -1;
    }
    if (rename(temporary, target) != 0) {
        saved_errno = errno;
        (void)unlink(temporary);
        errno = saved_errno;
        return -1;
    }
    return sync_directory(directory);
}

static int atomic_write(lh_cache *cache,
                        const char *directory,
                        const char *target,
                        const void *first,
                        size_t first_size,
                        const void *second,
                        size_t second_size)
{
    char temporary[LH_PATH_BYTES];
    int descriptor;

    descriptor = create_temporary(cache, directory, temporary,
                                  sizeof(temporary));
    if (descriptor < 0) {
        return -1;
    }
    if (write_all(descriptor, first, first_size) != 0 ||
        write_all(descriptor, second, second_size) != 0) {
        int saved_errno = errno;
        (void)close(descriptor);
        (void)unlink(temporary);
        errno = saved_errno;
        return -1;
    }
    return commit_temporary(descriptor, temporary, target, directory);
}

static uint64_t metadata_checksum(const unsigned char *blob, size_t size)
{
    unsigned char zeros[8] = {0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
    uint64_t value;

    if (size < LH_META_HEADER_BYTES) {
        return 0U;
    }
    value = hash_continue(hash_begin(), blob, 104U);
    value = hash_continue(value, zeros, sizeof(zeros));
    return hash_continue(value, blob + LH_META_HEADER_BYTES,
                         size - LH_META_HEADER_BYTES);
}

static int parse_metadata(const unsigned char *blob,
                          size_t size,
                          lh_meta_view *meta)
{
    uint32_t url_size;
    uint32_t content_type_size;
    uint32_t identity_size;
    uint32_t etag_size;
    uint32_t last_modified_size;
    uint64_t total;
    const unsigned char *cursor;

    if (blob == NULL || meta == NULL || size < LH_META_HEADER_BYTES ||
        size > LH_META_MAX_BYTES ||
        memcmp(blob, LH_META_MAGIC, 8U) != 0 ||
        get_u32(blob + 8U) != LH_FORMAT_VERSION ||
        get_u32(blob + 12U) != LH_META_HEADER_BYTES ||
        get_u64(blob + 104U) != metadata_checksum(blob, size)) {
        return 0;
    }

    url_size = get_u32(blob + 84U);
    content_type_size = get_u32(blob + 88U);
    identity_size = get_u32(blob + 92U);
    etag_size = get_u32(blob + 96U);
    last_modified_size = get_u32(blob + 100U);
    total = LH_META_HEADER_BYTES;
    total += (uint64_t)url_size;
    total += (uint64_t)content_type_size;
    total += (uint64_t)identity_size;
    total += (uint64_t)etag_size;
    total += (uint64_t)last_modified_size;
    if (total != (uint64_t)size ||
        url_size == 0U || url_size > LH_CACHE_MAX_URL_BYTES ||
        content_type_size > LH_CACHE_MAX_CONTENT_TYPE_BYTES ||
        identity_size > LH_CACHE_MAX_IDENTITY_BYTES ||
        etag_size > LH_CACHE_MAX_VALIDATOR_BYTES ||
        last_modified_size > LH_CACHE_MAX_VALIDATOR_BYTES ||
        get_u64(blob + 40U) > LH_CACHE_ABSOLUTE_MAX_BODY_BYTES ||
        get_u64(blob + 48U) > (uint64_t)INT64_MAX ||
        get_u64(blob + 56U) > (uint64_t)INT64_MAX ||
        get_u64(blob + 64U) > (uint64_t)INT64_MAX ||
        get_u32(blob + 72U) < 100U || get_u32(blob + 72U) > 999U ||
        get_u32(blob + 76U) > (uint32_t)LH_CACHE_SCOPE_ADMIN ||
        (get_u32(blob + 80U) & ~LH_META_FLAG_PINNED) != 0U) {
        return 0;
    }
    if ((get_u32(blob + 76U) == (uint32_t)LH_CACHE_SCOPE_PUBLIC &&
         identity_size != 0U) ||
        (get_u32(blob + 76U) != (uint32_t)LH_CACHE_SCOPE_PUBLIC &&
         identity_size == 0U)) {
        return 0;
    }

    memset(meta, 0, sizeof(*meta));
    meta->blob = blob;
    meta->blob_size = size;
    meta->key_hash = get_u64(blob + 16U);
    meta->url_hash = get_u64(blob + 24U);
    meta->content_hash = get_u64(blob + 32U);
    meta->body_size = get_u64(blob + 40U);
    meta->stored_at = (int64_t)get_u64(blob + 48U);
    meta->expires_at = (int64_t)get_u64(blob + 56U);
    meta->accessed_at = (int64_t)get_u64(blob + 64U);
    meta->status_code = get_u32(blob + 72U);
    meta->scope = (lh_cache_scope)get_u32(blob + 76U);
    meta->flags = get_u32(blob + 80U);
    meta->url_size = (size_t)url_size;
    meta->content_type_size = (size_t)content_type_size;
    meta->identity_size = (size_t)identity_size;
    meta->etag_size = (size_t)etag_size;
    meta->last_modified_size = (size_t)last_modified_size;
    cursor = blob + LH_META_HEADER_BYTES;
    meta->url = cursor;
    cursor += meta->url_size;
    meta->content_type = cursor;
    cursor += meta->content_type_size;
    meta->identity = cursor;
    cursor += meta->identity_size;
    meta->etag = cursor;
    cursor += meta->etag_size;
    meta->last_modified = cursor;

    if (memchr(meta->url, '\0', meta->url_size) != NULL ||
        memchr(meta->content_type, '\0', meta->content_type_size) != NULL ||
        memchr(meta->identity, '\0', meta->identity_size) != NULL ||
        memchr(meta->etag, '\0', meta->etag_size) != NULL ||
        memchr(meta->last_modified, '\0',
               meta->last_modified_size) != NULL ||
        meta->url_hash != fnv1a64(meta->url, meta->url_size) ||
        meta->key_hash != key_hash_parts(meta->scope, meta->identity,
                                         meta->identity_size, meta->url,
                                         meta->url_size)) {
        return 0;
    }
    return 1;
}

static int encode_metadata(unsigned char blob[LH_META_MAX_BYTES],
                           size_t *blob_size,
                           lh_cache_scope scope,
                           const unsigned char *identity,
                           size_t identity_size,
                           const unsigned char *url,
                           size_t url_size,
                           uint32_t status_code,
                           const unsigned char *content_type,
                           size_t content_type_size,
                           uint64_t content_hash,
                           uint64_t body_size,
                           int64_t stored_at,
                           int64_t expires_at,
                           int64_t accessed_at,
                           uint32_t flags,
                           const unsigned char *etag,
                           size_t etag_size,
                           const unsigned char *last_modified,
                           size_t last_modified_size)
{
    size_t total = LH_META_HEADER_BYTES;
    unsigned char *cursor;

    total += url_size;
    total += content_type_size;
    total += identity_size;
    total += etag_size;
    total += last_modified_size;
    if (total > LH_META_MAX_BYTES) {
        errno = EFBIG;
        return -1;
    }
    memset(blob, 0, total);
    memcpy(blob, LH_META_MAGIC, 8U);
    put_u32(blob + 8U, LH_FORMAT_VERSION);
    put_u32(blob + 12U, LH_META_HEADER_BYTES);
    put_u64(blob + 16U, key_hash_parts(scope, identity, identity_size,
                                       url, url_size));
    put_u64(blob + 24U, fnv1a64(url, url_size));
    put_u64(blob + 32U, content_hash);
    put_u64(blob + 40U, body_size);
    put_u64(blob + 48U, (uint64_t)stored_at);
    put_u64(blob + 56U, (uint64_t)expires_at);
    put_u64(blob + 64U, (uint64_t)accessed_at);
    put_u32(blob + 72U, status_code);
    put_u32(blob + 76U, (uint32_t)scope);
    put_u32(blob + 80U, flags);
    put_u32(blob + 84U, (uint32_t)url_size);
    put_u32(blob + 88U, (uint32_t)content_type_size);
    put_u32(blob + 92U, (uint32_t)identity_size);
    put_u32(blob + 96U, (uint32_t)etag_size);
    put_u32(blob + 100U, (uint32_t)last_modified_size);
    cursor = blob + LH_META_HEADER_BYTES;
    memcpy(cursor, url, url_size);
    cursor += url_size;
    memcpy(cursor, content_type, content_type_size);
    cursor += content_type_size;
    memcpy(cursor, identity, identity_size);
    cursor += identity_size;
    memcpy(cursor, etag, etag_size);
    cursor += etag_size;
    memcpy(cursor, last_modified, last_modified_size);
    put_u64(blob + 104U, metadata_checksum(blob, total));
    *blob_size = total;
    return 0;
}

static int encode_metadata_from_view(unsigned char blob[LH_META_MAX_BYTES],
                                     size_t *blob_size,
                                     const lh_meta_view *meta,
                                     int64_t accessed_at,
                                     uint32_t flags)
{
    return encode_metadata(
        blob, blob_size, meta->scope, meta->identity, meta->identity_size,
        meta->url, meta->url_size, meta->status_code, meta->content_type,
        meta->content_type_size, meta->content_hash, meta->body_size,
        meta->stored_at, meta->expires_at, accessed_at, flags, meta->etag,
        meta->etag_size, meta->last_modified, meta->last_modified_size);
}

static int read_file_bounded(const char *path,
                             size_t maximum,
                             unsigned char **data,
                             size_t *size)
{
    struct stat status;
    unsigned char *buffer;
    int descriptor;
    int saved_errno;

    *data = NULL;
    *size = 0U;
    descriptor = open(path, O_RDONLY);
    if (descriptor < 0) {
        return (errno == ENOENT || errno == ENOTDIR) ? 0 : -1;
    }
    if (fstat(descriptor, &status) != 0) {
        saved_errno = errno;
        (void)close(descriptor);
        errno = saved_errno;
        return -1;
    }
    if (status.st_size < 0 || (uint64_t)status.st_size > (uint64_t)maximum) {
        (void)close(descriptor);
        return 0;
    }
    buffer = malloc((size_t)status.st_size == 0U ?
                    1U : (size_t)status.st_size);
    if (buffer == NULL) {
        saved_errno = errno;
        (void)close(descriptor);
        errno = saved_errno;
        return -1;
    }
    if (read_all(descriptor, buffer, (size_t)status.st_size) != 0) {
        (void)close(descriptor);
        free(buffer);
        return 0;
    }
    if (close(descriptor) != 0) {
        saved_errno = errno;
        free(buffer);
        errno = saved_errno;
        return -1;
    }
    *data = buffer;
    *size = (size_t)status.st_size;
    return 1;
}

/*
 * Returns -1 system error, 0 missing/corrupt, 1 exact key, 2 valid key-hash
 * collision.  A returned exact view points into *blob.
 */
static int read_metadata_key(lh_cache *cache,
                             const lh_cache_namespace *name_space,
                             const char *url,
                             unsigned char **blob,
                             size_t *blob_size,
                             lh_meta_view *meta,
                             char path[LH_PATH_BYTES])
{
    const unsigned char *identity;
    size_t identity_size;
    size_t url_size;
    uint64_t key_hash;
    char shard[LH_PATH_BYTES];
    int result;

    *blob = NULL;
    *blob_size = 0U;
    if (namespace_parts(name_space, &identity, &identity_size) != 0) {
        return -1;
    }
    url_size = bounded_string_size(url, LH_CACHE_MAX_URL_BYTES);
    if (url_size == 0U || url_size > LH_CACHE_MAX_URL_BYTES) {
        return 0;
    }
    key_hash = key_hash_parts(name_space->scope, identity, identity_size,
                              (const unsigned char *)url, url_size);
    if (metadata_paths(cache, key_hash, shard, sizeof(shard),
                       path, LH_PATH_BYTES) != 0) {
        return -1;
    }
    result = read_file_bounded(path, LH_META_MAX_BYTES, blob, blob_size);
    if (result <= 0) {
        return result;
    }
    if (!parse_metadata(*blob, *blob_size, meta)) {
        free(*blob);
        *blob = NULL;
        *blob_size = 0U;
        return 0;
    }
    if (meta->scope != name_space->scope ||
        meta->identity_size != identity_size ||
        meta->url_size != url_size ||
        memcmp(meta->identity, identity, identity_size) != 0 ||
        memcmp(meta->url, url, url_size) != 0) {
        free(*blob);
        *blob = NULL;
        *blob_size = 0U;
        return 2;
    }
    return 1;
}

static int metadata_path_matches(lh_cache *cache,
                                 const char *actual_path,
                                 uint64_t key_hash)
{
    char shard[LH_PATH_BYTES];
    char expected[LH_PATH_BYTES];

    if (metadata_paths(cache, key_hash, shard, sizeof(shard),
                       expected, sizeof(expected)) != 0) {
        return 0;
    }
    return strcmp(actual_path, expected) == 0;
}

static int object_path_matches(lh_cache *cache,
                               const char *actual_path,
                               uint64_t content_hash)
{
    char shard[LH_PATH_BYTES];
    char expected[LH_PATH_BYTES];

    if (object_paths(cache, content_hash, shard, sizeof(shard),
                     expected, sizeof(expected)) != 0) {
        return 0;
    }
    return strcmp(actual_path, expected) == 0;
}

static void encode_object_header(unsigned char header[LH_OBJECT_HEADER_BYTES],
                                 uint64_t content_hash,
                                 uint64_t body_size)
{
    memset(header, 0, LH_OBJECT_HEADER_BYTES);
    memcpy(header, LH_OBJECT_MAGIC, 8U);
    put_u32(header + 8U, LH_FORMAT_VERSION);
    put_u32(header + 12U, LH_OBJECT_HEADER_BYTES);
    put_u64(header + 16U, content_hash);
    put_u64(header + 24U, body_size);
}

/*
 * Validates an object and optionally compares it to a proposed body.
 * Returns -1 system error, 0 missing, 1 exact body, 2 valid hash collision,
 * and 3 corrupt object.
 */
static int inspect_object(lh_cache *cache,
                          uint64_t expected_hash,
                          const unsigned char *proposed,
                          size_t proposed_size,
                          int compare_proposed,
                          uint64_t *stored_size_out)
{
    unsigned char header[LH_OBJECT_HEADER_BYTES];
    unsigned char chunk[8192];
    char shard[LH_PATH_BYTES];
    char path[LH_PATH_BYTES];
    struct stat status;
    uint64_t stored_hash;
    uint64_t stored_size;
    uint64_t remaining;
    uint64_t computed = hash_begin();
    size_t proposed_offset = 0U;
    int same = 1;
    int descriptor;

    if (object_paths(cache, expected_hash, shard, sizeof(shard),
                     path, sizeof(path)) != 0) {
        return -1;
    }
    descriptor = open(path, O_RDONLY);
    if (descriptor < 0) {
        return (errno == ENOENT || errno == ENOTDIR) ? 0 : -1;
    }
    if (fstat(descriptor, &status) != 0 ||
        status.st_size < 0 ||
        read_all(descriptor, header, sizeof(header)) != 0) {
        (void)close(descriptor);
        return 3;
    }
    stored_hash = get_u64(header + 16U);
    stored_size = get_u64(header + 24U);
    if (memcmp(header, LH_OBJECT_MAGIC, 8U) != 0 ||
        get_u32(header + 8U) != LH_FORMAT_VERSION ||
        get_u32(header + 12U) != LH_OBJECT_HEADER_BYTES ||
        stored_hash != expected_hash ||
        stored_size > LH_CACHE_ABSOLUTE_MAX_BODY_BYTES ||
        (uint64_t)status.st_size !=
            (uint64_t)LH_OBJECT_HEADER_BYTES + stored_size) {
        (void)close(descriptor);
        return 3;
    }

    remaining = stored_size;
    while (remaining != 0U) {
        size_t amount = remaining > sizeof(chunk) ?
                        sizeof(chunk) : (size_t)remaining;
        if (read_all(descriptor, chunk, amount) != 0) {
            (void)close(descriptor);
            return 3;
        }
        computed = hash_continue(computed, chunk, amount);
        if (compare_proposed &&
            (proposed_offset > proposed_size ||
             amount > proposed_size - proposed_offset ||
             memcmp(chunk, proposed + proposed_offset, amount) != 0)) {
            same = 0;
        }
        proposed_offset += amount;
        remaining -= amount;
    }
    if (close(descriptor) != 0) {
        return -1;
    }
    if (computed != stored_hash) {
        return 3;
    }
    if (stored_size_out != NULL) {
        *stored_size_out = stored_size;
    }
    if (compare_proposed &&
        (stored_size != (uint64_t)proposed_size || !same)) {
        return 2;
    }
    return 1;
}

static int write_object(lh_cache *cache,
                        uint64_t content_hash,
                        const unsigned char *body,
                        size_t body_size)
{
    unsigned char header[LH_OBJECT_HEADER_BYTES];
    char shard[LH_PATH_BYTES];
    char path[LH_PATH_BYTES];

    if (object_paths(cache, content_hash, shard, sizeof(shard),
                     path, sizeof(path)) != 0 ||
        require_directory(shard, 0700) != 0) {
        return -1;
    }
    encode_object_header(header, content_hash, body_size);
    return atomic_write(cache, shard, path, header, sizeof(header),
                        body, body_size);
}

/*
 * Returns -1 error, 0 newly written/repaired, 1 deduplicated, 2 collision.
 */
static int ensure_object(lh_cache *cache,
                         uint64_t content_hash,
                         const unsigned char *body,
                         size_t body_size)
{
    int status = inspect_object(cache, content_hash, body, body_size, 1, NULL);

    if (status < 0) {
        return -1;
    }
    if (status == 1) {
        return 1;
    }
    if (status == 2) {
        return 2;
    }
    if (write_object(cache, content_hash, body, body_size) != 0) {
        return -1;
    }
    return 0;
}

static int read_object(lh_cache *cache,
                       uint64_t content_hash,
                       uint64_t expected_size,
                       unsigned char **body)
{
    unsigned char header[LH_OBJECT_HEADER_BYTES];
    char shard[LH_PATH_BYTES];
    char path[LH_PATH_BYTES];
    unsigned char *buffer = NULL;
    uint64_t actual_hash;
    int descriptor;
    int saved_errno;

    *body = NULL;
    if (expected_size > cache->max_body_bytes ||
        expected_size > LH_CACHE_ABSOLUTE_MAX_BODY_BYTES ||
        object_paths(cache, content_hash, shard, sizeof(shard),
                     path, sizeof(path)) != 0) {
        return 0;
    }
    descriptor = open(path, O_RDONLY);
    if (descriptor < 0) {
        return (errno == ENOENT || errno == ENOTDIR) ? 0 : -1;
    }
    if (read_all(descriptor, header, sizeof(header)) != 0 ||
        memcmp(header, LH_OBJECT_MAGIC, 8U) != 0 ||
        get_u32(header + 8U) != LH_FORMAT_VERSION ||
        get_u32(header + 12U) != LH_OBJECT_HEADER_BYTES ||
        get_u64(header + 16U) != content_hash ||
        get_u64(header + 24U) != expected_size) {
        (void)close(descriptor);
        return 0;
    }
    if (expected_size != 0U) {
        buffer = malloc((size_t)expected_size);
        if (buffer == NULL) {
            saved_errno = errno;
            (void)close(descriptor);
            errno = saved_errno;
            return -1;
        }
    }
    if (read_all(descriptor, buffer, (size_t)expected_size) != 0) {
        (void)close(descriptor);
        free(buffer);
        return 0;
    }
    {
        unsigned char extra;
        ssize_t count = read(descriptor, &extra, 1U);
        if (count != 0) {
            (void)close(descriptor);
            free(buffer);
            return count < 0 ? -1 : 0;
        }
    }
    if (close(descriptor) != 0) {
        saved_errno = errno;
        free(buffer);
        errno = saved_errno;
        return -1;
    }
    actual_hash = lh_cache_content_hash(buffer, (size_t)expected_size);
    if (actual_hash != content_hash) {
        free(buffer);
        return 0;
    }
    *body = buffer;
    return 1;
}

static uint64_t journal_checksum(const unsigned char *header,
                                 const unsigned char *payload,
                                 size_t payload_size)
{
    uint64_t value = hash_continue(hash_begin(), header, 24U);
    return hash_continue(value, payload, payload_size);
}

static int write_journal_record_fd(int descriptor,
                                   uint32_t operation,
                                   const unsigned char *metadata,
                                   size_t metadata_size)
{
    unsigned char header[LH_JOURNAL_HEADER_BYTES];
    uint64_t checksum;

    if (metadata_size < LH_META_HEADER_BYTES ||
        metadata_size > LH_META_MAX_BYTES ||
        (operation != LH_JOURNAL_PUT &&
         operation != LH_JOURNAL_REMOVE)) {
        errno = EINVAL;
        return -1;
    }
    memset(header, 0, sizeof(header));
    memcpy(header, LH_JOURNAL_MAGIC, 8U);
    put_u32(header + 8U, LH_FORMAT_VERSION);
    put_u32(header + 12U,
            (uint32_t)(LH_JOURNAL_HEADER_BYTES + metadata_size));
    put_u32(header + 16U, operation);
    checksum = journal_checksum(header, metadata, metadata_size);
    put_u64(header + 24U, checksum);
    if (write_all(descriptor, header, sizeof(header)) != 0 ||
        write_all(descriptor, metadata, metadata_size) != 0) {
        return -1;
    }
    return 0;
}

static int append_journal(lh_cache *cache,
                          uint32_t operation,
                          const unsigned char *metadata,
                          size_t metadata_size)
{
    int descriptor = open(cache->journal_path,
                          O_WRONLY | O_APPEND | O_CREAT, 0600);
    int saved_errno;

    if (descriptor < 0) {
        return -1;
    }
    if (write_journal_record_fd(descriptor, operation,
                                metadata, metadata_size) != 0 ||
        fsync(descriptor) != 0) {
        saved_errno = errno;
        (void)close(descriptor);
        errno = saved_errno;
        return -1;
    }
    if (close(descriptor) != 0) {
        return -1;
    }
    cache->stats.journal_bytes +=
        (uint64_t)LH_JOURNAL_HEADER_BYTES + (uint64_t)metadata_size;
    cache->stats.disk_usage_bytes +=
        (uint64_t)LH_JOURNAL_HEADER_BYTES + (uint64_t)metadata_size;
    return 0;
}

static int write_metadata_file(lh_cache *cache,
                               const unsigned char *metadata,
                               size_t metadata_size)
{
    lh_meta_view meta;
    char shard[LH_PATH_BYTES];
    char path[LH_PATH_BYTES];

    if (!parse_metadata(metadata, metadata_size, &meta)) {
        errno = EINVAL;
        return -1;
    }
    if (metadata_paths(cache, meta.key_hash, shard, sizeof(shard),
                       path, sizeof(path)) != 0 ||
        require_directory(shard, 0700) != 0) {
        return -1;
    }
    return atomic_write(cache, shard, path, metadata, metadata_size,
                        NULL, 0U);
}

static int commit_metadata(lh_cache *cache,
                           const unsigned char *metadata,
                           size_t metadata_size)
{
    if (append_journal(cache, LH_JOURNAL_PUT,
                       metadata, metadata_size) != 0) {
        return -1;
    }
    return write_metadata_file(cache, metadata, metadata_size);
}

static int ends_with(const char *name, const char *suffix)
{
    size_t name_size = strlen(name);
    size_t suffix_size = strlen(suffix);

    return name_size >= suffix_size &&
           memcmp(name + name_size - suffix_size,
                  suffix, suffix_size) == 0;
}

/*
 * Iterates only recognized metadata files one shard below metadata_root.
 * Corrupt or misplaced files can optionally be removed during recovery.
 */
static int visit_metadata(lh_cache *cache,
                          int remove_corrupt,
                          lh_meta_visitor visitor,
                          void *context)
{
    DIR *root_directory;
    struct dirent *shard_item;
    char shard_path[LH_PATH_BYTES];
    char file_path[LH_PATH_BYTES];
    int result = 0;

    root_directory = opendir(cache->metadata_root);
    if (root_directory == NULL) {
        return -1;
    }
    while (result == 0 &&
           (shard_item = readdir(root_directory)) != NULL) {
        DIR *shard_directory;
        struct dirent *file_item;
        struct stat shard_status;
        int count;

        if (strcmp(shard_item->d_name, ".") == 0 ||
            strcmp(shard_item->d_name, "..") == 0) {
            continue;
        }
        count = snprintf(shard_path, sizeof(shard_path), "%s/%s",
                         cache->metadata_root, shard_item->d_name);
        if (count < 0 || (size_t)count >= sizeof(shard_path) ||
            lstat(shard_path, &shard_status) != 0 ||
            !S_ISDIR(shard_status.st_mode)) {
            continue;
        }
        shard_directory = opendir(shard_path);
        if (shard_directory == NULL) {
            result = -1;
            break;
        }
        while (result == 0 &&
               (file_item = readdir(shard_directory)) != NULL) {
            unsigned char *blob = NULL;
            size_t blob_size = 0U;
            lh_meta_view meta;
            int read_result;

            if (strcmp(file_item->d_name, ".") == 0 ||
                strcmp(file_item->d_name, "..") == 0) {
                continue;
            }
            count = snprintf(file_path, sizeof(file_path), "%s/%s",
                             shard_path, file_item->d_name);
            if (count < 0 || (size_t)count >= sizeof(file_path)) {
                result = -1;
                errno = ENAMETOOLONG;
                break;
            }
            if (strncmp(file_item->d_name, ".tmp-", 5U) == 0) {
                if (remove_corrupt && unlink(file_path) == 0) {
                    cache->stats.recovery_repairs++;
                }
                continue;
            }
            if (!ends_with(file_item->d_name, ".lhm")) {
                continue;
            }
            read_result = read_file_bounded(file_path, LH_META_MAX_BYTES,
                                            &blob, &blob_size);
            if (read_result < 0) {
                result = -1;
                break;
            }
            if (read_result == 0 ||
                !parse_metadata(blob, blob_size, &meta) ||
                !metadata_path_matches(cache, file_path, meta.key_hash)) {
                free(blob);
                if (remove_corrupt && unlink(file_path) == 0) {
                    cache->stats.recovery_repairs++;
                }
                continue;
            }
            if (visitor != NULL) {
                result = visitor(cache, file_path, &meta, context);
            }
            free(blob);
        }
        if (closedir(shard_directory) != 0 && result == 0) {
            result = -1;
        }
    }
    if (closedir(root_directory) != 0 && result == 0) {
        result = -1;
    }
    return result;
}

/*
 * Object visitor.  full_verify hashes the complete body and removes invalid
 * recognized objects when remove_corrupt is set.
 */
static int visit_objects(lh_cache *cache,
                         int full_verify,
                         int remove_corrupt,
                         lh_object_visitor visitor,
                         void *context)
{
    DIR *root_directory;
    struct dirent *shard_item;
    char shard_path[LH_PATH_BYTES];
    char file_path[LH_PATH_BYTES];
    int result = 0;

    root_directory = opendir(cache->objects_root);
    if (root_directory == NULL) {
        return -1;
    }
    while (result == 0 &&
           (shard_item = readdir(root_directory)) != NULL) {
        DIR *shard_directory;
        struct dirent *file_item;
        struct stat shard_status;
        int count;

        if (strcmp(shard_item->d_name, ".") == 0 ||
            strcmp(shard_item->d_name, "..") == 0) {
            continue;
        }
        count = snprintf(shard_path, sizeof(shard_path), "%s/%s",
                         cache->objects_root, shard_item->d_name);
        if (count < 0 || (size_t)count >= sizeof(shard_path) ||
            lstat(shard_path, &shard_status) != 0 ||
            !S_ISDIR(shard_status.st_mode)) {
            continue;
        }
        shard_directory = opendir(shard_path);
        if (shard_directory == NULL) {
            result = -1;
            break;
        }
        while (result == 0 &&
               (file_item = readdir(shard_directory)) != NULL) {
            unsigned char header[LH_OBJECT_HEADER_BYTES];
            struct stat file_status;
            uint64_t content_hash = 0U;
            uint64_t body_size = 0U;
            int valid = 0;
            int descriptor;

            if (strcmp(file_item->d_name, ".") == 0 ||
                strcmp(file_item->d_name, "..") == 0) {
                continue;
            }
            count = snprintf(file_path, sizeof(file_path), "%s/%s",
                             shard_path, file_item->d_name);
            if (count < 0 || (size_t)count >= sizeof(file_path)) {
                result = -1;
                errno = ENAMETOOLONG;
                break;
            }
            if (strncmp(file_item->d_name, ".tmp-", 5U) == 0) {
                if (remove_corrupt && unlink(file_path) == 0) {
                    cache->stats.recovery_repairs++;
                }
                continue;
            }
            if (!ends_with(file_item->d_name, ".lho")) {
                continue;
            }
            descriptor = open(file_path, O_RDONLY);
            if (descriptor >= 0 &&
                fstat(descriptor, &file_status) == 0 &&
                file_status.st_size >= 0 &&
                read_all(descriptor, header, sizeof(header)) == 0 &&
                memcmp(header, LH_OBJECT_MAGIC, 8U) == 0 &&
                get_u32(header + 8U) == LH_FORMAT_VERSION &&
                get_u32(header + 12U) == LH_OBJECT_HEADER_BYTES) {
                content_hash = get_u64(header + 16U);
                body_size = get_u64(header + 24U);
                valid = body_size <= LH_CACHE_ABSOLUTE_MAX_BODY_BYTES &&
                        (uint64_t)file_status.st_size ==
                            (uint64_t)LH_OBJECT_HEADER_BYTES + body_size &&
                        object_path_matches(cache, file_path, content_hash);
            }
            if (descriptor >= 0) {
                (void)close(descriptor);
            }
            if (valid && full_verify) {
                valid = inspect_object(cache, content_hash, NULL, 0U,
                                       0, NULL) == 1;
            }
            if (!valid) {
                if (remove_corrupt && unlink(file_path) == 0) {
                    cache->stats.recovery_repairs++;
                }
                continue;
            }
            if (visitor != NULL) {
                result = visitor(cache, file_path, content_hash, body_size,
                                 (uint64_t)file_status.st_size, context);
            }
        }
        if (closedir(shard_directory) != 0 && result == 0) {
            result = -1;
        }
    }
    if (closedir(root_directory) != 0 && result == 0) {
        result = -1;
    }
    return result;
}

static int apply_journal_record(lh_cache *cache,
                                uint32_t operation,
                                const unsigned char *metadata,
                                size_t metadata_size)
{
    lh_meta_view journal_meta;
    char shard[LH_PATH_BYTES];
    char path[LH_PATH_BYTES];
    unsigned char *existing_blob = NULL;
    size_t existing_size = 0U;
    lh_meta_view existing_meta;
    int read_result;

    if (!parse_metadata(metadata, metadata_size, &journal_meta) ||
        metadata_paths(cache, journal_meta.key_hash, shard, sizeof(shard),
                       path, sizeof(path)) != 0) {
        errno = EINVAL;
        return -1;
    }
    read_result = read_file_bounded(path, LH_META_MAX_BYTES,
                                    &existing_blob, &existing_size);
    if (read_result < 0) {
        return -1;
    }
    if (operation == LH_JOURNAL_PUT) {
        if (read_result == 1 &&
            parse_metadata(existing_blob, existing_size, &existing_meta) &&
            (existing_meta.scope != journal_meta.scope ||
             existing_meta.identity_size != journal_meta.identity_size ||
             existing_meta.url_size != journal_meta.url_size ||
             memcmp(existing_meta.identity, journal_meta.identity,
                    journal_meta.identity_size) != 0 ||
             memcmp(existing_meta.url, journal_meta.url,
                    journal_meta.url_size) != 0)) {
            free(existing_blob);
            return 0; /* Preserve a valid key-hash collision. */
        }
        free(existing_blob);
        return write_metadata_file(cache, metadata, metadata_size);
    }
    if (operation != LH_JOURNAL_REMOVE) {
        free(existing_blob);
        errno = EINVAL;
        return -1;
    }
    if (read_result == 1 &&
        parse_metadata(existing_blob, existing_size, &existing_meta) &&
        existing_meta.scope == journal_meta.scope &&
        existing_meta.identity_size == journal_meta.identity_size &&
        existing_meta.url_size == journal_meta.url_size &&
        memcmp(existing_meta.identity, journal_meta.identity,
               journal_meta.identity_size) == 0 &&
        memcmp(existing_meta.url, journal_meta.url,
               journal_meta.url_size) == 0) {
        if (unlink(path) != 0 && errno != ENOENT) {
            free(existing_blob);
            return -1;
        }
        (void)sync_directory(shard);
    }
    free(existing_blob);
    return 0;
}

static int recover_journal(lh_cache *cache)
{
    unsigned char header[LH_JOURNAL_HEADER_BYTES];
    struct stat status;
    off_t offset = 0;
    off_t valid_end = 0;
    int descriptor;
    int result = 0;

    descriptor = open(cache->journal_path, O_RDWR | O_CREAT, 0600);
    if (descriptor < 0) {
        return -1;
    }
    if (fstat(descriptor, &status) != 0) {
        result = -1;
        goto done;
    }
    while (offset <= status.st_size &&
           status.st_size - offset >= (off_t)LH_JOURNAL_HEADER_BYTES) {
        uint32_t record_size;
        uint32_t operation;
        size_t payload_size;
        unsigned char *payload;
        uint64_t expected_checksum;

        if (lseek(descriptor, offset, SEEK_SET) < 0 ||
            read_all(descriptor, header, sizeof(header)) != 0) {
            break;
        }
        record_size = get_u32(header + 12U);
        operation = get_u32(header + 16U);
        if (memcmp(header, LH_JOURNAL_MAGIC, 8U) != 0 ||
            get_u32(header + 8U) != LH_FORMAT_VERSION ||
            record_size < LH_JOURNAL_HEADER_BYTES + LH_META_HEADER_BYTES ||
            record_size > LH_JOURNAL_MAX_RECORD_BYTES ||
            (off_t)record_size > status.st_size - offset ||
            (operation != LH_JOURNAL_PUT &&
             operation != LH_JOURNAL_REMOVE) ||
            get_u32(header + 20U) != 0U) {
            break;
        }
        payload_size = (size_t)record_size - LH_JOURNAL_HEADER_BYTES;
        payload = malloc(payload_size);
        if (payload == NULL) {
            result = -1;
            goto done;
        }
        if (read_all(descriptor, payload, payload_size) != 0) {
            free(payload);
            break;
        }
        expected_checksum = journal_checksum(header, payload, payload_size);
        if (get_u64(header + 24U) != expected_checksum ||
            !parse_metadata(payload, payload_size,
                            &(lh_meta_view){0})) {
            free(payload);
            break;
        }
        if (apply_journal_record(cache, operation,
                                 payload, payload_size) != 0) {
            free(payload);
            result = -1;
            goto done;
        }
        free(payload);
        offset += (off_t)record_size;
        valid_end = offset;
    }
    if (valid_end != status.st_size) {
        if (ftruncate(descriptor, valid_end) != 0 ||
            fsync(descriptor) != 0) {
            result = -1;
            goto done;
        }
        cache->stats.recovery_repairs++;
    }

done:
    {
        int saved_errno = errno;
        if (close(descriptor) != 0 && result == 0) {
            return -1;
        }
        errno = saved_errno;
    }
    return result;
}

static int refs_add(lh_ref_list *list, uint64_t hash, uint64_t size)
{
    if (list->size == list->capacity) {
        size_t new_capacity;
        lh_object_ref *items;

        if (list->capacity > SIZE_MAX / 2U) {
            errno = ENOMEM;
            return -1;
        }
        new_capacity = list->capacity == 0U ?
                       64U : list->capacity * 2U;
        if (new_capacity > SIZE_MAX / sizeof(*items)) {
            errno = ENOMEM;
            return -1;
        }
        items = realloc(list->items, new_capacity * sizeof(*items));
        if (items == NULL) {
            return -1;
        }
        list->items = items;
        list->capacity = new_capacity;
    }
    list->items[list->size].hash = hash;
    list->items[list->size].size = size;
    list->size++;
    return 0;
}

static int compare_object_refs(const void *left, const void *right)
{
    const lh_object_ref *left_ref = left;
    const lh_object_ref *right_ref = right;

    if (left_ref->hash < right_ref->hash) {
        return -1;
    }
    if (left_ref->hash > right_ref->hash) {
        return 1;
    }
    if (left_ref->size < right_ref->size) {
        return -1;
    }
    if (left_ref->size > right_ref->size) {
        return 1;
    }
    return 0;
}

static int refs_contains(const lh_ref_list *list,
                         uint64_t hash,
                         uint64_t size)
{
    size_t lower = 0U;
    size_t upper = list->size;

    while (lower < upper) {
        size_t middle = lower + (upper - lower) / 2U;
        const lh_object_ref *reference = &list->items[middle];

        if (reference->hash < hash ||
            (reference->hash == hash && reference->size < size)) {
            lower = middle + 1U;
        } else if (reference->hash > hash ||
                   (reference->hash == hash &&
                    reference->size > size)) {
            upper = middle;
        } else {
            return 1;
        }
    }
    return 0;
}

typedef struct {
    lh_ref_list *refs;
} lh_recovery_meta_context;

static int recovery_meta_visitor(lh_cache *cache,
                                 const char *path,
                                 const lh_meta_view *meta,
                                 void *context)
{
    lh_recovery_meta_context *recovery = context;
    uint64_t stored_size = 0U;
    int object_status = inspect_object(cache, meta->content_hash,
                                       NULL, 0U, 0, &stored_size);

    if (object_status == 1 && stored_size == meta->body_size) {
        return refs_add(recovery->refs, meta->content_hash,
                        meta->body_size);
    }
    if (unlink(path) == 0) {
        cache->stats.recovery_repairs++;
    }
    return object_status < 0 ? -1 : 0;
}

typedef struct {
    const lh_ref_list *refs;
} lh_orphan_context;

static int orphan_object_visitor(lh_cache *cache,
                                 const char *path,
                                 uint64_t hash,
                                 uint64_t body_size,
                                 uint64_t file_size,
                                 void *context)
{
    lh_orphan_context *orphan = context;

    (void)file_size;
    if (!refs_contains(orphan->refs, hash, body_size) &&
        unlink(path) == 0) {
        cache->stats.recovery_repairs++;
    }
    return 0;
}

static int recover_storage(lh_cache *cache)
{
    lh_ref_list refs = {NULL, 0U, 0U};
    lh_recovery_meta_context meta_context;
    lh_orphan_context orphan_context;
    int result;

    result = visit_objects(cache, 1, 1, NULL, NULL);
    if (result != 0) {
        free(refs.items);
        return -1;
    }
    meta_context.refs = &refs;
    result = visit_metadata(cache, 1, recovery_meta_visitor,
                            &meta_context);
    if (result != 0) {
        free(refs.items);
        return -1;
    }
    if (refs.size > 1U) {
        qsort(refs.items, refs.size, sizeof(*refs.items),
              compare_object_refs);
    }
    orphan_context.refs = &refs;
    result = visit_objects(cache, 0, 1, orphan_object_visitor,
                           &orphan_context);
    free(refs.items);
    return result;
}

static int cleanup_root_temporaries(lh_cache *cache)
{
    DIR *directory;
    struct dirent *item;
    char path[LH_PATH_BYTES];

    directory = opendir(cache->root);
    if (directory == NULL) {
        return -1;
    }
    while ((item = readdir(directory)) != NULL) {
        struct stat status;
        int count;

        if (strncmp(item->d_name, ".tmp-", 5U) != 0) {
            continue;
        }
        count = snprintf(path, sizeof(path), "%s/%s",
                         cache->root, item->d_name);
        if (count < 0 || (size_t)count >= sizeof(path)) {
            (void)closedir(directory);
            errno = ENAMETOOLONG;
            return -1;
        }
        if (lstat(path, &status) == 0 && S_ISREG(status.st_mode) &&
            unlink(path) == 0) {
            cache->stats.recovery_repairs++;
        }
    }
    return closedir(directory);
}

static int sum_regular_files(const char *path, uint64_t *total, int depth)
{
    DIR *directory;
    struct dirent *item;
    struct stat status;
    char child[LH_PATH_BYTES];

    if (depth > 4 || lstat(path, &status) != 0) {
        return -1;
    }
    if (S_ISREG(status.st_mode)) {
        *total += (uint64_t)status.st_size;
        return 0;
    }
    if (!S_ISDIR(status.st_mode)) {
        return 0;
    }
    directory = opendir(path);
    if (directory == NULL) {
        return -1;
    }
    while ((item = readdir(directory)) != NULL) {
        int count;

        if (strcmp(item->d_name, ".") == 0 ||
            strcmp(item->d_name, "..") == 0) {
            continue;
        }
        count = snprintf(child, sizeof(child), "%s/%s",
                         path, item->d_name);
        if (count < 0 || (size_t)count >= sizeof(child) ||
            sum_regular_files(child, total, depth + 1) != 0) {
            (void)closedir(directory);
            return -1;
        }
    }
    return closedir(directory);
}

static int stats_meta_visitor(lh_cache *cache,
                              const char *path,
                              const lh_meta_view *meta,
                              void *context)
{
    (void)path;
    (void)context;
    cache->stats.url_entries++;
    cache->stats.metadata_bytes += (uint64_t)meta->blob_size;
    if ((meta->flags & LH_META_FLAG_PINNED) != 0U) {
        cache->stats.pinned_entries++;
    }
    return 0;
}

static int stats_object_visitor(lh_cache *cache,
                                const char *path,
                                uint64_t hash,
                                uint64_t body_size,
                                uint64_t file_size,
                                void *context)
{
    (void)path;
    (void)hash;
    (void)context;
    cache->stats.body_objects++;
    cache->stats.object_bytes += file_size;
    cache->stats.unique_body_bytes += body_size;
    return 0;
}

static int refresh_stats(lh_cache *cache)
{
    struct stat journal_status;
    uint64_t disk_usage = 0U;

    cache->stats.disk_usage_bytes = 0U;
    cache->stats.metadata_bytes = 0U;
    cache->stats.object_bytes = 0U;
    cache->stats.unique_body_bytes = 0U;
    cache->stats.journal_bytes = 0U;
    cache->stats.url_entries = 0U;
    cache->stats.body_objects = 0U;
    cache->stats.pinned_entries = 0U;
    if (visit_metadata(cache, 0, stats_meta_visitor, NULL) != 0 ||
        visit_objects(cache, 0, 0, stats_object_visitor, NULL) != 0 ||
        sum_regular_files(cache->root, &disk_usage, 0) != 0) {
        return -1;
    }
    if (stat(cache->journal_path, &journal_status) == 0 &&
        journal_status.st_size >= 0) {
        cache->stats.journal_bytes = (uint64_t)journal_status.st_size;
    }
    cache->stats.disk_usage_bytes = disk_usage;
    return 0;
}

typedef struct {
    int descriptor;
    int error;
} lh_compact_context;

static int compact_meta_visitor(lh_cache *cache,
                                const char *path,
                                const lh_meta_view *meta,
                                void *context)
{
    lh_compact_context *compact = context;

    (void)cache;
    (void)path;
    if (write_journal_record_fd(compact->descriptor, LH_JOURNAL_PUT,
                                meta->blob, meta->blob_size) != 0) {
        compact->error = 1;
        return -1;
    }
    return 0;
}

int lh_cache_compact_journal(lh_cache *cache)
{
    char temporary[LH_PATH_BYTES];
    lh_compact_context context;
    int descriptor;

    if (cache == NULL) {
        errno = EINVAL;
        return -1;
    }
    descriptor = create_temporary(cache, cache->root, temporary,
                                  sizeof(temporary));
    if (descriptor < 0) {
        return -1;
    }
    context.descriptor = descriptor;
    context.error = 0;
    if (visit_metadata(cache, 0, compact_meta_visitor, &context) != 0 ||
        context.error) {
        int saved_errno = errno;
        (void)close(descriptor);
        (void)unlink(temporary);
        errno = saved_errno;
        return -1;
    }
    if (commit_temporary(descriptor, temporary, cache->journal_path,
                         cache->root) != 0) {
        return -1;
    }
    return refresh_stats(cache);
}

static int metadata_is_referenced_visitor(lh_cache *cache,
                                          const char *path,
                                          const lh_meta_view *meta,
                                          void *context)
{
    const lh_object_ref *reference = context;

    (void)cache;
    (void)path;
    if (meta->content_hash == reference->hash &&
        meta->body_size == reference->size) {
        return 1;
    }
    return 0;
}

static int remove_object_if_unreferenced(lh_cache *cache,
                                         uint64_t content_hash,
                                         uint64_t body_size,
                                         int *removed)
{
    lh_object_ref reference;
    char shard[LH_PATH_BYTES];
    char path[LH_PATH_BYTES];
    int visit_result;

    *removed = 0;
    reference.hash = content_hash;
    reference.size = body_size;
    visit_result = visit_metadata(cache, 0,
                                  metadata_is_referenced_visitor,
                                  &reference);
    if (visit_result < 0) {
        return -1;
    }
    if (visit_result == 1) {
        return 0;
    }
    if (object_paths(cache, content_hash, shard, sizeof(shard),
                     path, sizeof(path)) != 0) {
        return -1;
    }
    if (unlink(path) == 0) {
        *removed = 1;
        (void)sync_directory(shard);
        return 0;
    }
    return errno == ENOENT ? 0 : -1;
}

static unsigned char *duplicate_bytes(const unsigned char *data,
                                      size_t size,
                                      int null_for_empty)
{
    unsigned char *copy;

    if (size == 0U && null_for_empty) {
        return NULL;
    }
    copy = malloc(size + 1U);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, data, size);
    copy[size] = '\0';
    return copy;
}

static lh_cache_lookup_result record_miss(lh_cache *cache)
{
    cache->stats.misses++;
    return LH_CACHE_MISS;
}

static int update_access_time(lh_cache *cache,
                              const lh_meta_view *meta,
                              int64_t accessed_at)
{
    unsigned char replacement[LH_META_MAX_BYTES];
    size_t replacement_size;

    if (accessed_at <= meta->accessed_at ||
        encode_metadata_from_view(replacement, &replacement_size, meta,
                                  accessed_at, meta->flags) != 0) {
        return 0;
    }
    return commit_metadata(cache, replacement, replacement_size);
}

static void maybe_compact_journal(lh_cache *cache)
{
    uint64_t threshold;

    if (cache->stats.metadata_bytes >
        (UINT64_MAX - UINT64_C(65536)) / UINT64_C(4)) {
        threshold = UINT64_MAX;
    } else {
        threshold = cache->stats.metadata_bytes * UINT64_C(4) +
                    UINT64_C(65536);
    }
    if (cache->stats.journal_bytes > threshold) {
        (void)lh_cache_compact_journal(cache);
    }
}

lh_cache_lookup_result lh_cache_lookup_scoped(
    lh_cache *cache,
    const lh_cache_namespace *name_space,
    const char *url,
    int64_t now_unix_seconds,
    lh_cache_entry *out)
{
    unsigned char *metadata = NULL;
    size_t metadata_size = 0U;
    lh_meta_view meta;
    char path[LH_PATH_BYTES];
    unsigned char *body = NULL;
    int read_result;

    if (cache == NULL || name_space == NULL || url == NULL || out == NULL ||
        now_unix_seconds < 0) {
        errno = EINVAL;
        return LH_CACHE_LOOKUP_ERROR;
    }
    memset(out, 0, sizeof(*out));
    read_result = read_metadata_key(cache, name_space, url, &metadata,
                                    &metadata_size, &meta, path);
    if (read_result < 0) {
        return LH_CACHE_LOOKUP_ERROR;
    }
    if (read_result == 0 || read_result == 2 ||
        meta.body_size > cache->max_body_bytes) {
        free(metadata);
        return record_miss(cache);
    }
    read_result = read_object(cache, meta.content_hash,
                              meta.body_size, &body);
    if (read_result < 0) {
        free(metadata);
        return LH_CACHE_LOOKUP_ERROR;
    }
    if (read_result == 0) {
        free(metadata);
        return record_miss(cache);
    }

    out->url = (char *)duplicate_bytes(meta.url, meta.url_size, 0);
    out->content_type = (char *)duplicate_bytes(
        meta.content_type, meta.content_type_size, 0);
    out->identity = (char *)duplicate_bytes(
        meta.identity, meta.identity_size, 1);
    out->etag = (char *)duplicate_bytes(meta.etag, meta.etag_size, 1);
    out->last_modified = (char *)duplicate_bytes(
        meta.last_modified, meta.last_modified_size, 1);
    if (out->url == NULL || out->content_type == NULL ||
        (meta.identity_size != 0U && out->identity == NULL) ||
        (meta.etag_size != 0U && out->etag == NULL) ||
        (meta.last_modified_size != 0U && out->last_modified == NULL)) {
        int saved_errno = errno;
        free(body);
        free(metadata);
        lh_cache_entry_free(out);
        errno = saved_errno;
        return LH_CACHE_LOOKUP_ERROR;
    }
    out->status_code = (int)meta.status_code;
    out->body = body;
    out->body_size = (size_t)meta.body_size;
    out->stored_at = meta.stored_at;
    out->expires_at = meta.expires_at;
    out->content_hash = meta.content_hash;
    out->scope = meta.scope;
    out->last_accessed_at = meta.accessed_at;
    out->pinned = (meta.flags & LH_META_FLAG_PINNED) != 0U;

    cache->stats.bytes_served += meta.body_size;
    if (update_access_time(cache, &meta, now_unix_seconds) == 0 &&
        now_unix_seconds > out->last_accessed_at) {
        out->last_accessed_at = now_unix_seconds;
    }
    free(metadata);
    maybe_compact_journal(cache);
    if (out->expires_at != 0 &&
        now_unix_seconds >= out->expires_at) {
        cache->stats.misses++;
        cache->stats.stales++;
        return LH_CACHE_STALE;
    }
    cache->stats.hits++;
    return LH_CACHE_HIT;
}

lh_cache_lookup_result lh_cache_lookup(lh_cache *cache,
                                       const char *url,
                                       int64_t now_unix_seconds,
                                       lh_cache_entry *out)
{
    static const lh_cache_namespace public_namespace = {
        LH_CACHE_SCOPE_PUBLIC, NULL
    };
    return lh_cache_lookup_scoped(cache, &public_namespace, url,
                                  now_unix_seconds, out);
}

lh_cache_store_result lh_cache_store_scoped(
    lh_cache *cache,
    const lh_cache_namespace *name_space,
    const char *url,
    const lh_cache_response *response,
    const lh_cache_validators *validators)
{
    const unsigned char *identity;
    const unsigned char *etag = (const unsigned char *)"";
    const unsigned char *last_modified = (const unsigned char *)"";
    size_t identity_size;
    size_t url_size;
    size_t content_type_size;
    size_t etag_size = 0U;
    size_t last_modified_size = 0U;
    unsigned char *existing_blob = NULL;
    size_t existing_size = 0U;
    lh_meta_view existing_meta;
    char existing_path[LH_PATH_BYTES];
    int existing_result;
    int object_result;
    uint64_t content_hash;
    uint32_t flags = 0U;
    unsigned char metadata[LH_META_MAX_BYTES];
    size_t metadata_size;
    uint64_t old_hash = 0U;
    uint64_t old_size = 0U;
    int had_old_object = 0;

    if (cache == NULL || name_space == NULL || url == NULL ||
        response == NULL || response->content_type == NULL ||
        (response->body_size != 0U && response->body == NULL) ||
        response->status_code < 100 || response->status_code > 999 ||
        response->stored_at < 0 || response->expires_at < 0 ||
        namespace_parts(name_space, &identity, &identity_size) != 0) {
        errno = EINVAL;
        return LH_CACHE_STORE_ERROR;
    }
    url_size = bounded_string_size(url, LH_CACHE_MAX_URL_BYTES);
    content_type_size = bounded_string_size(
        response->content_type, LH_CACHE_MAX_CONTENT_TYPE_BYTES);
    if (validators != NULL) {
        if (validators->etag != NULL) {
            etag_size = bounded_string_size(
                validators->etag, LH_CACHE_MAX_VALIDATOR_BYTES);
            etag = (const unsigned char *)validators->etag;
        }
        if (validators->last_modified != NULL) {
            last_modified_size = bounded_string_size(
                validators->last_modified, LH_CACHE_MAX_VALIDATOR_BYTES);
            last_modified = (const unsigned char *)validators->last_modified;
        }
    }
    if (url_size == 0U || url_size > LH_CACHE_MAX_URL_BYTES ||
        content_type_size > LH_CACHE_MAX_CONTENT_TYPE_BYTES ||
        etag_size > LH_CACHE_MAX_VALIDATOR_BYTES ||
        last_modified_size > LH_CACHE_MAX_VALIDATOR_BYTES ||
        response->body_size > cache->max_body_bytes ||
        response->body_size > LH_CACHE_ABSOLUTE_MAX_BODY_BYTES) {
        errno = EFBIG;
        return LH_CACHE_STORE_TOO_LARGE;
    }

    existing_result = read_metadata_key(
        cache, name_space, url, &existing_blob, &existing_size,
        &existing_meta, existing_path);
    if (existing_result < 0) {
        return LH_CACHE_STORE_ERROR;
    }
    if (existing_result == 2) {
        errno = EEXIST;
        return LH_CACHE_STORE_COLLISION;
    }
    if (existing_result == 1) {
        flags = existing_meta.flags;
        old_hash = existing_meta.content_hash;
        old_size = existing_meta.body_size;
        had_old_object = 1;
    }

    content_hash = lh_cache_content_hash(response->body,
                                         response->body_size);
    object_result = ensure_object(cache, content_hash, response->body,
                                  response->body_size);
    if (object_result < 0) {
        free(existing_blob);
        return LH_CACHE_STORE_ERROR;
    }
    if (object_result == 2) {
        free(existing_blob);
        errno = EEXIST;
        return LH_CACHE_STORE_COLLISION;
    }

    if (encode_metadata(
            metadata, &metadata_size, name_space->scope,
            identity, identity_size, (const unsigned char *)url, url_size,
            (uint32_t)response->status_code,
            (const unsigned char *)response->content_type,
            content_type_size, content_hash, response->body_size,
            response->stored_at, response->expires_at, response->stored_at,
            flags, etag, etag_size, last_modified,
            last_modified_size) != 0 ||
        commit_metadata(cache, metadata, metadata_size) != 0) {
        free(existing_blob);
        return LH_CACHE_STORE_ERROR;
    }
    free(existing_blob);

    if (had_old_object &&
        (old_hash != content_hash ||
         old_size != (uint64_t)response->body_size)) {
        int removed;
        (void)remove_object_if_unreferenced(cache, old_hash,
                                            old_size, &removed);
    }
    cache->stats.stores++;
    cache->stats.bytes_written += (uint64_t)response->body_size;
    if (object_result == 1) {
        cache->stats.dedup_hits++;
        cache->stats.deduplicated_bytes +=
            (uint64_t)response->body_size;
    }
    (void)refresh_stats(cache);
    maybe_compact_journal(cache);
    if (cache->capacity_bytes != 0U &&
        cache->stats.disk_usage_bytes > cache->capacity_bytes) {
        (void)lh_cache_prune(cache, cache->capacity_bytes, NULL);
    }
    return LH_CACHE_STORE_OK;
}

lh_cache_store_result lh_cache_store(lh_cache *cache,
                                     const char *url,
                                     const lh_cache_response *response)
{
    static const lh_cache_namespace public_namespace = {
        LH_CACHE_SCOPE_PUBLIC, NULL
    };
    return lh_cache_store_scoped(cache, &public_namespace, url,
                                 response, NULL);
}

static int set_pin_scoped(lh_cache *cache,
                          const lh_cache_namespace *name_space,
                          const char *url,
                          int pinned)
{
    unsigned char *metadata = NULL;
    size_t metadata_size = 0U;
    lh_meta_view meta;
    char path[LH_PATH_BYTES];
    unsigned char replacement[LH_META_MAX_BYTES];
    size_t replacement_size;
    uint32_t flags;
    int result;

    if (cache == NULL || name_space == NULL || url == NULL) {
        errno = EINVAL;
        return -1;
    }
    result = read_metadata_key(cache, name_space, url, &metadata,
                               &metadata_size, &meta, path);
    if (result < 0) {
        return -1;
    }
    if (result != 1) {
        free(metadata);
        return 0;
    }
    flags = meta.flags;
    if (pinned) {
        flags |= LH_META_FLAG_PINNED;
    } else {
        flags &= ~LH_META_FLAG_PINNED;
    }
    if (flags != meta.flags &&
        (encode_metadata_from_view(replacement, &replacement_size,
                                   &meta, meta.accessed_at, flags) != 0 ||
         commit_metadata(cache, replacement, replacement_size) != 0)) {
        free(metadata);
        return -1;
    }
    free(metadata);
    (void)refresh_stats(cache);
    maybe_compact_journal(cache);
    return 1;
}

int lh_cache_pin_scoped(lh_cache *cache,
                        const lh_cache_namespace *name_space,
                        const char *url)
{
    return set_pin_scoped(cache, name_space, url, 1);
}

int lh_cache_unpin_scoped(lh_cache *cache,
                          const lh_cache_namespace *name_space,
                          const char *url)
{
    return set_pin_scoped(cache, name_space, url, 0);
}

int lh_cache_pin(lh_cache *cache, const char *url)
{
    static const lh_cache_namespace public_namespace = {
        LH_CACHE_SCOPE_PUBLIC, NULL
    };
    return lh_cache_pin_scoped(cache, &public_namespace, url);
}

int lh_cache_unpin(lh_cache *cache, const char *url)
{
    static const lh_cache_namespace public_namespace = {
        LH_CACHE_SCOPE_PUBLIC, NULL
    };
    return lh_cache_unpin_scoped(cache, &public_namespace, url);
}

int lh_cache_remove_scoped(lh_cache *cache,
                           const lh_cache_namespace *name_space,
                           const char *url)
{
    unsigned char *metadata = NULL;
    size_t metadata_size = 0U;
    lh_meta_view meta;
    char path[LH_PATH_BYTES];
    char shard[LH_PATH_BYTES];
    uint64_t content_hash;
    uint64_t body_size;
    int result;
    int removed;

    if (cache == NULL || name_space == NULL || url == NULL) {
        errno = EINVAL;
        return -1;
    }
    result = read_metadata_key(cache, name_space, url, &metadata,
                               &metadata_size, &meta, path);
    if (result < 0) {
        return -1;
    }
    if (result != 1) {
        free(metadata);
        return 0;
    }
    content_hash = meta.content_hash;
    body_size = meta.body_size;
    if (append_journal(cache, LH_JOURNAL_REMOVE,
                       metadata, metadata_size) != 0) {
        free(metadata);
        return -1;
    }
    if (metadata_paths(cache, meta.key_hash, shard, sizeof(shard),
                       path, sizeof(path)) != 0 ||
        (unlink(path) != 0 && errno != ENOENT)) {
        free(metadata);
        return -1;
    }
    (void)sync_directory(shard);
    free(metadata);
    if (remove_object_if_unreferenced(cache, content_hash,
                                      body_size, &removed) != 0) {
        return -1;
    }
    cache->stats.removed_entries++;
    (void)refresh_stats(cache);
    maybe_compact_journal(cache);
    return 1;
}

int lh_cache_remove(lh_cache *cache, const char *url)
{
    static const lh_cache_namespace public_namespace = {
        LH_CACHE_SCOPE_PUBLIC, NULL
    };
    return lh_cache_remove_scoped(cache, &public_namespace, url);
}

typedef struct {
    unsigned char *metadata;
    size_t metadata_size;
    int64_t oldest;
    uint64_t key_hash;
    uint64_t pinned;
} lh_prune_candidate;

static int candidate_meta_visitor(lh_cache *cache,
                                  const char *path,
                                  const lh_meta_view *meta,
                                  void *context)
{
    lh_prune_candidate *candidate = context;
    int64_t age = meta->accessed_at != 0 ?
                  meta->accessed_at : meta->stored_at;

    (void)cache;
    (void)path;
    if ((meta->flags & LH_META_FLAG_PINNED) != 0U) {
        candidate->pinned++;
        return 0;
    }
    if (candidate->metadata == NULL || age < candidate->oldest ||
        (age == candidate->oldest &&
         meta->key_hash < candidate->key_hash)) {
        unsigned char *copy = malloc(meta->blob_size);
        if (copy == NULL) {
            return -1;
        }
        memcpy(copy, meta->blob, meta->blob_size);
        free(candidate->metadata);
        candidate->metadata = copy;
        candidate->metadata_size = meta->blob_size;
        candidate->oldest = age;
        candidate->key_hash = meta->key_hash;
    }
    return 0;
}

static int remove_metadata_blob(lh_cache *cache,
                                const unsigned char *metadata,
                                size_t metadata_size,
                                int *object_removed)
{
    lh_meta_view meta;
    char shard[LH_PATH_BYTES];
    char path[LH_PATH_BYTES];

    if (!parse_metadata(metadata, metadata_size, &meta) ||
        append_journal(cache, LH_JOURNAL_REMOVE,
                       metadata, metadata_size) != 0 ||
        metadata_paths(cache, meta.key_hash, shard, sizeof(shard),
                       path, sizeof(path)) != 0) {
        return -1;
    }
    if (unlink(path) != 0 && errno != ENOENT) {
        return -1;
    }
    (void)sync_directory(shard);
    return remove_object_if_unreferenced(cache, meta.content_hash,
                                         meta.body_size, object_removed);
}

int lh_cache_prune(lh_cache *cache,
                   uint64_t target_bytes,
                   lh_cache_prune_result *result)
{
    lh_cache_prune_result local_result;

    if (cache == NULL) {
        errno = EINVAL;
        return -1;
    }
    memset(&local_result, 0, sizeof(local_result));
    if (lh_cache_compact_journal(cache) != 0 ||
        refresh_stats(cache) != 0) {
        return -1;
    }
    local_result.before_bytes = cache->stats.disk_usage_bytes;
    while (cache->stats.disk_usage_bytes > target_bytes) {
        lh_prune_candidate candidate;
        int object_removed = 0;

        memset(&candidate, 0, sizeof(candidate));
        candidate.oldest = INT64_MAX;
        if (visit_metadata(cache, 0, candidate_meta_visitor,
                           &candidate) != 0) {
            free(candidate.metadata);
            return -1;
        }
        local_result.pinned_skipped = candidate.pinned;
        if (candidate.metadata == NULL) {
            break;
        }
        if (remove_metadata_blob(cache, candidate.metadata,
                                 candidate.metadata_size,
                                 &object_removed) != 0) {
            free(candidate.metadata);
            return -1;
        }
        free(candidate.metadata);
        local_result.entries_removed++;
        local_result.objects_removed += (uint64_t)object_removed;
        cache->stats.pruned_entries++;
        if (lh_cache_compact_journal(cache) != 0 ||
            refresh_stats(cache) != 0) {
            return -1;
        }
    }
    local_result.after_bytes = cache->stats.disk_usage_bytes;
    local_result.target_met =
        local_result.after_bytes <= target_bytes;
    if (result != NULL) {
        *result = local_result;
    }
    return 0;
}

int lh_cache_set_capacity(lh_cache *cache, uint64_t capacity_bytes)
{
    if (cache == NULL) {
        errno = EINVAL;
        return -1;
    }
    cache->capacity_bytes = capacity_bytes;
    if (capacity_bytes != 0U &&
        cache->stats.disk_usage_bytes > capacity_bytes) {
        return lh_cache_prune(cache, capacity_bytes, NULL);
    }
    return 0;
}

void lh_cache_entry_free(lh_cache_entry *entry)
{
    if (entry == NULL) {
        return;
    }
    free(entry->url);
    free(entry->content_type);
    free(entry->body);
    free(entry->identity);
    free(entry->etag);
    free(entry->last_modified);
    memset(entry, 0, sizeof(*entry));
}

void lh_cache_get_stats(const lh_cache *cache, lh_cache_stats *out)
{
    if (out == NULL) {
        return;
    }
    if (cache == NULL) {
        memset(out, 0, sizeof(*out));
        return;
    }
    *out = cache->stats;
}

int lh_cache_open(lh_cache **out, const lh_cache_options *options)
{
    lh_cache *cache;
    size_t root_size;
    size_t max_body_size;
    int count;

    if (out == NULL || options == NULL || options->root == NULL) {
        errno = EINVAL;
        return -1;
    }
    *out = NULL;
    root_size = bounded_string_size(options->root,
                                    LH_CACHE_MAX_ROOT_BYTES);
    if (root_size > LH_CACHE_MAX_ROOT_BYTES) {
        errno = ENAMETOOLONG;
        return -1;
    }
    while (root_size > 1U &&
           options->root[root_size - 1U] == '/') {
        root_size--;
    }
    if (!valid_root(options->root, root_size)) {
        errno = EINVAL;
        return -1;
    }
    max_body_size = options->max_body_bytes == 0U ?
                    LH_CACHE_DEFAULT_MAX_BODY_BYTES :
                    options->max_body_bytes;
    if (max_body_size > LH_CACHE_ABSOLUTE_MAX_BODY_BYTES) {
        errno = EFBIG;
        return -1;
    }

    cache = calloc(1U, sizeof(*cache));
    if (cache == NULL) {
        return -1;
    }
    memcpy(cache->root, options->root, root_size);
    cache->root[root_size] = '\0';
    cache->max_body_bytes = max_body_size;
    cache->capacity_bytes = 0U;
    count = snprintf(cache->metadata_root, sizeof(cache->metadata_root),
                     "%s/metadata", cache->root);
    if (count < 0 || (size_t)count >= sizeof(cache->metadata_root)) {
        free(cache);
        errno = ENAMETOOLONG;
        return -1;
    }
    count = snprintf(cache->objects_root, sizeof(cache->objects_root),
                     "%s/objects", cache->root);
    if (count < 0 || (size_t)count >= sizeof(cache->objects_root)) {
        free(cache);
        errno = ENAMETOOLONG;
        return -1;
    }
    count = snprintf(cache->journal_path, sizeof(cache->journal_path),
                     "%s/url.journal", cache->root);
    if (count < 0 || (size_t)count >= sizeof(cache->journal_path)) {
        free(cache);
        errno = ENAMETOOLONG;
        return -1;
    }
    if (make_directories(cache->root) != 0 ||
        require_directory(cache->metadata_root, 0700) != 0 ||
        require_directory(cache->objects_root, 0700) != 0 ||
        cleanup_root_temporaries(cache) != 0 ||
        recover_journal(cache) != 0 ||
        recover_storage(cache) != 0 ||
        lh_cache_compact_journal(cache) != 0 ||
        refresh_stats(cache) != 0) {
        int saved_errno = errno;
        free(cache);
        errno = saved_errno;
        return -1;
    }
    *out = cache;
    return 0;
}

void lh_cache_close(lh_cache *cache)
{
    free(cache);
}
