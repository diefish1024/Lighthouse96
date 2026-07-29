#ifndef LH_PACK_H
#define LH_PACK_H

#include <stddef.h>
#include <stdint.h>

#define LH_PACK_MAX_USER_BYTES 63u
#define LH_PACK_MAX_URL_BYTES 2048u
#define LH_PACK_MAX_TITLE_BYTES 511u
#define LH_PACK_MAX_CONTENT_TYPE_BYTES 255u
#define LH_PACK_DEFAULT_VOLUME_BYTES (UINT64_C(1400) * UINT64_C(1024))
#define LH_PACK_MAX_DOCUMENTS 4096u

typedef enum {
    LH_PACK_OK = 0,
    LH_PACK_INVALID = -1,
    LH_PACK_IO_ERROR = -2,
    LH_PACK_TOO_LARGE = -3,
    LH_PACK_COLLISION = -4
} lh_pack_result;

typedef struct {
    const char *root;
    const char *user_id;
    /* Zero selects a 1.4 MiB removable-media-friendly volume. */
    uint64_t volume_bytes;
} lh_pack_options;

typedef struct {
    const char *source_url;
    const char *title;
    const char *content_type;
    const unsigned char *data;
    size_t size;
    int64_t fetched_at;
} lh_pack_document;

typedef struct {
    size_t documents;
    size_t volumes;
    size_t new_objects;
    size_t reused_objects;
    uint64_t bytes_written;
    uint64_t logical_bytes;
} lh_pack_stats;

/*
 * Build or incrementally update root/user_id. Content objects are immutable
 * and reused by hash; HTML indexes and the binary manifest are replaced
 * atomically. The caller supplies dependency-closed documents (page plus any
 * cached images/attachments it requires).
 */
lh_pack_result lh_pack_build(const lh_pack_options *options,
                             const lh_pack_document *documents,
                             size_t document_count,
                             lh_pack_stats *stats);

uint64_t lh_pack_content_hash(const void *data, size_t size);
const char *lh_pack_strerror(lh_pack_result result);

#endif

