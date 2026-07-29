#ifndef LH_CACHE_H
#define LH_CACHE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LH_CACHE_MAX_ROOT_BYTES 1024U
#define LH_CACHE_MAX_URL_BYTES 2048U
#define LH_CACHE_MAX_CONTENT_TYPE_BYTES 255U
#define LH_CACHE_MAX_IDENTITY_BYTES 128U
#define LH_CACHE_MAX_VALIDATOR_BYTES 255U
#define LH_CACHE_DEFAULT_MAX_BODY_BYTES (8U * 1024U * 1024U)
#define LH_CACHE_ABSOLUTE_MAX_BODY_BYTES (64U * 1024U * 1024U)

typedef struct lh_cache lh_cache;

/*
 * This structure deliberately remains two fields wide for source compatibility
 * with the feasibility server, which initializes the fields individually.
 * Capacity can be enabled after open with lh_cache_set_capacity().
 */
typedef struct {
    const char *root;
    size_t max_body_bytes;
} lh_cache_options;

typedef enum {
    LH_CACHE_SCOPE_PUBLIC = 0,
    LH_CACHE_SCOPE_GROUP = 1,
    LH_CACHE_SCOPE_PRIVATE = 2,
    LH_CACHE_SCOPE_ADMIN = 3
} lh_cache_scope;

/*
 * PUBLIC requires a NULL or empty identity.  Every other scope requires an
 * exact, authenticated caller/group identity.  The cache compares both fields
 * on disk and never falls back to another scope or identity.
 */
typedef struct {
    lh_cache_scope scope;
    const char *identity;
} lh_cache_namespace;

typedef struct {
    const char *etag;
    const char *last_modified;
} lh_cache_validators;

/*
 * Keep the original response layout intact.  Conditional-request validators
 * are supplied separately to lh_cache_store_scoped().
 */
typedef struct {
    int status_code;
    const char *content_type;
    const unsigned char *body;
    size_t body_size;
    int64_t stored_at;
    int64_t expires_at;
} lh_cache_response;

typedef struct {
    char *url;
    int status_code;
    char *content_type;
    unsigned char *body;
    size_t body_size;
    int64_t stored_at;
    int64_t expires_at;
    uint64_t content_hash;

    /* M1 fields appended for compatibility with existing callers. */
    lh_cache_scope scope;
    char *identity;
    char *etag;
    char *last_modified;
    int64_t last_accessed_at;
    int pinned;
} lh_cache_entry;

typedef enum {
    LH_CACHE_LOOKUP_ERROR = -1,
    LH_CACHE_MISS = 0,
    LH_CACHE_HIT = 1,
    LH_CACHE_STALE = 2
} lh_cache_lookup_result;

typedef enum {
    LH_CACHE_STORE_ERROR = -1,
    LH_CACHE_STORE_OK = 0,
    LH_CACHE_STORE_COLLISION = 1,
    LH_CACHE_STORE_TOO_LARGE = 2
} lh_cache_store_result;

typedef struct {
    uint64_t stores;
    uint64_t hits;
    /*
     * Stale and corrupt entries increment misses.  Stale entries additionally
     * increment stales, so hits + misses equals the number of lookups.
     */
    uint64_t misses;
    uint64_t stales;
    /* Logical response bytes accepted/returned, retained from the P0 API. */
    uint64_t bytes_written;
    uint64_t bytes_served;

    /* Current regular-file sizes and persistent object counts. */
    uint64_t disk_usage_bytes;
    uint64_t metadata_bytes;
    uint64_t object_bytes;
    uint64_t unique_body_bytes;
    uint64_t journal_bytes;
    uint64_t url_entries;
    uint64_t body_objects;
    uint64_t pinned_entries;

    /* Runtime operational counters. */
    uint64_t dedup_hits;
    uint64_t deduplicated_bytes;
    uint64_t pruned_entries;
    uint64_t removed_entries;
    uint64_t recovery_repairs;
} lh_cache_stats;

typedef struct {
    uint64_t before_bytes;
    uint64_t after_bytes;
    uint64_t entries_removed;
    uint64_t objects_removed;
    uint64_t pinned_skipped;
    int target_met;
} lh_cache_prune_result;

int lh_cache_open(lh_cache **out, const lh_cache_options *options);
void lh_cache_close(lh_cache *cache);

/*
 * Compatibility entry points use the PUBLIC namespace and no validators.
 * Objects are written body-first, journaled, then metadata is atomically
 * replaced.  A valid hash collision is preserved and reported.
 */
lh_cache_store_result lh_cache_store(lh_cache *cache,
                                     const char *url,
                                     const lh_cache_response *response);
lh_cache_lookup_result lh_cache_lookup(lh_cache *cache,
                                       const char *url,
                                       int64_t now_unix_seconds,
                                       lh_cache_entry *out);

lh_cache_store_result lh_cache_store_scoped(
    lh_cache *cache,
    const lh_cache_namespace *name_space,
    const char *url,
    const lh_cache_response *response,
    const lh_cache_validators *validators);

lh_cache_lookup_result lh_cache_lookup_scoped(
    lh_cache *cache,
    const lh_cache_namespace *name_space,
    const char *url,
    int64_t now_unix_seconds,
    lh_cache_entry *out);

/*
 * Pin/unpin/remove return 1 when the exact key exists and the operation
 * succeeds, 0 for an absent/corrupt/different-collision key, and -1 on a
 * system or argument error.
 */
int lh_cache_pin(lh_cache *cache, const char *url);
int lh_cache_unpin(lh_cache *cache, const char *url);
int lh_cache_remove(lh_cache *cache, const char *url);
int lh_cache_pin_scoped(lh_cache *cache,
                        const lh_cache_namespace *name_space,
                        const char *url);
int lh_cache_unpin_scoped(lh_cache *cache,
                          const lh_cache_namespace *name_space,
                          const char *url);
int lh_cache_remove_scoped(lh_cache *cache,
                           const lh_cache_namespace *name_space,
                           const char *url);

/*
 * A zero automatic capacity disables store-time pruning.  Explicit prune
 * accepts zero as a target and removes every unpinned entry it can.
 */
int lh_cache_set_capacity(lh_cache *cache, uint64_t capacity_bytes);
int lh_cache_prune(lh_cache *cache,
                   uint64_t target_bytes,
                   lh_cache_prune_result *result);

/* Rewrites the append-only URL journal as one checksummed PUT per live key. */
int lh_cache_compact_journal(lh_cache *cache);

void lh_cache_entry_free(lh_cache_entry *entry);
void lh_cache_get_stats(const lh_cache *cache, lh_cache_stats *out);

uint64_t lh_cache_url_hash(const char *url);
uint64_t lh_cache_content_hash(const void *data, size_t size);
uint64_t lh_cache_key_hash(const lh_cache_namespace *name_space,
                           const char *url);

#ifdef __cplusplus
}
#endif

#endif
