#ifndef LH_WATCH_H
#define LH_WATCH_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LH_WATCH_MAX_USER_BYTES 127U
#define LH_WATCH_MAX_URL_BYTES 2048U
#define LH_WATCH_MAX_LAST_MODIFIED_BYTES 255U
#define LH_WATCH_MAX_TITLE_BYTES 511U
#define LH_WATCH_MAX_TEXT_BYTES (256U * 1024U)
#define LH_WATCH_SUMMARY_BYTES 4096U
#define LH_WATCH_DEFAULT_MAX_SUBSCRIPTIONS 4096U
#define LH_WATCH_IMMEDIATE_SECONDS 900
#define LH_WATCH_DAILY_SECONDS 86400
#define LH_WATCH_WEEKLY_SECONDS 604800

typedef struct lh_watch lh_watch;

typedef enum {
    LH_WATCH_IMMEDIATE = 0,
    LH_WATCH_DAILY = 1,
    LH_WATCH_WEEKLY = 2
} lh_watch_interval;

typedef enum {
    LH_WATCH_OK = 0,
    LH_WATCH_INVALID = -1,
    LH_WATCH_IO_ERROR = -2,
    LH_WATCH_NO_MEMORY = -3,
    LH_WATCH_NOT_FOUND = -4,
    LH_WATCH_FORBIDDEN = -5,
    LH_WATCH_EXISTS = -6,
    LH_WATCH_LIMIT = -7
} lh_watch_result;

typedef enum {
    LH_WATCH_CHANGE_UNCHANGED = 0,
    LH_WATCH_CHANGE_INITIAL = 1,
    LH_WATCH_CHANGE_ADDED = 2,
    LH_WATCH_CHANGE_DELETED = 3,
    LH_WATCH_CHANGE_CHANGED = 4
} lh_watch_change_kind;

typedef enum {
    /* The remote check failed.  Existing content metadata is retained. */
    LH_WATCH_FETCH_FAILED = 0,
    /* The origin reported that its representation was not modified. */
    LH_WATCH_FETCH_NOT_MODIFIED = 1,
    /* A representation was received; text must be non-NULL. */
    LH_WATCH_FETCH_CONTENT = 2
} lh_watch_fetch_kind;

typedef struct {
    const char *path;
    /* Zero selects LH_WATCH_DEFAULT_MAX_SUBSCRIPTIONS. */
    size_t max_subscriptions;
} lh_watch_options;

/*
 * A borrowed view.  String pointers remain valid until the next mutating call
 * or lh_watch_close(); callers that retain values must copy them.
 */
typedef struct {
    uint64_t id;
    const char *user_id;
    const char *url;
    lh_watch_interval interval;
    int64_t next_due;
    int64_t last_checked;
    const char *last_modified;
    uint64_t last_body_hash;
    const char *last_title;
} lh_watch_subscription;

typedef struct {
    lh_watch_change_kind kind;
    size_t added_lines;
    size_t deleted_lines;
    size_t changed_lines;
    int truncated;
    char text[LH_WATCH_SUMMARY_BYTES];
} lh_watch_change;

typedef struct {
    lh_watch_fetch_kind kind;
    const char *last_modified;
    const char *title;
    /*
     * Optional hash of the complete fetched entity.  Zero asks Lighthouse to
     * compute a stable hash from text.
     */
    uint64_t body_hash;
    /*
     * Extracted visible text for LH_WATCH_FETCH_CONTENT.  The module performs
     * deterministic whitespace/template-noise normalization before comparing
     * and storing it.
     */
    const char *text;
} lh_watch_fetch_result;

typedef struct {
    size_t active_subscriptions;
    uint64_t recovered_tail_bytes;
    uint64_t appended_records;
} lh_watch_stats;

/*
 * Opens or creates a mode-0600 append-only log and takes a process lock.
 * Complete records are replayed.  A corrupt or incomplete tail is discarded
 * at the last checksum-verified record boundary.
 *
 * Handles are intentionally single-threaded; callers serialize operations.
 */
lh_watch_result lh_watch_open(lh_watch **out,
                              const lh_watch_options *options);
void lh_watch_close(lh_watch *watch);

lh_watch_result lh_watch_add(lh_watch *watch,
                             const char *user_id,
                             const char *url,
                             lh_watch_interval interval,
                             int64_t now,
                             uint64_t *id_out);

/*
 * Both the id and user id are required.  A valid id belonging to another user
 * returns LH_WATCH_FORBIDDEN and never exposes the other subscription.
 */
lh_watch_result lh_watch_remove(lh_watch *watch,
                                const char *user_id,
                                uint64_t id);
lh_watch_result lh_watch_get(const lh_watch *watch,
                             const char *user_id,
                             uint64_t id,
                             lh_watch_subscription *out);

/*
 * Returns the total matching count and copies at most capacity borrowed views.
 * list_due is always scoped to one user.  The explicitly named admin variant
 * is intended only for the trusted fetch scheduler.
 */
size_t lh_watch_list(const lh_watch *watch,
                     const char *user_id,
                     lh_watch_subscription *out,
                     size_t capacity);
size_t lh_watch_list_due(const lh_watch *watch,
                         const char *user_id,
                         int64_t now,
                         lh_watch_subscription *out,
                         size_t capacity);
size_t lh_watch_list_due_admin(const lh_watch *watch,
                               int64_t now,
                               lh_watch_subscription *out,
                               size_t capacity);

/*
 * Records one scheduler attempt, advances next_due, and appends a complete
 * state snapshot.  Metadata-only changes do not alert when normalized visible
 * text is unchanged.  The first representation establishes a baseline and
 * returns LH_WATCH_CHANGE_INITIAL.
 */
lh_watch_result lh_watch_record_fetch(lh_watch *watch,
                                      const char *user_id,
                                      uint64_t id,
                                      int64_t checked_at,
                                      const lh_watch_fetch_result *result,
                                      lh_watch_change *change_out);

/*
 * Compare two extracted text representations without modifying the store.
 * Noise lines such as generated timestamps and visitor counters are removed;
 * whitespace is collapsed.  The counts are complete while the human-readable
 * text is bounded by LH_WATCH_SUMMARY_BYTES.
 */
lh_watch_result lh_watch_compare_text(const char *old_text,
                                      const char *new_text,
                                      lh_watch_change *out);
uint64_t lh_watch_normalized_hash(const char *text);

/* Rewrites active snapshots to a new file and atomically replaces the log. */
lh_watch_result lh_watch_compact(lh_watch *watch);
void lh_watch_get_stats(const lh_watch *watch, lh_watch_stats *out);

const char *lh_watch_strerror(lh_watch_result result);

#ifdef __cplusplus
}
#endif

#endif
