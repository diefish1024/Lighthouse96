#ifndef LH_UI_H
#define LH_UI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The product requirement is that the complete home page remain below this
 * size.  Callers can use a buffer of LH_UI_HOME_MAX_BYTES + 1 bytes and check
 * the return value to make truncation explicit.
 */
#define LH_UI_HOME_MAX_BYTES ((size_t)15360)
#define LH_UI_PAGE_MAX_BYTES ((size_t)65536)

typedef struct lh_ui_status {
    int connected;
    uint64_t request_count;
    uint64_t cache_hit_count;
    uint64_t cache_miss_count;
    uint64_t external_request_count;
    uint64_t saved_bytes;
    uint64_t cache_used_bytes;
    uint64_t cache_capacity_bytes;
    uint64_t startup_time;
    const char *version;
} lh_ui_status;

/*
 * Render an HTML 3.2-compatible home/status page.
 *
 * The return value is the number of bytes the complete page requires,
 * excluding the terminating NUL, matching snprintf-style semantics.  If
 * capacity is non-zero, output is always NUL-terminated.  Passing NULL with
 * capacity zero is supported for measuring the result.  No heap allocation is
 * performed.  A NULL status pointer renders an empty/offline status.
 */
size_t lh_ui_render_home(char *output, size_t capacity,
                         const lh_ui_status *status);

/*
 * Render a concise HTML error page.  title, message, and version are treated as
 * untrusted text and HTML-escaped.  NULL strings receive safe defaults.
 * Return and truncation behavior is identical to lh_ui_render_home().
 */
size_t lh_ui_render_error(char *output, size_t capacity,
                          unsigned int status_code, const char *title,
                          const char *message, const char *version);

typedef struct {
    const char *title;
    const char *url;
    const char *source_type;
    const char *explanation;
    int32_t score_milli;
    int cached;
} lh_ui_search_item;

typedef struct {
    uint64_t id;
    const char *url;
    const char *interval;
    int64_t next_due;
    int64_t last_checked;
    const char *last_title;
} lh_ui_subscription_item;

typedef struct {
    uint64_t id;
    uint64_t thread_id;
    int64_t received_at;
    const char *from;
    const char *subject;
    int quarantined;
    int spam_score;
} lh_ui_mail_item;

size_t lh_ui_render_search(char *output, size_t capacity, const char *query,
                           const lh_ui_search_item *items, size_t item_count,
                           size_t total_count, const char *username,
                           const char *version);
size_t lh_ui_render_subscriptions(
    char *output, size_t capacity, const lh_ui_subscription_item *items,
    size_t item_count, const char *username, const char *notice,
    const char *version);
size_t lh_ui_render_mailbox(char *output, size_t capacity,
                            const lh_ui_mail_item *items, size_t item_count,
                            size_t total_count, const char *username,
                            const char *query, const char *version);
size_t lh_ui_render_message(char *output, size_t capacity, uint64_t id,
                            const char *from, const char *to,
                            const char *subject, const char *date,
                            const char *plain_body, int quarantined,
                            int spam_score, const char *spam_explanation,
                            const char *version);
size_t lh_ui_render_pack_report(char *output, size_t capacity,
                                const char *username, size_t documents,
                                size_t volumes, uint64_t bytes_written,
                                uint64_t logical_bytes,
                                const char *pack_path,
                                const char *version);
size_t lh_ui_render_admin(char *output, size_t capacity,
                          const lh_ui_status *status, size_t users,
                          size_t subscriptions, size_t indexed_documents,
                          size_t quarantined_messages,
                          const char *version);

#ifdef __cplusplus
}
#endif

#endif
