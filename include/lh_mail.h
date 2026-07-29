#ifndef LH_MAIL_H
#define LH_MAIL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Mail stores are deliberately caller-scoped.  Opening different roots creates
 * independent logs and there is no process-global mailbox or search index.
 */
#define LH_MAIL_MAX_ROOT_BYTES 1024U
#define LH_MAIL_MAX_MESSAGE_BYTES (16U * 1024U * 1024U)
#define LH_MAIL_DEFAULT_MESSAGE_BYTES (4U * 1024U * 1024U)
#define LH_MAIL_MAX_HEADER_BYTES (64U * 1024U)
#define LH_MAIL_MAX_HEADER_COUNT 256U
#define LH_MAIL_MAX_HEADER_LINE_BYTES 8192U
#define LH_MAIL_MAX_MIME_DEPTH 8U
#define LH_MAIL_MAX_ATTACHMENTS 32U
#define LH_MAIL_MAX_RULES 256U
#define LH_MAIL_MAX_RULE_PATTERN_BYTES 255U

typedef struct lh_mail_store lh_mail_store;

typedef struct {
    const char *root;
    /* Zero selects LH_MAIL_DEFAULT_MESSAGE_BYTES. */
    size_t max_message_bytes;
    /* Zero selects the conservative default score of 50. */
    int spam_threshold;
} lh_mail_options;

typedef enum {
    LH_MAIL_RECEIVE_ERROR = -1,
    LH_MAIL_RECEIVE_OK = 0,
    LH_MAIL_RECEIVE_TOO_LARGE = 1,
    LH_MAIL_RECEIVE_HEADER_LIMIT = 2,
    LH_MAIL_RECEIVE_MIME_LIMIT = 3
} lh_mail_receive_result;

typedef enum {
    LH_MAIL_RULE_ALLOW = 1,
    LH_MAIL_RULE_DENY = 2
} lh_mail_rule_kind;

typedef struct {
    char *filename;
    char *content_type;
    size_t encoded_size;
    size_t decoded_size;
    uint64_t content_hash;
} lh_mail_attachment;

typedef struct {
    uint64_t id;
    uint64_t thread_id;
    int64_t received_at;
    char *from;
    char *to;
    char *subject;
    char *date;
    char *message_id;
    char *in_reply_to;
    char *references;
    char *content_type;
    char *transfer_encoding;
    unsigned char *raw;
    size_t raw_size;
    char *plain_body;
    lh_mail_attachment *attachments;
    size_t attachment_count;
    int deleted;
    int quarantined;
    int spam;
    int spam_score;
    char *spam_explanation;
} lh_mail_message;

typedef struct {
    uint64_t id;
    uint64_t thread_id;
    int64_t received_at;
    const char *from;
    const char *subject;
    int deleted;
    int quarantined;
    int spam;
    int spam_score;
} lh_mail_summary;

typedef struct {
    uint64_t id;
    uint64_t thread_id;
    int spam_score;
    const char *from;
    const char *subject;
} lh_mail_search_hit;

/*
 * Creates root with mode 0700 when necessary and opens root/mail.log.
 * A partial or checksum-invalid final record is durably truncated during open.
 * The handle owns no threads and calls on one handle must be serialized.
 */
int lh_mail_open(lh_mail_store **out, const lh_mail_options *options);
void lh_mail_close(lh_mail_store *store);

/*
 * Appends the exact raw RFC822 message and fsyncs it before returning success.
 * received_at is caller-supplied for deterministic import and testing.
 */
lh_mail_receive_result lh_mail_receive(lh_mail_store *store,
                                       const void *raw,
                                       size_t raw_size,
                                       int64_t received_at,
                                       uint64_t *id_out);

/*
 * Returns the number of matching messages, which may exceed capacity.
 * Summaries borrow strings from store and remain valid until close.
 */
size_t lh_mail_list(const lh_mail_store *store,
                    int include_deleted,
                    lh_mail_summary *out,
                    size_t capacity);

/* Returns 1 when found, 0 when absent, and -1 on I/O/allocation failure. */
int lh_mail_get(lh_mail_store *store, uint64_t id, lh_mail_message *out);
void lh_mail_message_free(lh_mail_message *message);

/* Deletion is an append-only tombstone and never means "mark as spam". */
int lh_mail_delete(lh_mail_store *store, uint64_t id);
int lh_mail_set_quarantine(lh_mail_store *store, uint64_t id, int enabled);
int lh_mail_mark_spam(lh_mail_store *store, uint64_t id);
int lh_mail_correct_spam(lh_mail_store *store, uint64_t id);

/*
 * Sender rules are exact case-insensitive mailbox matches.  Patterns beginning
 * with '@' match the domain suffix.  Adding the opposite kind replaces a
 * matching rule; remove is idempotent.  Existing messages are not reclassified.
 */
int lh_mail_set_sender_rule(lh_mail_store *store,
                            lh_mail_rule_kind kind,
                            const char *pattern);
int lh_mail_remove_sender_rule(lh_mail_store *store, const char *pattern);

/*
 * Case-insensitive AND search over Subject, From and decoded text/plain body.
 * Deleted messages are excluded; quarantined messages remain searchable so the
 * user can inspect and correct them.
 */
size_t lh_mail_search(lh_mail_store *store,
                      const char *query,
                      lh_mail_search_hit *out,
                      size_t capacity);

/* Stable content hash used for attachment metadata and log checksums. */
uint64_t lh_mail_content_hash(const void *data, size_t size);

#ifdef __cplusplus
}
#endif

#endif
