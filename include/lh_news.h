#ifndef LH_NEWS_H
#define LH_NEWS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LH_NEWS_MAX_ROOT_BYTES 1024U
#define LH_NEWS_MAX_ARTICLE_BYTES (4U * 1024U * 1024U)
#define LH_NEWS_DEFAULT_ARTICLE_BYTES (1024U * 1024U)
#define LH_NEWS_MAX_HEADER_BYTES (64U * 1024U)
#define LH_NEWS_MAX_HEADER_LINE_BYTES 998U
#define LH_NEWS_MAX_HEADER_COUNT 256U
#define LH_NEWS_MAX_FIELD_BYTES 2048U
#define LH_NEWS_MAX_MESSAGE_ID_BYTES 255U
#define LH_NEWS_MAX_GROUP_BYTES 128U
#define LH_NEWS_MAX_GROUPS_PER_ARTICLE 16U
#define LH_NEWS_MAX_COMMAND_LINE_BYTES 512U
#define LH_NEWS_MAX_QUERY_BYTES 512U
#define LH_NEWS_MAX_QUERY_TERMS 16U
#define LH_NEWS_MAX_XOVER_ARTICLES 256U

typedef struct lh_news_store lh_news_store;
typedef struct lh_nntp_session lh_nntp_session;

typedef struct {
    const char *root;
    /* Zero selects LH_NEWS_DEFAULT_ARTICLE_BYTES. */
    size_t max_article_bytes;
} lh_news_options;

typedef enum {
    LH_NEWS_STORE_ERROR = -1,
    LH_NEWS_STORE_OK = 0,
    LH_NEWS_STORE_TOO_LARGE = 1,
    LH_NEWS_STORE_MALFORMED = 2,
    LH_NEWS_STORE_DUPLICATE = 3,
    LH_NEWS_STORE_HEADER_LIMIT = 4
} lh_news_store_result;

typedef struct {
    uint64_t id;
    uint64_t thread_id;
    uint64_t number;
    int64_t received_at;
    int64_t expires_at;
    const char *newsgroups;
    const char *subject;
    const char *from;
    const char *date;
    const char *message_id;
    const char *references;
    size_t raw_size;
    int tombstoned;
    int expired;
} lh_news_summary;

typedef struct {
    uint64_t id;
    uint64_t thread_id;
    int64_t received_at;
    int64_t expires_at;
    char *newsgroups;
    char *subject;
    char *from;
    char *date;
    char *message_id;
    char *references;
    unsigned char *raw;
    size_t raw_size;
    char *body;
    size_t body_size;
    int tombstoned;
    int expired;
} lh_news_article;

typedef struct {
    char name[LH_NEWS_MAX_GROUP_BYTES + 1U];
    uint64_t low;
    uint64_t high;
    uint64_t count;
} lh_news_group_stats;

typedef struct {
    uint64_t id;
    uint64_t thread_id;
    uint64_t number;
    const char *group;
    const char *subject;
    const char *from;
    const char *message_id;
} lh_news_search_hit;

/*
 * Opens root/news.log, creating parent directories with mode 0700.  Calls on
 * one handle must be serialized.  A partial, invalid, or checksum-mismatched
 * final record is durably truncated during open.
 */
int lh_news_open(lh_news_store **out, const lh_news_options *options);
void lh_news_close(lh_news_store *store);

/*
 * Stores an exact RFC 1036-style article.  Newsgroups and Message-ID are
 * required; duplicate Message-ID values are rejected.  expires_at <= 0 means
 * no automatic expiry.  The append is fsynced before success is returned.
 */
lh_news_store_result lh_news_store_article(lh_news_store *store,
                                           const void *raw,
                                           size_t raw_size,
                                           int64_t received_at,
                                           int64_t expires_at,
                                           uint64_t *id_out);

/*
 * Lists articles in a group in ascending group article-number order.  The
 * return value is the number of matches and can exceed capacity.  Returned
 * strings borrow storage from the store until close.
 */
size_t lh_news_list(const lh_news_store *store,
                    const char *group,
                    int include_unavailable,
                    lh_news_summary *out,
                    size_t capacity);

/* Get functions return 1 when found, 0 when absent/unavailable, and -1 on I/O. */
int lh_news_get(lh_news_store *store, uint64_t id, lh_news_article *out);
int lh_news_get_by_message_id(lh_news_store *store,
                              const char *message_id,
                              lh_news_article *out);
void lh_news_article_free(lh_news_article *article);

size_t lh_news_group_count(const lh_news_store *store);
size_t lh_news_list_groups(const lh_news_store *store,
                           lh_news_group_stats *out,
                           size_t capacity);
int lh_news_get_group_stats(const lh_news_store *store,
                            const char *group,
                            lh_news_group_stats *out);

/* Case-insensitive AND search over Subject, From and body. */
size_t lh_news_search(lh_news_store *store,
                      const char *group,
                      const char *query,
                      lh_news_search_hit *out,
                      size_t capacity);

/* State changes are append-only.  Tombstone is idempotent. */
int lh_news_tombstone(lh_news_store *store, uint64_t id);
int lh_news_set_expiry(lh_news_store *store,
                       uint64_t id,
                       int64_t expires_at);
int lh_news_expire(lh_news_store *store,
                   int64_t now,
                   size_t *expired_out);

typedef enum {
    LH_NNTP_STATE_READER = 0,
    LH_NNTP_STATE_CLOSED = 1
} lh_nntp_state;

typedef enum {
    LH_NNTP_ACTION_NONE = 0,
    LH_NNTP_ACTION_QUIT = 1
} lh_nntp_action;

typedef struct {
    const char *hostname;
    lh_news_store *store;
    /*
     * The v1 core is intentionally read-only.  Set this to zero; POST then
     * returns 440 and the greeting is 201.
     */
    int posting_enabled;
} lh_nntp_options;

/*
 * Socket-free NNTP reader state machine.  open writes the greeting.  feed
 * accepts exactly one CRLF-terminated command and writes its complete reply.
 * Multiline output is CRLF-normalized, dot-stuffed, and terminated with ".\r\n".
 * A too-small caller buffer is an EMSGSIZE error and produces no partial reply.
 */
int lh_nntp_open(lh_nntp_session **out,
                 const lh_nntp_options *options,
                 char *reply,
                 size_t reply_capacity,
                 size_t *reply_size);
void lh_nntp_close(lh_nntp_session *session);
int lh_nntp_feed(lh_nntp_session *session,
                 const void *line,
                 size_t line_size,
                 char *reply,
                 size_t reply_capacity,
                 size_t *reply_size,
                 lh_nntp_action *action);
lh_nntp_state lh_nntp_get_state(const lh_nntp_session *session);

#ifdef __cplusplus
}
#endif

#endif
