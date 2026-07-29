#ifndef LH_INDEX_H
#define LH_INDEX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The index owns a single append-only "documents.log" below root.  It keeps
 * the live inverted index in memory and reconstructs it by replaying that log.
 * A handle has no worker threads and is not safe for simultaneous calls.
 */
#define LH_INDEX_MAX_ROOT_BYTES 1024U
#define LH_INDEX_MAX_URL_BYTES 2048U
#define LH_INDEX_MAX_TITLE_BYTES 1024U
#define LH_INDEX_DEFAULT_MAX_BODY_BYTES (1024U * 1024U)
#define LH_INDEX_ABSOLUTE_MAX_BODY_BYTES (8U * 1024U * 1024U)
#define LH_INDEX_DEFAULT_MAX_DOCUMENTS 200000U
#define LH_INDEX_ABSOLUTE_MAX_DOCUMENTS 1000000U
#define LH_INDEX_DEFAULT_MAX_TERMS 500000U
#define LH_INDEX_ABSOLUTE_MAX_TERMS 2000000U

#define LH_INDEX_MAX_QUERY_BYTES 512U
#define LH_INDEX_MAX_QUERY_CLAUSES 16U
#define LH_INDEX_MAX_PHRASE_TERMS 12U
#define LH_INDEX_MAX_TOKEN_BYTES 64U
#define LH_INDEX_MAX_PREFIX_EXPANSIONS 64U
#define LH_INDEX_DEFAULT_RESULT_LIMIT 20U
#define LH_INDEX_MAX_RESULTS 100U
#define LH_INDEX_MAX_UNIQUE_TERMS_PER_DOCUMENT 16384U
#define LH_INDEX_MAX_TOKENS_PER_DOCUMENT 65535U

/* Documents may combine application-defined group bits in this mask. */
#define LH_INDEX_VISIBILITY_PUBLIC UINT32_C(0x00000001)
#define LH_INDEX_VISIBILITY_ADMIN UINT32_C(0x80000000)

/* lh_index_options.flags */
#define LH_INDEX_OPEN_NO_FSYNC UINT32_C(0x00000001)

typedef struct lh_index lh_index;

typedef enum {
    LH_INDEX_DOCUMENT_WEB = 1,
    LH_INDEX_DOCUMENT_MAIL = 2,
    LH_INDEX_DOCUMENT_NEWS = 3
} lh_index_document_type;

#define LH_INDEX_TYPE_WEB (UINT32_C(1) << 0)
#define LH_INDEX_TYPE_MAIL (UINT32_C(1) << 1)
#define LH_INDEX_TYPE_NEWS (UINT32_C(1) << 2)
#define LH_INDEX_TYPE_ALL \
    (LH_INDEX_TYPE_WEB | LH_INDEX_TYPE_MAIL | LH_INDEX_TYPE_NEWS)

typedef struct {
    const char *root;
    /* Zero selects the corresponding default. */
    size_t max_body_bytes;
    size_t max_documents;
    size_t max_terms;
    uint32_t flags;
} lh_index_options;

typedef struct {
    uint64_t id;
    uint32_t visibility_mask;
    lh_index_document_type type;
    const char *url;
    const char *title;
    const char *body;
    int64_t timestamp;
    /* Explainable, caller-computed values in the inclusive range 0..1000. */
    uint16_t link_score;
    uint16_t community_score;
} lh_index_document;

typedef enum {
    LH_INDEX_OK = 0,
    LH_INDEX_INVALID_ARGUMENT = 1,
    LH_INDEX_LIMIT_EXCEEDED = 2,
    LH_INDEX_NOT_FOUND = 3,
    LH_INDEX_IO_ERROR = 4,
    LH_INDEX_OUT_OF_MEMORY = 5,
    LH_INDEX_QUERY_TOO_BROAD = 6,
    LH_INDEX_CORRUPT = 7
} lh_index_status;

typedef struct {
    const char *query;
    /*
     * A document is visible only when this mask intersects its visibility
     * mask.  Zero therefore returns no documents.
     */
    uint32_t visibility_mask;
    /* Zero means all types.  Otherwise use LH_INDEX_TYPE_* bits. */
    uint32_t type_mask;
    /* Zero selects LH_INDEX_DEFAULT_RESULT_LIMIT. */
    size_t limit;
    /*
     * Used for deterministic freshness scoring.  Zero disables freshness.
     * Future-dated documents receive the maximum freshness boost.
     */
    int64_t now;
} lh_index_query;

typedef struct {
    double text_score;
    double phrase_bonus;
    double freshness_boost;
    double link_boost;
    double community_boost;
} lh_index_explanation;

typedef struct {
    uint64_t document_id;
    uint64_t content_hash;
    uint32_t visibility_mask;
    lh_index_document_type type;
    int64_t timestamp;
    double score;
    /*
     * Number of additional visible matching documents folded into this exact
     * content hash.  The highest-scoring document is the representative.
     */
    size_t duplicate_count;
    char *url;
    char *title;
    lh_index_explanation explanation;
} lh_index_result;

typedef struct {
    lh_index_result *items;
    size_t count;
} lh_index_result_set;

typedef struct {
    size_t live_documents;
    size_t known_document_ids;
    size_t vocabulary_terms;
    uint64_t postings;
    uint64_t log_bytes;
    uint64_t recovered_tail_bytes;
} lh_index_stats;

/*
 * Creates root when needed, exclusively locks documents.log, replays valid
 * records, and truncates a corrupt or incomplete tail to the last checksum-
 * verified record.  options and options->root are required.
 */
lh_index_status lh_index_open(lh_index **out,
                              const lh_index_options *options);
void lh_index_close(lh_index *index);

/*
 * Adds or replaces a document by id.  Success means the complete record was
 * appended and, unless LH_INDEX_OPEN_NO_FSYNC was selected, fsync completed.
 * All strings are copied.  Empty URL, title, and body fields are allowed.
 */
lh_index_status lh_index_upsert(lh_index *index,
                                const lh_index_document *document);

/* Appends a tombstone.  Deleting an unknown or already deleted id is NOT_FOUND. */
lh_index_status lh_index_delete(lh_index *index, uint64_t document_id);

/*
 * Unquoted clauses use OR semantics.  A trailing '*' makes one clause a
 * prefix query.  Every quoted phrase is mandatory in the result and must
 * occur within one field.  More than LH_INDEX_MAX_PREFIX_EXPANSIONS matching
 * vocabulary entries returns QUERY_TOO_BROAD instead of silently truncating.
 */
lh_index_status lh_index_search(lh_index *index,
                                const lh_index_query *query,
                                lh_index_result_set *out);

void lh_index_result_set_free(lh_index_result_set *results);
void lh_index_get_stats(const lh_index *index, lh_index_stats *out);

/*
 * Stable FNV-1a content hash used for duplicate folding.  A non-empty body is
 * hashed byte-for-byte; otherwise the title is hashed.
 */
uint64_t lh_index_document_content_hash(const char *title, const char *body);

/*
 * Tokenization is locale-independent.  ASCII alphanumeric runs are folded to
 * lower case and capped at LH_INDEX_MAX_TOKEN_BYTES.  Consecutive ideographs
 * in U+3400..U+4DBF, U+4E00..U+9FFF, and U+F900..U+FAFF become overlapping
 * two-codepoint tokens; a one-codepoint run remains a unigram.  Invalid UTF-8
 * and other Unicode codepoints are separators.
 */

#ifdef __cplusplus
}
#endif

#endif
