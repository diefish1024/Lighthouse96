#define _POSIX_C_SOURCE 200809L

#include "lh_index.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define TEST_PATH_BYTES 1400U
#define TEST_TEMP_PREFIX "/tmp/lh-index-test-"

static void remove_test_tree(const char *path)
{
    DIR *directory;
    struct dirent *item;
    struct stat st;
    char child[TEST_PATH_BYTES];

    assert(strncmp(path, TEST_TEMP_PREFIX,
                   sizeof(TEST_TEMP_PREFIX) - 1U) == 0);
    if (lstat(path, &st) != 0) {
        assert(errno == ENOENT);
        return;
    }
    if (!S_ISDIR(st.st_mode)) {
        assert(unlink(path) == 0);
        return;
    }
    directory = opendir(path);
    assert(directory != NULL);
    while ((item = readdir(directory)) != NULL) {
        int count;

        if (strcmp(item->d_name, ".") == 0 ||
            strcmp(item->d_name, "..") == 0) {
            continue;
        }
        count = snprintf(child, sizeof(child), "%s/%s", path,
                         item->d_name);
        assert(count > 0);
        assert((size_t)count < sizeof(child));
        remove_test_tree(child);
    }
    assert(closedir(directory) == 0);
    assert(rmdir(path) == 0);
}

static void make_temp_root(char base[TEST_PATH_BYTES],
                           char root[TEST_PATH_BYTES])
{
    int count;

    strcpy(base, TEST_TEMP_PREFIX "XXXXXX");
    assert(mkdtemp(base) != NULL);
    count = snprintf(root, TEST_PATH_BYTES, "%s/state/index", base);
    assert(count > 0);
    assert((size_t)count < TEST_PATH_BYTES);
}

static lh_index *open_index(const char *root)
{
    lh_index_options options;
    lh_index *index = NULL;

    memset(&options, 0, sizeof(options));
    options.root = root;
    options.max_body_bytes = 65536U;
    options.max_documents = 1000U;
    options.max_terms = 10000U;
    assert(lh_index_open(&index, &options) == LH_INDEX_OK);
    assert(index != NULL);
    return index;
}

static lh_index_document make_document(uint64_t id,
                                       uint32_t visibility,
                                       lh_index_document_type type,
                                       const char *url,
                                       const char *title,
                                       const char *body)
{
    lh_index_document document;

    memset(&document, 0, sizeof(document));
    document.id = id;
    document.visibility_mask = visibility;
    document.type = type;
    document.url = url;
    document.title = title;
    document.body = body;
    document.timestamp = INT64_C(1000000);
    return document;
}

static lh_index_result_set search(lh_index *index,
                                  const char *text,
                                  uint32_t visibility,
                                  uint32_t type_mask)
{
    lh_index_query query;
    lh_index_result_set results;

    memset(&query, 0, sizeof(query));
    query.query = text;
    query.visibility_mask = visibility;
    query.type_mask = type_mask;
    query.limit = 20U;
    query.now = INT64_C(1100000);
    memset(&results, 0, sizeof(results));
    assert(lh_index_search(index, &query, &results) == LH_INDEX_OK);
    return results;
}

static void test_persistence_ranking_and_explanations(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    lh_index_document body_match;
    lh_index_document title_match;
    lh_index_result_set results;
    lh_index_stats stats;
    lh_index *index;

    make_temp_root(base, root);
    index = open_index(root);
    body_match = make_document(
        1U, LH_INDEX_VISIBILITY_PUBLIC, LH_INDEX_DOCUMENT_WEB,
        "http://example.test/one", "Ordinary notes",
        "a lighthouse deployment handbook");
    title_match = make_document(
        2U, LH_INDEX_VISIBILITY_PUBLIC, LH_INDEX_DOCUMENT_WEB,
        "http://example.test/two", "Lighthouse reference", "short body");
    assert(lh_index_upsert(index, &body_match) == LH_INDEX_OK);
    assert(lh_index_upsert(index, &title_match) == LH_INDEX_OK);
    results = search(index, "LIGHTHOUSE", LH_INDEX_VISIBILITY_PUBLIC, 0U);
    assert(results.count == 2U);
    assert(results.items[0].document_id == 2U);
    assert(results.items[0].explanation.text_score > 0.0);
    assert(results.items[0].score ==
           results.items[0].explanation.text_score +
           results.items[0].explanation.phrase_bonus +
           results.items[0].explanation.freshness_boost +
           results.items[0].explanation.link_boost +
           results.items[0].explanation.community_boost);
    lh_index_result_set_free(&results);
    lh_index_close(index);

    index = open_index(root);
    lh_index_get_stats(index, &stats);
    assert(stats.live_documents == 2U);
    assert(stats.known_document_ids == 2U);
    assert(stats.vocabulary_terms > 0U);
    assert(stats.log_bytes > 0U);
    assert(stats.recovered_tail_bytes == 0U);
    results = search(index, "lighthouse", LH_INDEX_VISIBILITY_PUBLIC, 0U);
    assert(results.count == 2U);
    assert(results.items[0].document_id == 2U);
    lh_index_result_set_free(&results);
    lh_index_close(index);
    remove_test_tree(base);
}

static void test_permissions_types_and_duplicate_folding(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    lh_index_document public_web;
    lh_index_document public_duplicate;
    lh_index_document private_mail;
    lh_index_result_set results;
    lh_index *index;
    const uint32_t group_bit = UINT32_C(0x00000004);

    make_temp_root(base, root);
    index = open_index(root);
    public_web = make_document(
        10U, LH_INDEX_VISIBILITY_PUBLIC, LH_INDEX_DOCUMENT_WEB,
        "http://one.test/cache", "Cache guide",
        "shared cache architecture");
    public_duplicate = make_document(
        11U, LH_INDEX_VISIBILITY_PUBLIC, LH_INDEX_DOCUMENT_WEB,
        "http://two.test/cache", "Mirror cache guide",
        "shared cache architecture");
    public_duplicate.link_score = 1000U;
    private_mail = make_document(
        12U, group_bit, LH_INDEX_DOCUMENT_MAIL,
        "mail:private", "Private cache discussion",
        "confidential cache architecture");
    assert(lh_index_upsert(index, &public_web) == LH_INDEX_OK);
    assert(lh_index_upsert(index, &public_duplicate) == LH_INDEX_OK);
    assert(lh_index_upsert(index, &private_mail) == LH_INDEX_OK);

    results = search(index, "cache", LH_INDEX_VISIBILITY_PUBLIC, 0U);
    assert(results.count == 1U);
    assert(results.items[0].document_id == 11U);
    assert(results.items[0].duplicate_count == 1U);
    lh_index_result_set_free(&results);

    results = search(index, "confidential",
                     LH_INDEX_VISIBILITY_PUBLIC, 0U);
    assert(results.count == 0U);
    lh_index_result_set_free(&results);
    results = search(index, "confidential", group_bit,
                     LH_INDEX_TYPE_MAIL);
    assert(results.count == 1U);
    assert(results.items[0].document_id == 12U);
    assert(results.items[0].type == LH_INDEX_DOCUMENT_MAIL);
    lh_index_result_set_free(&results);
    results = search(index, "confidential", group_bit,
                     LH_INDEX_TYPE_WEB);
    assert(results.count == 0U);
    lh_index_result_set_free(&results);

    lh_index_close(index);
    remove_test_tree(base);
}

static void test_chinese_phrase_and_prefix_queries(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    lh_index_document chinese;
    lh_index_document exact_phrase;
    lh_index_document separated_words;
    lh_index_result_set results;
    lh_index *index;

    make_temp_root(base, root);
    index = open_index(root);
    chinese = make_document(
        20U, LH_INDEX_VISIBILITY_PUBLIC, LH_INDEX_DOCUMENT_WEB,
        "http://example.test/zh", "灯塔服务",
        "让互联网先抵达你");
    exact_phrase = make_document(
        21U, LH_INDEX_VISIBILITY_PUBLIC, LH_INDEX_DOCUMENT_NEWS,
        "news:one", "Reliability", "fault tolerance methods");
    separated_words = make_document(
        22U, LH_INDEX_VISIBILITY_PUBLIC, LH_INDEX_DOCUMENT_NEWS,
        "news:two", "Other", "fault injection improves tolerance");
    assert(lh_index_upsert(index, &chinese) == LH_INDEX_OK);
    assert(lh_index_upsert(index, &exact_phrase) == LH_INDEX_OK);
    assert(lh_index_upsert(index, &separated_words) == LH_INDEX_OK);

    results = search(index, "灯塔", LH_INDEX_VISIBILITY_PUBLIC, 0U);
    assert(results.count == 1U);
    assert(results.items[0].document_id == 20U);
    lh_index_result_set_free(&results);
    results = search(index, "\"fault tolerance\"",
                     LH_INDEX_VISIBILITY_PUBLIC, 0U);
    assert(results.count == 1U);
    assert(results.items[0].document_id == 21U);
    assert(results.items[0].explanation.phrase_bonus == 3.0);
    lh_index_result_set_free(&results);
    results = search(index, "toler*",
                     LH_INDEX_VISIBILITY_PUBLIC, LH_INDEX_TYPE_NEWS);
    assert(results.count == 2U);
    lh_index_result_set_free(&results);

    lh_index_close(index);
    remove_test_tree(base);
}

static void test_update_delete_and_replay(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    lh_index_document document;
    lh_index_result_set results;
    lh_index_stats stats;
    lh_index *index;

    make_temp_root(base, root);
    index = open_index(root);
    document = make_document(
        30U, LH_INDEX_VISIBILITY_PUBLIC, LH_INDEX_DOCUMENT_WEB,
        "http://example.test/updatable", "Alpha release", "alpha text");
    assert(lh_index_upsert(index, &document) == LH_INDEX_OK);
    document.title = "Beta release";
    document.body = "beta text";
    assert(lh_index_upsert(index, &document) == LH_INDEX_OK);
    results = search(index, "alpha", LH_INDEX_VISIBILITY_PUBLIC, 0U);
    assert(results.count == 0U);
    lh_index_result_set_free(&results);
    results = search(index, "beta", LH_INDEX_VISIBILITY_PUBLIC, 0U);
    assert(results.count == 1U);
    lh_index_result_set_free(&results);
    assert(lh_index_delete(index, 30U) == LH_INDEX_OK);
    assert(lh_index_delete(index, 30U) == LH_INDEX_NOT_FOUND);
    results = search(index, "beta", LH_INDEX_VISIBILITY_PUBLIC, 0U);
    assert(results.count == 0U);
    lh_index_result_set_free(&results);
    lh_index_close(index);

    index = open_index(root);
    lh_index_get_stats(index, &stats);
    assert(stats.live_documents == 0U);
    assert(stats.known_document_ids == 1U);
    results = search(index, "alpha beta", LH_INDEX_VISIBILITY_PUBLIC, 0U);
    assert(results.count == 0U);
    lh_index_result_set_free(&results);
    document.title = "Gamma return";
    document.body = "gamma text";
    assert(lh_index_upsert(index, &document) == LH_INDEX_OK);
    results = search(index, "gamma", LH_INDEX_VISIBILITY_PUBLIC, 0U);
    assert(results.count == 1U);
    assert(results.items[0].document_id == 30U);
    lh_index_result_set_free(&results);
    lh_index_close(index);
    remove_test_tree(base);
}

static void test_truncated_tail_recovery(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    char log_path[TEST_PATH_BYTES];
    lh_index_document document;
    lh_index_result_set results;
    lh_index_stats before;
    lh_index_stats after;
    lh_index *index;
    int fd;
    int count;
    static const char garbage[] = "interrupted-tail";

    make_temp_root(base, root);
    index = open_index(root);
    document = make_document(
        40U, LH_INDEX_VISIBILITY_PUBLIC, LH_INDEX_DOCUMENT_WEB,
        "http://example.test/durable", "Durable document",
        "recoverable content");
    assert(lh_index_upsert(index, &document) == LH_INDEX_OK);
    lh_index_get_stats(index, &before);
    lh_index_close(index);
    count = snprintf(log_path, sizeof(log_path), "%s/documents.log", root);
    assert(count > 0);
    assert((size_t)count < sizeof(log_path));
    fd = open(log_path, O_WRONLY | O_APPEND);
    assert(fd >= 0);
    assert(write(fd, garbage, sizeof(garbage) - 1U) ==
           (ssize_t)(sizeof(garbage) - 1U));
    assert(close(fd) == 0);

    index = open_index(root);
    lh_index_get_stats(index, &after);
    assert(after.log_bytes == before.log_bytes);
    assert(after.recovered_tail_bytes == sizeof(garbage) - 1U);
    results = search(index, "recoverable",
                     LH_INDEX_VISIBILITY_PUBLIC, 0U);
    assert(results.count == 1U);
    assert(results.items[0].document_id == 40U);
    lh_index_result_set_free(&results);
    lh_index_close(index);

    /* Recovery physically truncated the invalid suffix. */
    {
        struct stat st;
        assert(stat(log_path, &st) == 0);
        assert((uint64_t)st.st_size == before.log_bytes);
    }
    remove_test_tree(base);
}

static void test_checksum_corrupt_final_record_recovery(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    char log_path[TEST_PATH_BYTES];
    lh_index_document first;
    lh_index_document second;
    lh_index_result_set results;
    lh_index_stats first_stats;
    lh_index_stats recovered_stats;
    lh_index *index;
    int fd;
    int count;
    unsigned char byte;
    off_t complete_size;

    make_temp_root(base, root);
    index = open_index(root);
    first = make_document(
        60U, LH_INDEX_VISIBILITY_PUBLIC, LH_INDEX_DOCUMENT_WEB,
        "http://example.test/first", "First stable record",
        "stable searchable body");
    second = make_document(
        61U, LH_INDEX_VISIBILITY_PUBLIC, LH_INDEX_DOCUMENT_WEB,
        "http://example.test/second", "Second damaged record",
        "damaged searchable body");
    assert(lh_index_upsert(index, &first) == LH_INDEX_OK);
    lh_index_get_stats(index, &first_stats);
    assert(lh_index_upsert(index, &second) == LH_INDEX_OK);
    lh_index_close(index);

    count = snprintf(log_path, sizeof(log_path), "%s/documents.log", root);
    assert(count > 0);
    assert((size_t)count < sizeof(log_path));
    fd = open(log_path, O_RDWR);
    assert(fd >= 0);
    complete_size = lseek(fd, -1, SEEK_END);
    assert(complete_size >= 0);
    assert(read(fd, &byte, 1U) == 1);
    byte ^= 0x01U;
    assert(lseek(fd, -1, SEEK_CUR) >= 0);
    assert(write(fd, &byte, 1U) == 1);
    assert(close(fd) == 0);

    index = open_index(root);
    lh_index_get_stats(index, &recovered_stats);
    assert(recovered_stats.live_documents == 1U);
    assert(recovered_stats.log_bytes == first_stats.log_bytes);
    assert(recovered_stats.recovered_tail_bytes > 0U);
    results = search(index, "stable", LH_INDEX_VISIBILITY_PUBLIC, 0U);
    assert(results.count == 1U);
    assert(results.items[0].document_id == 60U);
    lh_index_result_set_free(&results);
    results = search(index, "damaged", LH_INDEX_VISIBILITY_PUBLIC, 0U);
    assert(results.count == 0U);
    lh_index_result_set_free(&results);
    lh_index_close(index);
    remove_test_tree(base);
}

static void test_bounds_and_query_errors(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    char long_query[LH_INDEX_MAX_QUERY_BYTES + 2U];
    lh_index_document document;
    lh_index_query query;
    lh_index_result_set results;
    lh_index_options options;
    lh_index *index = NULL;
    size_t i;

    make_temp_root(base, root);
    index = open_index(root);
    document = make_document(
        50U, LH_INDEX_VISIBILITY_PUBLIC, LH_INDEX_DOCUMENT_WEB,
        "", "", "");
    document.visibility_mask = 0U;
    assert(lh_index_upsert(index, &document) ==
           LH_INDEX_INVALID_ARGUMENT);
    document.visibility_mask = LH_INDEX_VISIBILITY_PUBLIC;
    document.link_score = 1001U;
    assert(lh_index_upsert(index, &document) ==
           LH_INDEX_INVALID_ARGUMENT);

    memset(&query, 0, sizeof(query));
    memset(&results, 0, sizeof(results));
    query.query = "\"unterminated";
    query.visibility_mask = LH_INDEX_VISIBILITY_PUBLIC;
    assert(lh_index_search(index, &query, &results) ==
           LH_INDEX_INVALID_ARGUMENT);
    memset(long_query, 'x', sizeof(long_query));
    long_query[sizeof(long_query) - 1U] = '\0';
    query.query = long_query;
    assert(lh_index_search(index, &query, &results) ==
           LH_INDEX_LIMIT_EXCEEDED);

    for (i = 0U; i <= LH_INDEX_MAX_PREFIX_EXPANSIONS; ++i) {
        char title[64];
        int count = snprintf(title, sizeof(title), "prefixword%03zu", i);
        assert(count > 0);
        assert((size_t)count < sizeof(title));
        document = make_document(
            (uint64_t)(100U + i), LH_INDEX_VISIBILITY_PUBLIC,
            LH_INDEX_DOCUMENT_WEB, "", title, title);
        assert(lh_index_upsert(index, &document) == LH_INDEX_OK);
    }
    query.query = "prefixword*";
    assert(lh_index_search(index, &query, &results) ==
           LH_INDEX_QUERY_TOO_BROAD);
    lh_index_close(index);

    memset(&options, 0, sizeof(options));
    options.root = root;
    options.max_body_bytes =
        LH_INDEX_ABSOLUTE_MAX_BODY_BYTES + 1U;
    assert(lh_index_open(&index, &options) ==
           LH_INDEX_INVALID_ARGUMENT);
    remove_test_tree(base);
}

int main(void)
{
    test_persistence_ranking_and_explanations();
    test_permissions_types_and_duplicate_folding();
    test_chinese_phrase_and_prefix_queries();
    test_update_delete_and_replay();
    test_truncated_tail_recovery();
    test_checksum_corrupt_final_record_recovery();
    test_bounds_and_query_errors();
    puts("test_index: ok");
    return 0;
}
