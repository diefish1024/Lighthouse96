#define _POSIX_C_SOURCE 200809L

#include "lh_news.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define TEST_PATH_BYTES 1400U
#define TEST_TEMP_PREFIX "/tmp/lh-news-test-"

static const char root_article[] =
    "Newsgroups: comp.test, local.cross\r\n"
    "Subject: Lighthouse Cache\r\n"
    "From: Alice <alice@example.test>\r\n"
    "Date: Mon, 1 Jan 1996 10:00:00 +0000\r\n"
    "Message-ID: <root@example.test>\r\n"
    "\r\n"
    "The archive keeps cache documents searchable.\r\n"
    ".hidden line\r\n";

static const char reference_reply[] =
    "Newsgroups: comp.test\r\n"
    "Subject: A different display subject\r\n"
    "From: Bob <bob@example.test>\r\n"
    "Date: Mon, 1 Jan 1996 11:00:00 +0000\r\n"
    "Message-ID: <child@example.test>\r\n"
    "References: <old@example.test>\r\n"
    " <root@example.test>\r\n"
    "\r\n"
    "Disk recovery details.\r\n";

static const char subject_reply[] =
    "Newsgroups: comp.test\r\n"
    "Subject: Fwd: Re:  Lighthouse   Cache\r\n"
    "From: Carol <carol@example.test>\r\n"
    "Date: Mon, 1 Jan 1996 12:00:00 +0000\r\n"
    "Message-ID: <subject@example.test>\r\n"
    "\r\n"
    "A subject-threaded followup.\r\n";

static void remove_test_tree(const char *path)
{
    DIR *directory;
    struct dirent *item;
    struct stat status;
    char child[TEST_PATH_BYTES];

    assert(strncmp(path, TEST_TEMP_PREFIX,
                   sizeof(TEST_TEMP_PREFIX) - 1U) == 0);
    if (lstat(path, &status) != 0) {
        assert(errno == ENOENT);
        return;
    }
    if (!S_ISDIR(status.st_mode)) {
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
        count = snprintf(child, sizeof(child), "%s/%s",
                         path, item->d_name);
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
    count = snprintf(root, TEST_PATH_BYTES, "%s/private/news", base);
    assert(count > 0);
    assert((size_t)count < TEST_PATH_BYTES);
}

static lh_news_store *open_store(const char *root, size_t maximum)
{
    lh_news_options options;
    lh_news_store *store = NULL;

    options.root = root;
    options.max_article_bytes = maximum;
    assert(lh_news_open(&store, &options) == 0);
    assert(store != NULL);
    return store;
}

static uint64_t store_text(lh_news_store *store,
                           const char *raw,
                           int64_t received_at,
                           int64_t expires_at)
{
    uint64_t id = 0U;

    assert(lh_news_store_article(store, raw, strlen(raw),
                                 received_at, expires_at,
                                 &id) == LH_NEWS_STORE_OK);
    assert(id != 0U);
    return id;
}

static void test_archive_persistence_search_and_threading(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    lh_news_store *store;
    lh_news_summary summaries[4];
    lh_news_search_hit hits[4];
    lh_news_group_stats stats[2];
    lh_news_article article;
    uint64_t first;
    uint64_t second;
    uint64_t third;

    make_temp_root(base, root);
    store = open_store(root, 4096U);
    first = store_text(store, root_article, 10, 0);
    second = store_text(store, reference_reply, 20, 0);
    third = store_text(store, subject_reply, 30, 100);
    assert(lh_news_store_article(store, root_article,
                                 strlen(root_article), 40, 0,
                                 NULL) == LH_NEWS_STORE_DUPLICATE);

    assert(lh_news_list(store, "comp.test", 0,
                        summaries, 4U) == 3U);
    assert(summaries[0].id == first);
    assert(summaries[0].number == 1U);
    assert(summaries[0].thread_id == first);
    assert(summaries[1].id == second);
    assert(summaries[1].number == 2U);
    assert(summaries[1].thread_id == first);
    assert(summaries[2].id == third);
    assert(summaries[2].thread_id == first);

    assert(lh_news_get(store, first, &article) == 1);
    assert(strcmp(article.subject, "Lighthouse Cache") == 0);
    assert(strcmp(article.message_id, "<root@example.test>") == 0);
    assert(strstr(article.body, "cache documents") != NULL);
    assert(article.raw_size == strlen(root_article));
    assert(memcmp(article.raw, root_article, article.raw_size) == 0);
    lh_news_article_free(&article);
    assert(lh_news_get_by_message_id(store, "<child@example.test>",
                                     &article) == 1);
    assert(article.id == second);
    lh_news_article_free(&article);

    assert(lh_news_search(store, "comp.test", "ARCHIVE searchable",
                          hits, 4U) == 1U);
    assert(hits[0].id == first);
    assert(hits[0].number == 1U);
    assert(lh_news_search(store, NULL, "bob recovery",
                          hits, 4U) == 1U);
    assert(hits[0].id == second);
    assert(hits[0].number == 0U);

    assert(lh_news_group_count(store) == 2U);
    assert(lh_news_list_groups(store, stats, 2U) == 2U);
    assert(strcmp(stats[0].name, "comp.test") == 0);
    assert(stats[0].low == 1U);
    assert(stats[0].high == 3U);
    assert(stats[0].count == 3U);
    assert(strcmp(stats[1].name, "local.cross") == 0);
    assert(stats[1].count == 1U);
    lh_news_close(store);

    store = open_store(root, 4096U);
    assert(lh_news_list(store, "comp.test", 0,
                        summaries, 4U) == 3U);
    assert(summaries[1].thread_id == first);
    assert(summaries[2].thread_id == first);
    assert(lh_news_get(store, third, &article) == 1);
    assert(article.expires_at == 100);
    lh_news_article_free(&article);
    lh_news_close(store);
    remove_test_tree(base);
}

static void test_tombstone_and_expiry(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    lh_news_store *store;
    lh_news_summary summaries[4];
    lh_news_group_stats stats;
    size_t expired = 99U;
    uint64_t first;
    uint64_t second;
    uint64_t third;

    make_temp_root(base, root);
    store = open_store(root, 4096U);
    first = store_text(store, root_article, 10, 0);
    second = store_text(store, reference_reply, 20, 0);
    third = store_text(store, subject_reply, 30, 50);
    assert(lh_news_tombstone(store, second) == 1);
    assert(lh_news_tombstone(store, second) == 1);
    assert(lh_news_expire(store, 49, &expired) == 0);
    assert(expired == 0U);
    assert(lh_news_expire(store, 50, &expired) == 0);
    assert(expired == 1U);
    assert(lh_news_get(store, second,
                       &(lh_news_article){0}) == 0);
    assert(lh_news_get(store, third,
                       &(lh_news_article){0}) == 0);
    assert(lh_news_list(store, "comp.test", 0,
                        summaries, 4U) == 1U);
    assert(summaries[0].id == first);
    assert(lh_news_list(store, "comp.test", 1,
                        summaries, 4U) == 3U);
    assert(summaries[1].tombstoned == 1);
    assert(summaries[2].expired == 1);
    assert(lh_news_get_group_stats(store, "comp.test", &stats) == 1);
    assert(stats.count == 1U);
    assert(stats.low == 1U);
    assert(stats.high == 3U);
    assert(lh_news_set_expiry(store, first, 70) == 1);
    assert(lh_news_expire(store, 70, &expired) == 0);
    assert(expired == 1U);
    assert(lh_news_get_group_stats(store, "comp.test", &stats) == 1);
    assert(stats.count == 0U);
    assert(stats.low == 0U);
    assert(stats.high == 3U);
    lh_news_close(store);

    store = open_store(root, 4096U);
    assert(lh_news_list(store, "comp.test", 0,
                        summaries, 4U) == 0U);
    assert(lh_news_list(store, "comp.test", 1,
                        summaries, 4U) == 3U);
    assert(summaries[0].expired == 1);
    assert(summaries[1].tombstoned == 1);
    assert(summaries[2].expired == 1);
    lh_news_close(store);
    remove_test_tree(base);
}

static off_t file_size(const char *path)
{
    struct stat status;

    assert(stat(path, &status) == 0);
    return status.st_size;
}

static void test_truncated_tail_recovery(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    char log_path[TEST_PATH_BYTES];
    lh_news_store *store;
    lh_news_summary summaries[3];
    off_t first_size;
    off_t full_size;
    unsigned char changed = (unsigned char)'X';
    int fd;
    int count;

    make_temp_root(base, root);
    count = snprintf(log_path, sizeof(log_path), "%s/news.log", root);
    assert(count > 0);
    assert((size_t)count < sizeof(log_path));
    store = open_store(root, 4096U);
    (void)store_text(store, root_article, 10, 0);
    lh_news_close(store);
    first_size = file_size(log_path);

    fd = open(log_path, O_WRONLY | O_APPEND);
    assert(fd >= 0);
    assert(write(fd, "LHNEWS1", 7U) == 7);
    assert(close(fd) == 0);
    assert(file_size(log_path) == first_size + 7);
    store = open_store(root, 4096U);
    assert(lh_news_list(store, "comp.test", 0,
                        summaries, 3U) == 1U);
    lh_news_close(store);
    assert(file_size(log_path) == first_size);

    store = open_store(root, 4096U);
    (void)store_text(store, reference_reply, 20, 0);
    lh_news_close(store);
    full_size = file_size(log_path);
    assert(full_size > first_size + 10);
    fd = open(log_path, O_WRONLY);
    assert(fd >= 0);
    assert(pwrite(fd, &changed, 1U, full_size - 1) == 1);
    assert(close(fd) == 0);
    store = open_store(root, 4096U);
    assert(lh_news_list(store, "comp.test", 0,
                        summaries, 3U) == 1U);
    lh_news_close(store);
    assert(file_size(log_path) == first_size);

    store = open_store(root, 4096U);
    (void)store_text(store, reference_reply, 20, 0);
    lh_news_close(store);
    full_size = file_size(log_path);
    fd = open(log_path, O_WRONLY);
    assert(fd >= 0);
    assert(ftruncate(fd, full_size - 10) == 0);
    assert(close(fd) == 0);

    store = open_store(root, 4096U);
    assert(lh_news_list(store, "comp.test", 0,
                        summaries, 3U) == 1U);
    assert(strcmp(summaries[0].message_id,
                  "<root@example.test>") == 0);
    lh_news_close(store);
    assert(file_size(log_path) == first_size);
    remove_test_tree(base);
}

static void expect_feed(lh_nntp_session *session,
                        const char *command,
                        const char *expected)
{
    char reply[8192U];
    size_t reply_size = 99U;
    lh_nntp_action action = LH_NNTP_ACTION_QUIT;

    assert(lh_nntp_feed(session, command, strlen(command),
                        reply, sizeof(reply), &reply_size,
                        &action) == 0);
    assert(reply_size == strlen(expected));
    assert(memcmp(reply, expected, reply_size) == 0);
    if (strcmp(command, "QUIT\r\n") == 0) {
        assert(action == LH_NNTP_ACTION_QUIT);
    } else {
        assert(action == LH_NNTP_ACTION_NONE);
    }
}

static void test_nntp_reader_transcript(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    lh_news_store *store;
    lh_nntp_options options;
    lh_nntp_session *session = NULL;
    char reply[8192U];
    char expected[8192U];
    size_t reply_size;
    lh_nntp_action action;
    int count;

    make_temp_root(base, root);
    store = open_store(root, 4096U);
    (void)store_text(store, root_article, 10, 0);
    (void)store_text(store, reference_reply, 20, 0);
    options.hostname = "news.local";
    options.store = store;
    options.posting_enabled = 0;
    assert(lh_nntp_open(&session, &options, reply, sizeof(reply),
                        &reply_size) == 0);
    assert(strcmp(reply,
                  "201 news.local Lighthouse96 news ready - no posting\r\n")
           == 0);
    assert(reply_size == strlen(reply));
    assert(lh_nntp_get_state(session) == LH_NNTP_STATE_READER);

    expect_feed(session, "MODE READER\r\n",
                "201 news.local Lighthouse96 reader mode - no posting\r\n");
    expect_feed(session, "LIST\r\n",
                "215 List of newsgroups follows\r\n"
                "comp.test 2 1 n\r\n"
                "local.cross 1 1 n\r\n"
                ".\r\n");
    expect_feed(session, "GROUP comp.test\r\n",
                "211 2 1 2 comp.test\r\n");
    expect_feed(session, "LISTGROUP\r\n",
                "211 2 1 2 comp.test\r\n"
                "1\r\n"
                "2\r\n"
                ".\r\n");
    expect_feed(session, "STAT\r\n",
                "223 1 <root@example.test>\r\n");

    count = snprintf(expected, sizeof(expected),
                     "220 1 <root@example.test> article follows\r\n"
                     "Newsgroups: comp.test, local.cross\r\n"
                     "Subject: Lighthouse Cache\r\n"
                     "From: Alice <alice@example.test>\r\n"
                     "Date: Mon, 1 Jan 1996 10:00:00 +0000\r\n"
                     "Message-ID: <root@example.test>\r\n"
                     "\r\n"
                     "The archive keeps cache documents searchable.\r\n"
                     "..hidden line\r\n"
                     ".\r\n");
    assert(count > 0);
    assert((size_t)count < sizeof(expected));
    expect_feed(session, "ARTICLE 1\r\n", expected);

    expect_feed(session, "HEAD <root@example.test>\r\n",
                "221 1 <root@example.test> headers follow\r\n"
                "Newsgroups: comp.test, local.cross\r\n"
                "Subject: Lighthouse Cache\r\n"
                "From: Alice <alice@example.test>\r\n"
                "Date: Mon, 1 Jan 1996 10:00:00 +0000\r\n"
                "Message-ID: <root@example.test>\r\n"
                ".\r\n");
    expect_feed(session, "NEXT\r\n",
                "223 2 <child@example.test>\r\n");
    expect_feed(session, "BODY\r\n",
                "222 2 <child@example.test> body follows\r\n"
                "Disk recovery details.\r\n"
                ".\r\n");
    expect_feed(session, "LAST\r\n",
                "223 1 <root@example.test>\r\n");

    assert(lh_nntp_feed(session, "XOVER 1-2\r\n",
                        strlen("XOVER 1-2\r\n"), reply, sizeof(reply),
                        &reply_size, &action) == 0);
    assert(strncmp(reply, "224 Overview information follows\r\n",
                   strlen("224 Overview information follows\r\n")) == 0);
    assert(strstr(reply,
                  "1\tLighthouse Cache\tAlice <alice@example.test>\t"
                  "Mon, 1 Jan 1996 10:00:00 +0000\t"
                  "<root@example.test>\t\t") != NULL);
    assert(strstr(reply,
                  "2\tA different display subject\t"
                  "Bob <bob@example.test>\t") != NULL);
    assert(reply_size >= 3U);
    assert(memcmp(reply + reply_size - 3U, ".\r\n", 3U) == 0);

    expect_feed(session, "POST\r\n",
                "440 Posting not permitted\r\n");
    assert(lh_nntp_feed(session, "ARTICLE 1\r\n",
                        strlen("ARTICLE 1\r\n"), reply, 48U,
                        &reply_size, &action) == -1);
    assert(errno == EMSGSIZE);
    assert(reply_size == 0U);
    expect_feed(session, "QUIT\r\n",
                "205 Closing connection\r\n");
    assert(lh_nntp_get_state(session) == LH_NNTP_STATE_CLOSED);
    assert(lh_nntp_feed(session, "LIST\r\n", strlen("LIST\r\n"),
                        reply, sizeof(reply), &reply_size,
                        &action) == -1);
    assert(errno == EPIPE);
    lh_nntp_close(session);
    lh_news_close(store);
    remove_test_tree(base);
}

static void test_parser_and_protocol_limits(void)
{
    static const char missing_id[] =
        "Newsgroups: comp.test\r\n"
        "Subject: no id\r\n"
        "\r\n"
        "body\r\n";
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    lh_news_store *store;
    char long_article[1600U];
    size_t used;

    make_temp_root(base, root);
    store = open_store(root, 4096U);
    assert(lh_news_store_article(store, missing_id,
                                 strlen(missing_id), 0, 0,
                                 NULL) == LH_NEWS_STORE_MALFORMED);
    used = (size_t)snprintf(long_article, sizeof(long_article),
                            "Newsgroups: comp.test\r\nSubject: ");
    assert(used < sizeof(long_article));
    memset(long_article + used, 'x',
           LH_NEWS_MAX_HEADER_LINE_BYTES);
    used += LH_NEWS_MAX_HEADER_LINE_BYTES;
    assert(used + strlen("\r\nMessage-ID: <long@example.test>\r\n\r\n")
           < sizeof(long_article));
    memcpy(long_article + used,
           "\r\nMessage-ID: <long@example.test>\r\n\r\n",
           strlen("\r\nMessage-ID: <long@example.test>\r\n\r\n"));
    used += strlen("\r\nMessage-ID: <long@example.test>\r\n\r\n");
    assert(lh_news_store_article(store, long_article, used, 0, 0,
                                 NULL) == LH_NEWS_STORE_HEADER_LIMIT);
    lh_news_close(store);

    store = open_store(root, 128U);
    assert(lh_news_store_article(store, root_article,
                                 strlen(root_article), 0, 0,
                                 NULL) == LH_NEWS_STORE_TOO_LARGE);
    lh_news_close(store);
    remove_test_tree(base);
}

int main(void)
{
    test_archive_persistence_search_and_threading();
    test_tombstone_and_expiry();
    test_truncated_tail_recovery();
    test_nntp_reader_transcript();
    test_parser_and_protocol_limits();
    puts("News archive and NNTP tests passed");
    return EXIT_SUCCESS;
}
