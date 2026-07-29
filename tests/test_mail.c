#define _POSIX_C_SOURCE 200809L

#include "lh_mail.h"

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
#define TEST_TEMP_PREFIX "/tmp/lh-mail-test-"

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
    count = snprintf(root, TEST_PATH_BYTES, "%s/private/mail", base);
    assert(count > 0);
    assert((size_t)count < TEST_PATH_BYTES);
}

static lh_mail_store *open_store(const char *root, size_t maximum)
{
    lh_mail_options options;
    lh_mail_store *store = NULL;

    options.root = root;
    options.max_message_bytes = maximum;
    options.spam_threshold = 50;
    assert(lh_mail_open(&store, &options) == 0);
    assert(store != NULL);
    return store;
}

static uint64_t receive_text(lh_mail_store *store,
                             const char *raw,
                             int64_t received_at)
{
    uint64_t id = 0U;
    assert(lh_mail_receive(store, raw, strlen(raw),
                           received_at, &id) == LH_MAIL_RECEIVE_OK);
    assert(id != 0U);
    return id;
}

static void test_parse_mime_raw_and_persistence(void)
{
    static const char raw[] =
        "From: Alice Example <alice@example.test>\r\n"
        "To: Team <team@example.test>\r\n"
        "Subject: Weekly status\r\n"
        "Date: Tue, 1 Jan 1996 10:00:00 +0000\r\n"
        "Message-ID: <weekly-1@example.test>\r\n"
        "Content-Type: multipart/mixed; boundary=\"lamp\"\r\n"
        "\r\n"
        "--lamp\r\n"
        "Content-Type: text/plain; charset=us-ascii\r\n"
        "Content-Transfer-Encoding: quoted-printable\r\n"
        "\r\n"
        "First=20line.\r\n"
        "--lamp\r\n"
        "Content-Type: application/octet-stream; name=\"note.bin\"\r\n"
        "Content-Disposition: attachment; filename=\"note.bin\"\r\n"
        "Content-Transfer-Encoding: base64\r\n"
        "\r\n"
        "aGVsbG8=\r\n"
        "--lamp--\r\n";
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    lh_mail_message message;
    lh_mail_summary summary;
    lh_mail_store *store;
    uint64_t id;

    make_temp_root(base, root);
    store = open_store(root, 1024U * 1024U);
    id = receive_text(store, raw, 100);
    assert(lh_mail_list(store, 0, &summary, 1U) == 1U);
    assert(summary.id == id);
    assert(strcmp(summary.from,
                  "Alice Example <alice@example.test>") == 0);
    assert(summary.spam == 0);
    assert(lh_mail_get(store, id, &message) == 1);
    assert(message.received_at == 100);
    assert(strcmp(message.to, "Team <team@example.test>") == 0);
    assert(strcmp(message.subject, "Weekly status") == 0);
    assert(strcmp(message.message_id, "<weekly-1@example.test>") == 0);
    assert(strstr(message.plain_body, "First line.") != NULL);
    assert(message.raw_size == strlen(raw));
    assert(memcmp(message.raw, raw, message.raw_size) == 0);
    assert(message.attachment_count == 1U);
    assert(strcmp(message.attachments[0].filename, "note.bin") == 0);
    assert(message.attachments[0].decoded_size == 5U);
    assert(message.attachments[0].content_hash ==
           lh_mail_content_hash("hello", 5U));
    lh_mail_message_free(&message);
    lh_mail_close(store);

    store = open_store(root, 1024U * 1024U);
    assert(lh_mail_get(store, id, &message) == 1);
    assert(memcmp(message.raw, raw, message.raw_size) == 0);
    assert(message.attachment_count == 1U);
    lh_mail_message_free(&message);
    lh_mail_close(store);
    remove_test_tree(base);
}

static void test_threading_and_search(void)
{
    static const char root_message[] =
        "From: one@example.test\n"
        "Subject: Project Beacon\n"
        "Message-ID: <root@example.test>\n"
        "\n"
        "The lighthouse cache design is ready.\n";
    static const char reference_reply[] =
        "From: two@example.test\n"
        "Subject: unrelated display text\n"
        "Message-ID: <child@example.test>\n"
        "References: <older@example.test> <root@example.test>\n"
        "In-Reply-To: <root@example.test>\n"
        "\n"
        "Disk recovery notes.\n";
    static const char subject_reply[] =
        "From: three@example.test\n"
        "Subject: Fwd: Re:  Project   Beacon\n"
        "Message-ID: <subject@example.test>\n"
        "\n"
        "A separate response.\n";
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    lh_mail_search_hit hits[4];
    lh_mail_summary summaries[4];
    lh_mail_store *store;
    uint64_t first;
    uint64_t second;
    uint64_t third;

    make_temp_root(base, root);
    store = open_store(root, 4096U);
    first = receive_text(store, root_message, 1);
    second = receive_text(store, reference_reply, 2);
    third = receive_text(store, subject_reply, 3);
    assert(lh_mail_list(store, 0, summaries, 4U) == 3U);
    assert(summaries[0].thread_id == first);
    assert(summaries[1].id == second);
    assert(summaries[1].thread_id == first);
    assert(summaries[2].id == third);
    assert(summaries[2].thread_id == first);

    assert(lh_mail_search(store, "LIGHTHOUSE design", hits, 4U) == 1U);
    assert(hits[0].id == first);
    assert(lh_mail_search(store, "two@example recovery",
                          hits, 4U) == 1U);
    assert(hits[0].id == second);
    assert(lh_mail_delete(store, second) == 0);
    assert(lh_mail_search(store, "recovery", hits, 4U) == 0U);
    assert(lh_mail_list(store, 0, summaries, 4U) == 2U);
    assert(lh_mail_list(store, 1, summaries, 4U) == 3U);
    lh_mail_close(store);
    remove_test_tree(base);
}

static void test_rules_quarantine_correction_and_delete_are_separate(void)
{
    static const char denied[] =
        "From: Sales <offer@bad.test>\r\n"
        "Subject: Ordinary subject\r\n"
        "Message-ID: <deny@example.test>\r\n"
        "\r\n"
        "Ordinary body.\r\n";
    static const char allowed[] =
        "From: Friend <friend@good.test>\r\n"
        "Subject: FREE MONEY - CLICK HERE\r\n"
        "Message-ID: <allow@example.test>\r\n"
        "\r\n"
        "Guaranteed income and limited time.\r\n";
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    lh_mail_message message;
    lh_mail_store *store;
    uint64_t denied_id;
    uint64_t allowed_id;

    make_temp_root(base, root);
    store = open_store(root, 4096U);
    assert(lh_mail_set_sender_rule(store, LH_MAIL_RULE_DENY,
                                   "@BAD.TEST") == 0);
    assert(lh_mail_set_sender_rule(store, LH_MAIL_RULE_ALLOW,
                                   "friend@good.test") == 0);
    denied_id = receive_text(store, denied, 10);
    allowed_id = receive_text(store, allowed, 11);

    assert(lh_mail_get(store, denied_id, &message) == 1);
    assert(message.spam == 1);
    assert(message.quarantined == 1);
    assert(message.deleted == 0);
    assert(message.spam_score >= 100);
    assert(strstr(message.spam_explanation, "deny rule") != NULL);
    lh_mail_message_free(&message);

    assert(lh_mail_get(store, allowed_id, &message) == 1);
    assert(message.spam == 0);
    assert(message.quarantined == 0);
    assert(message.spam_score == -100);
    lh_mail_message_free(&message);

    assert(lh_mail_correct_spam(store, denied_id) == 0);
    assert(lh_mail_set_quarantine(store, denied_id, 1) == 0);
    assert(lh_mail_get(store, denied_id, &message) == 1);
    assert(message.spam == 0);
    assert(message.quarantined == 1);
    assert(message.deleted == 0);
    lh_mail_message_free(&message);
    assert(lh_mail_delete(store, denied_id) == 0);
    assert(lh_mail_get(store, denied_id, &message) == 1);
    assert(message.deleted == 1);
    assert(message.spam == 0);
    assert(message.quarantined == 1);
    lh_mail_message_free(&message);
    lh_mail_close(store);

    store = open_store(root, 4096U);
    assert(lh_mail_get(store, denied_id, &message) == 1);
    assert(message.deleted == 1);
    assert(message.spam == 0);
    assert(message.quarantined == 1);
    lh_mail_message_free(&message);
    assert(lh_mail_remove_sender_rule(store, "@bad.test") == 0);
    lh_mail_close(store);
    remove_test_tree(base);
}

static void test_malformed_limits_and_truncated_tail_recovery(void)
{
    static const char malformed[] =
        "this is not a header\n"
        "\n"
        "free money\n";
    static const char valid[] =
        "From: safe@example.test\n"
        "Subject: durable\n"
        "Message-ID: <durable@example.test>\n"
        "\n"
        "preserved body\n";
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    char log_path[TEST_PATH_BYTES];
    char *long_message;
    char *long_header;
    lh_mail_message message;
    lh_mail_summary summaries[4];
    lh_mail_store *store;
    struct stat before;
    struct stat after;
    uint64_t malformed_id;
    uint64_t valid_id;
    int fd;
    int count;

    make_temp_root(base, root);
    store = open_store(root, 256U);
    malformed_id = receive_text(store, malformed, 1);
    assert(lh_mail_get(store, malformed_id, &message) == 1);
    assert(message.raw_size == strlen(malformed));
    assert(message.spam_score >= 50);
    assert(message.spam == 1);
    assert(message.quarantined == 1);
    lh_mail_message_free(&message);

    long_message = malloc(258U);
    assert(long_message != NULL);
    memset(long_message, 'x', 257U);
    assert(lh_mail_receive(store, long_message, 257U, 2, NULL) ==
           LH_MAIL_RECEIVE_TOO_LARGE);
    free(long_message);
    lh_mail_close(store);

    /* Use a larger store to exercise the independent header-line limit. */
    store = open_store(root, 16U * 1024U);
    long_header = malloc(LH_MAIL_MAX_HEADER_LINE_BYTES + 32U);
    assert(long_header != NULL);
    memcpy(long_header, "Subject: ", 9U);
    memset(long_header + 9U, 'x', LH_MAIL_MAX_HEADER_LINE_BYTES);
    memcpy(long_header + 9U + LH_MAIL_MAX_HEADER_LINE_BYTES,
           "\n\n", 2U);
    assert(lh_mail_receive(store, long_header,
                           11U + LH_MAIL_MAX_HEADER_LINE_BYTES,
                           3, NULL) == LH_MAIL_RECEIVE_HEADER_LIMIT);
    free(long_header);
    valid_id = receive_text(store, valid, 4);
    lh_mail_close(store);

    count = snprintf(log_path, sizeof(log_path), "%s/mail.log", root);
    assert(count > 0);
    assert((size_t)count < sizeof(log_path));
    assert(stat(log_path, &before) == 0);
    fd = open(log_path, O_WRONLY | O_APPEND);
    assert(fd >= 0);
    assert(write(fd, "LHMAIL1", 7U) == 7);
    assert(fsync(fd) == 0);
    assert(close(fd) == 0);

    store = open_store(root, 16U * 1024U);
    assert(stat(log_path, &after) == 0);
    assert(after.st_size == before.st_size);
    assert(lh_mail_list(store, 1, summaries, 4U) == 2U);
    assert(lh_mail_get(store, valid_id, &message) == 1);
    assert(strcmp(message.subject, "durable") == 0);
    lh_mail_message_free(&message);
    lh_mail_close(store);
    remove_test_tree(base);
}

static void test_store_isolation_and_arguments(void)
{
    static const char raw[] =
        "From: private@example.test\n"
        "Subject: private\n\nbody\n";
    char base_one[TEST_PATH_BYTES];
    char root_one[TEST_PATH_BYTES];
    char base_two[TEST_PATH_BYTES];
    char root_two[TEST_PATH_BYTES];
    lh_mail_options options;
    lh_mail_store *one;
    lh_mail_store *two;

    make_temp_root(base_one, root_one);
    make_temp_root(base_two, root_two);
    one = open_store(root_one, 1024U);
    two = open_store(root_two, 1024U);
    (void)receive_text(one, raw, 1);
    assert(lh_mail_list(one, 0, NULL, 0U) == 1U);
    assert(lh_mail_list(two, 0, NULL, 0U) == 0U);
    lh_mail_close(one);
    lh_mail_close(two);

    options.root = "/";
    options.max_message_bytes = 1U;
    options.spam_threshold = 50;
    one = NULL;
    assert(lh_mail_open(&one, &options) == -1);
    assert(one == NULL);
    options.root = root_one;
    options.max_message_bytes = LH_MAIL_MAX_MESSAGE_BYTES + 1U;
    assert(lh_mail_open(&one, &options) == -1);
    remove_test_tree(base_one);
    remove_test_tree(base_two);
}

int main(void)
{
    test_parse_mime_raw_and_persistence();
    test_threading_and_search();
    test_rules_quarantine_correction_and_delete_are_separate();
    test_malformed_limits_and_truncated_tail_recovery();
    test_store_isolation_and_arguments();
    puts("mail tests: ok");
    return 0;
}
