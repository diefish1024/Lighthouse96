#define _POSIX_C_SOURCE 200809L

#include "lh_mail.h"
#include "lh_mail_protocol.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define TEST_PATH_BYTES 1400U
#define TEST_TEMP_PREFIX "/tmp/lh-mail-protocol-test-"

typedef struct {
    int calls;
} verify_context;

static int contains_bytes(const unsigned char *data,
                          size_t data_size,
                          const char *needle)
{
    size_t needle_size = strlen(needle);
    size_t i;

    if (needle_size > data_size) {
        return 0;
    }
    for (i = 0U; i <= data_size - needle_size; ++i) {
        if (memcmp(data + i, needle, needle_size) == 0) {
            return 1;
        }
    }
    return 0;
}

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

static lh_mail_store *make_store(char base[TEST_PATH_BYTES],
                                 char root[TEST_PATH_BYTES])
{
    lh_mail_options options;
    lh_mail_store *store = NULL;
    int count;

    strcpy(base, TEST_TEMP_PREFIX "XXXXXX");
    assert(mkdtemp(base) != NULL);
    count = snprintf(root, TEST_PATH_BYTES, "%s/mailbox", base);
    assert(count > 0);
    assert((size_t)count < TEST_PATH_BYTES);
    options.root = root;
    options.max_message_bytes = 64U * 1024U;
    options.spam_threshold = 50;
    assert(lh_mail_open(&store, &options) == 0);
    return store;
}

static void smtp_line(lh_smtp_session *session,
                      const char *line,
                      int64_t now,
                      char reply[256],
                      lh_smtp_action *action)
{
    assert(lh_smtp_feed(session, line, strlen(line), now,
                        reply, 256U, action) == 0);
}

static void pop3_line(lh_pop3_session *session,
                      const char *line,
                      char reply[256],
                      lh_pop3_action *action)
{
    assert(lh_pop3_feed(session, line, strlen(line),
                        reply, 256U, action) == 0);
}

static int verify_password(void *opaque,
                           const char *username,
                           const char *password)
{
    verify_context *context = opaque;

    ++context->calls;
    return strcmp(username, "lin") == 0 &&
           strcmp(password, "dialup-secret") == 0;
}

static void test_smtp_transcript_sequence_local_delivery_and_dot_unstuff(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    char reply[256];
    lh_mail_store *store = make_store(base, root);
    lh_smtp_options options;
    lh_smtp_session *smtp = NULL;
    lh_smtp_action action;
    lh_mail_message message;

    memset(&options, 0, sizeof(options));
    options.hostname = "mail.lighthouse.test";
    options.local_recipient = "archive@lighthouse.test";
    options.max_message_bytes = 4096U;
    options.max_recipients = 1U;
    options.store = store;
    assert(lh_smtp_open(&smtp, &options, reply, sizeof(reply)) == 0);
    assert(strncmp(reply, "220 ", 4U) == 0);
    assert(lh_smtp_get_state(smtp) == LH_SMTP_STATE_GREET);

    smtp_line(smtp, "MAIL FROM:<alice@example.test>\r\n",
              1, reply, &action);
    assert(strncmp(reply, "503 ", 4U) == 0);
    smtp_line(smtp, "EHLO client.example.test\r\n", 1, reply, &action);
    assert(strstr(reply, "250 SIZE 4096") != NULL);
    smtp_line(smtp, "RCPT TO:<archive@lighthouse.test>\r\n",
              1, reply, &action);
    assert(strncmp(reply, "503 ", 4U) == 0);
    smtp_line(smtp, "MAIL FROM:<alice@example.test>\r\n",
              1, reply, &action);
    assert(strncmp(reply, "250 ", 4U) == 0);
    smtp_line(smtp, "RCPT TO:<elsewhere@example.test>\r\n",
              1, reply, &action);
    assert(strncmp(reply, "550 ", 4U) == 0);
    smtp_line(smtp, "RCPT TO:<ARCHIVE@LIGHTHOUSE.TEST>\r\n",
              1, reply, &action);
    assert(strncmp(reply, "250 ", 4U) == 0);
    smtp_line(smtp, "RCPT TO:<archive@lighthouse.test>\r\n",
              1, reply, &action);
    assert(strncmp(reply, "452 ", 4U) == 0);
    smtp_line(smtp, "DATA\r\n", 1, reply, &action);
    assert(strncmp(reply, "354 ", 4U) == 0);
    smtp_line(smtp, "From: Alice <alice@example.test>\r\n",
              42, reply, &action);
    assert(reply[0] == '\0');
    smtp_line(smtp, "Subject: SMTP transcript\r\n",
              42, reply, &action);
    smtp_line(smtp, "\r\n", 42, reply, &action);
    smtp_line(smtp, "..dot-prefixed body\r\n",
              42, reply, &action);
    smtp_line(smtp, ".\r\n", 42, reply, &action);
    assert(strncmp(reply, "250 ", 4U) == 0);
    assert(action.kind == LH_SMTP_ACTION_DELIVERED);
    assert(action.message_id != 0U);
    assert(lh_smtp_get_state(smtp) == LH_SMTP_STATE_READY);

    assert(lh_mail_get(store, action.message_id, &message) == 1);
    assert(message.received_at == 42);
    assert(contains_bytes(message.raw, message.raw_size,
                          "\r\n.dot-prefixed body\r\n"));
    assert(strstr(message.plain_body, ".dot-prefixed body") != NULL);
    lh_mail_message_free(&message);

    smtp_line(smtp, "NOOP\r\n", 43, reply, &action);
    assert(strcmp(reply, "250 OK\r\n") == 0);
    smtp_line(smtp, "QUIT\r\n", 43, reply, &action);
    assert(action.kind == LH_SMTP_ACTION_QUIT);
    assert(lh_smtp_get_state(smtp) == LH_SMTP_STATE_CLOSED);
    lh_smtp_close(smtp);
    lh_mail_close(store);
    remove_test_tree(base);
}

static void test_smtp_oversize_discard_reset_and_malformed(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    char reply[256];
    char data[70];
    lh_mail_store *store = make_store(base, root);
    lh_smtp_options options;
    lh_smtp_session *smtp = NULL;
    lh_smtp_action action;

    memset(&options, 0, sizeof(options));
    options.hostname = "mail.test";
    options.local_recipient = "local@mail.test";
    options.max_message_bytes = 32U;
    options.store = store;
    assert(lh_smtp_open(&smtp, &options, reply, sizeof(reply)) == 0);
    smtp_line(smtp, "HELO client\r\n", 1, reply, &action);
    smtp_line(smtp, "MAIL FROM:<sender@test>\r\n", 1, reply, &action);
    smtp_line(smtp, "RCPT TO:<local@mail.test>\r\n", 1,
              reply, &action);
    smtp_line(smtp, "DATA\r\n", 1, reply, &action);
    memset(data, 'x', sizeof(data));
    data[sizeof(data) - 2U] = '\r';
    data[sizeof(data) - 1U] = '\n';
    assert(lh_smtp_feed(smtp, data, sizeof(data), 1,
                        reply, sizeof(reply), &action) == 0);
    assert(reply[0] == '\0');
    assert(lh_smtp_get_state(smtp) == LH_SMTP_STATE_DISCARD_DATA);
    smtp_line(smtp, "RSET\r\n", 1, reply, &action);
    assert(reply[0] == '\0'); /* Commands are data until the final dot. */
    smtp_line(smtp, ".\r\n", 1, reply, &action);
    assert(strncmp(reply, "552 ", 4U) == 0);
    assert(lh_mail_list(store, 0, NULL, 0U) == 0U);
    assert(lh_smtp_feed(smtp, "NOOP\n", 5U, 1,
                        reply, sizeof(reply), &action) == -1);
    assert(errno == EINVAL);
    lh_smtp_close(smtp);
    lh_mail_close(store);
    remove_test_tree(base);
}

static uint64_t add_message(lh_mail_store *store,
                            const char *subject,
                            const char *body,
                            int64_t timestamp)
{
    char raw[1024];
    int count;
    uint64_t id = 0U;

    count = snprintf(raw, sizeof(raw),
                     "From: sender@example.test\r\n"
                     "Subject: %s\r\n"
                     "Message-ID: <%s@example.test>\r\n"
                     "\r\n"
                     "%s",
                     subject, subject, body);
    assert(count > 0);
    assert((size_t)count < sizeof(raw));
    assert(lh_mail_receive(store, raw, (size_t)count,
                           timestamp, &id) == LH_MAIL_RECEIVE_OK);
    return id;
}

static size_t collect_output(lh_pop3_session *pop3,
                             unsigned char *output,
                             size_t capacity)
{
    size_t total = 0U;
    int done = 0;

    while (!done) {
        unsigned char chunk[17];
        size_t size = 0U;
        assert(lh_pop3_output_next(pop3, chunk, sizeof(chunk),
                                   &size, &done) == 0);
        assert(total + size <= capacity);
        memcpy(output + total, chunk, size);
        total += size;
    }
    return total;
}

static void authenticate(lh_pop3_session *pop3,
                         char reply[256],
                         lh_pop3_action *action)
{
    pop3_line(pop3, "USER lin\r\n", reply, action);
    assert(strncmp(reply, "+OK", 3U) == 0);
    pop3_line(pop3, "PASS dialup-secret\r\n", reply, action);
    assert(strncmp(reply, "+OK", 3U) == 0);
}

static void test_pop3_transcript_retrieval_and_commit_on_quit(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    char reply[256];
    unsigned char output[4096];
    lh_mail_store *store = make_store(base, root);
    lh_pop3_options options;
    lh_pop3_session *pop3 = NULL;
    lh_pop3_action action;
    lh_mail_message message;
    verify_context verifier;
    uint64_t first;
    uint64_t second;
    size_t output_size;

    verifier.calls = 0;
    first = add_message(store, "first", ".first line\r\nlast", 1);
    second = add_message(store, "second", "ordinary\r\n", 2);
    assert(lh_mail_mark_spam(store, first) == 0);
    memset(&options, 0, sizeof(options));
    options.hostname = "pop.lighthouse.test";
    options.store = store;
    options.verify = verify_password;
    options.verify_context = &verifier;
    assert(lh_pop3_open(&pop3, &options, reply, sizeof(reply)) == 0);
    assert(strncmp(reply, "+OK ", 4U) == 0);
    pop3_line(pop3, "PASS wrong\r\n", reply, &action);
    assert(strncmp(reply, "-ERR", 4U) == 0);
    pop3_line(pop3, "USER lin\r\n", reply, &action);
    pop3_line(pop3, "PASS wrong\r\n", reply, &action);
    assert(strncmp(reply, "-ERR", 4U) == 0);
    authenticate(pop3, reply, &action);
    assert(verifier.calls == 2);
    assert(lh_pop3_get_state(pop3) == LH_POP3_STATE_TRANSACTION);

    pop3_line(pop3, "STAT\r\n", reply, &action);
    assert(strncmp(reply, "+OK 2 ", 6U) == 0);
    pop3_line(pop3, "LIST\r\n", reply, &action);
    assert(action.kind == LH_POP3_ACTION_MULTILINE);
    output_size = collect_output(pop3, output, sizeof(output));
    assert(output_size >= 3U);
    output[output_size] = '\0';
    assert(strstr((const char *)output, "1 ") != NULL);
    assert(strstr((const char *)output, "2 ") != NULL);
    assert(output[output_size - 3U] == '.');

    pop3_line(pop3, "RETR 1\r\n", reply, &action);
    assert(action.kind == LH_POP3_ACTION_MULTILINE);
    assert(action.message_id == first);
    assert(lh_pop3_feed(pop3, "NOOP\r\n", 6U, reply,
                        sizeof(reply), &action) == -1);
    assert(errno == EBUSY);
    output_size = collect_output(pop3, output, sizeof(output) - 1U);
    output[output_size] = '\0';
    assert(strstr((const char *)output, "\r\n..first line\r\n") != NULL);
    assert(output_size >= 3U);
    assert(memcmp(output + output_size - 3U, ".\r\n", 3U) == 0);

    pop3_line(pop3, "DELE 1\r\n", reply, &action);
    assert(strncmp(reply, "+OK", 3U) == 0);
    assert(lh_mail_get(store, first, &message) == 1);
    assert(message.deleted == 0); /* Not committed before QUIT. */
    assert(message.spam == 1);
    lh_mail_message_free(&message);
    pop3_line(pop3, "RSET\r\n", reply, &action);
    pop3_line(pop3, "LIST 1\r\n", reply, &action);
    assert(strncmp(reply, "+OK 1 ", 6U) == 0);
    pop3_line(pop3, "DELE 1\r\n", reply, &action);
    pop3_line(pop3, "QUIT\r\n", reply, &action);
    assert(action.kind == LH_POP3_ACTION_QUIT);
    assert(lh_pop3_get_state(pop3) == LH_POP3_STATE_CLOSED);
    assert(lh_mail_get(store, first, &message) == 1);
    assert(message.deleted == 1);
    assert(message.spam == 1); /* Deletion did not mutate spam state. */
    lh_mail_message_free(&message);
    assert(lh_mail_get(store, second, &message) == 1);
    assert(message.deleted == 0);
    assert(message.spam == 0);
    lh_mail_message_free(&message);
    lh_pop3_close(pop3);
    lh_mail_close(store);
    remove_test_tree(base);
}

static void test_pop3_close_without_quit_and_limits(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    char reply[256];
    char long_line[LH_POP3_MAX_COMMAND_LINE_BYTES + 16U];
    lh_mail_store *store = make_store(base, root);
    lh_pop3_options options;
    lh_pop3_session *pop3 = NULL;
    lh_pop3_action action;
    lh_mail_message message;
    verify_context verifier;
    uint64_t id;

    verifier.calls = 0;
    id = add_message(store, "keep", "body\r\n", 1);
    memset(&options, 0, sizeof(options));
    options.hostname = "pop.test";
    options.store = store;
    options.verify = verify_password;
    options.verify_context = &verifier;
    assert(lh_pop3_open(&pop3, &options, reply, sizeof(reply)) == 0);
    memset(long_line, 'x', sizeof(long_line));
    long_line[sizeof(long_line) - 2U] = '\r';
    long_line[sizeof(long_line) - 1U] = '\n';
    assert(lh_pop3_feed(pop3, long_line, sizeof(long_line),
                        reply, sizeof(reply), &action) == 0);
    assert(strncmp(reply, "-ERR", 4U) == 0);
    authenticate(pop3, reply, &action);
    pop3_line(pop3, "DELE 1\r\n", reply, &action);
    lh_pop3_close(pop3); /* Session loss rolls back deletion marks. */
    assert(lh_mail_get(store, id, &message) == 1);
    assert(message.deleted == 0);
    lh_mail_message_free(&message);
    lh_mail_close(store);
    remove_test_tree(base);
}

int main(void)
{
    test_smtp_transcript_sequence_local_delivery_and_dot_unstuff();
    test_smtp_oversize_discard_reset_and_malformed();
    test_pop3_transcript_retrieval_and_commit_on_quit();
    test_pop3_close_without_quit_and_limits();
    puts("mail protocol tests: ok");
    return 0;
}
