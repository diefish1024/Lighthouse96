#define _POSIX_C_SOURCE 200809L

#include "lh_watch.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define TEST_PATH_BYTES 1024U
#define TEST_PREFIX "/tmp/lh-watch-test-"

static void make_log_path(char directory[TEST_PATH_BYTES],
                          char path[TEST_PATH_BYTES])
{
    int count;

    strcpy(directory, TEST_PREFIX "XXXXXX");
    assert(mkdtemp(directory) != NULL);
    count = snprintf(path, TEST_PATH_BYTES, "%s/watch.log", directory);
    assert(count > 0);
    assert((size_t)count < TEST_PATH_BYTES);
}

static void remove_log_path(const char *directory, const char *path)
{
    if (unlink(path) != 0) {
        assert(errno == ENOENT);
    }
    assert(rmdir(directory) == 0);
}

static lh_watch *open_watch(const char *path)
{
    lh_watch_options options;
    lh_watch *watch = NULL;

    options.path = path;
    options.max_subscriptions = 32U;
    assert(lh_watch_open(&watch, &options) == LH_WATCH_OK);
    assert(watch != NULL);
    return watch;
}

static off_t file_size(const char *path)
{
    struct stat status;

    assert(stat(path, &status) == 0);
    return status.st_size;
}

static lh_watch_fetch_result content_result(const char *text,
                                            const char *modified,
                                            const char *title,
                                            uint64_t hash)
{
    lh_watch_fetch_result result;

    result.kind = LH_WATCH_FETCH_CONTENT;
    result.last_modified = modified;
    result.title = title;
    result.body_hash = hash;
    result.text = text;
    return result;
}

static void test_persistence_schedule_and_metadata_only_update(void)
{
    char directory[TEST_PATH_BYTES];
    char path[TEST_PATH_BYTES];
    uint64_t alice_id;
    uint64_t bob_id;
    lh_watch *watch;
    lh_watch_subscription view;
    lh_watch_subscription due[2];
    lh_watch_fetch_result fetch;
    lh_watch_change change;

    make_log_path(directory, path);
    watch = open_watch(path);
    assert(lh_watch_add(watch, "alice", "http://example.test/news",
                        LH_WATCH_DAILY, 100, &alice_id) == LH_WATCH_OK);
    assert(lh_watch_add(watch, "bob", "http://example.test/news",
                        LH_WATCH_WEEKLY, 200, &bob_id) == LH_WATCH_OK);
    assert(alice_id != bob_id);
    assert(lh_watch_list_due(watch, "alice", 99, due, 2U) == 0U);
    assert(lh_watch_list_due(watch, "alice", 100, due, 2U) == 1U);
    assert(due[0].id == alice_id);
    assert(lh_watch_list_due_admin(watch, 199, due, 2U) == 1U);
    assert(lh_watch_list_due_admin(watch, 200, due, 2U) == 2U);

    fetch = content_result(
        "<h1>Course news</h1>\nLast Updated: Monday\nAlpha   beta",
        "Mon, 01 Jan 1996 00:00:00 GMT", "Course news", 42U);
    assert(lh_watch_record_fetch(watch, "alice", alice_id, 110,
                                 &fetch, &change) == LH_WATCH_OK);
    assert(change.kind == LH_WATCH_CHANGE_INITIAL);
    assert(lh_watch_get(watch, "alice", alice_id, &view) == LH_WATCH_OK);
    assert(view.next_due == 110 + LH_WATCH_DAILY_SECONDS);
    assert(view.last_checked == 110);
    assert(view.last_body_hash == 42U);
    assert(strcmp(view.last_title, "Course news") == 0);

    /*
     * Only whitespace, an ignored generated timestamp, and HTTP metadata
     * changed.  This must update state without generating an alert.
     */
    fetch = content_result(
        "Course news\nLast Updated: Tuesday\nAlpha beta",
        "Tue, 02 Jan 1996 00:00:00 GMT", "Course news", 99U);
    assert(lh_watch_record_fetch(watch, "alice", alice_id, 120,
                                 &fetch, &change) == LH_WATCH_OK);
    assert(change.kind == LH_WATCH_CHANGE_UNCHANGED);
    assert(change.added_lines == 0U);
    assert(change.deleted_lines == 0U);
    assert(change.changed_lines == 0U);
    lh_watch_close(watch);

    watch = open_watch(path);
    assert(lh_watch_list(watch, "alice", &view, 1U) == 1U);
    assert(view.id == alice_id);
    assert(view.last_checked == 120);
    assert(view.next_due == 120 + LH_WATCH_DAILY_SECONDS);
    assert(view.last_body_hash == 99U);
    assert(strcmp(view.last_modified,
                  "Tue, 02 Jan 1996 00:00:00 GMT") == 0);
    assert(lh_watch_list(watch, "bob", &view, 1U) == 1U);
    assert(view.id == bob_id);
    lh_watch_close(watch);
    remove_log_path(directory, path);
}

static void test_change_classification_and_bounded_summary(void)
{
    lh_watch_change change;
    char *old_text;
    char *new_text;
    size_t capacity = 40000U;
    size_t used_old = 0U;
    size_t used_new = 0U;
    unsigned int index;

    assert(lh_watch_compare_text("A\nB\nC", "A\nnew\nB\nC",
                                 &change) == LH_WATCH_OK);
    assert(change.kind == LH_WATCH_CHANGE_ADDED);
    assert(change.added_lines == 1U);
    assert(strstr(change.text, "+ new") != NULL);

    assert(lh_watch_compare_text("A\nremove\nB", "A\nB",
                                 &change) == LH_WATCH_OK);
    assert(change.kind == LH_WATCH_CHANGE_DELETED);
    assert(change.deleted_lines == 1U);

    assert(lh_watch_compare_text("A\nold\nC", "A\nreplacement\nC",
                                 &change) == LH_WATCH_OK);
    assert(change.kind == LH_WATCH_CHANGE_CHANGED);
    assert(change.changed_lines == 1U);
    assert(strstr(change.text, "old -> replacement") != NULL);

    assert(lh_watch_compare_text(
               "<P>Hello</P>   world\nVisitor Count: 5",
               "Hello world\nVisitor Count: 999",
               &change) == LH_WATCH_OK);
    assert(change.kind == LH_WATCH_CHANGE_UNCHANGED);
    assert(lh_watch_normalized_hash(
               "<P>Hello</P>   world\nVisitor Count: 5") ==
           lh_watch_normalized_hash(
               "Hello world\nVisitor Count: 999"));

    old_text = malloc(capacity);
    new_text = malloc(capacity);
    assert(old_text != NULL);
    assert(new_text != NULL);
    old_text[0] = '\0';
    new_text[0] = '\0';
    for (index = 0U; index < 300U; ++index) {
        int old_count = snprintf(old_text + used_old, capacity - used_old,
                                 "old-line-%03u-xxxxxxxxxxxxxxxx\n", index);
        int new_count = snprintf(new_text + used_new, capacity - used_new,
                                 "new-line-%03u-yyyyyyyyyyyyyyyy\n", index);
        assert(old_count > 0);
        assert(new_count > 0);
        used_old += (size_t)old_count;
        used_new += (size_t)new_count;
        assert(used_old < capacity);
        assert(used_new < capacity);
    }
    assert(lh_watch_compare_text(old_text, new_text, &change) ==
           LH_WATCH_OK);
    assert(change.kind == LH_WATCH_CHANGE_CHANGED);
    assert(change.changed_lines == 300U);
    assert(change.truncated == 1);
    assert(strlen(change.text) == LH_WATCH_SUMMARY_BYTES - 1U);
    free(old_text);
    free(new_text);
}

static void test_user_isolation_remove_and_failed_fetch(void)
{
    char directory[TEST_PATH_BYTES];
    char path[TEST_PATH_BYTES];
    lh_watch *watch;
    uint64_t alice_id;
    uint64_t bob_id;
    lh_watch_subscription view;
    lh_watch_fetch_result failed;
    lh_watch_change change;

    make_log_path(directory, path);
    watch = open_watch(path);
    assert(lh_watch_add(watch, "alice", "http://private.test/alice",
                        LH_WATCH_IMMEDIATE, 10, &alice_id) == LH_WATCH_OK);
    assert(lh_watch_add(watch, "bob", "http://private.test/bob",
                        LH_WATCH_IMMEDIATE, 10, &bob_id) == LH_WATCH_OK);
    assert(lh_watch_get(watch, "bob", alice_id, &view) ==
           LH_WATCH_FORBIDDEN);
    assert(lh_watch_remove(watch, "bob", alice_id) ==
           LH_WATCH_FORBIDDEN);
    assert(lh_watch_list(watch, "alice", &view, 1U) == 1U);
    assert(view.id == alice_id);
    assert(lh_watch_list(watch, "bob", &view, 1U) == 1U);
    assert(view.id == bob_id);

    memset(&failed, 0, sizeof(failed));
    failed.kind = LH_WATCH_FETCH_FAILED;
    assert(lh_watch_record_fetch(watch, "bob", alice_id, 20,
                                 &failed, &change) ==
           LH_WATCH_FORBIDDEN);
    assert(lh_watch_record_fetch(watch, "alice", alice_id, 20,
                                 &failed, &change) == LH_WATCH_OK);
    assert(change.kind == LH_WATCH_CHANGE_UNCHANGED);
    assert(lh_watch_get(watch, "alice", alice_id, &view) == LH_WATCH_OK);
    assert(view.last_checked == 20);
    assert(view.next_due == 20 + LH_WATCH_IMMEDIATE_SECONDS);

    assert(lh_watch_remove(watch, "alice", alice_id) == LH_WATCH_OK);
    assert(lh_watch_get(watch, "alice", alice_id, &view) ==
           LH_WATCH_NOT_FOUND);
    lh_watch_close(watch);

    watch = open_watch(path);
    assert(lh_watch_list(watch, "alice", NULL, 0U) == 0U);
    assert(lh_watch_list(watch, "bob", &view, 1U) == 1U);
    lh_watch_close(watch);
    remove_log_path(directory, path);
}

static void test_truncated_tail_recovery_and_continued_writes(void)
{
    char directory[TEST_PATH_BYTES];
    char path[TEST_PATH_BYTES];
    lh_watch *watch;
    lh_watch_stats stats;
    uint64_t first_id;
    uint64_t lost_id;
    uint64_t replacement_id;
    off_t first_size;
    off_t complete_size;
    off_t truncated_size;
    off_t repaired_size;
    unsigned char corrupt_record[20] = {
        'L', 'H', 'W', '1',
        1U, 0U, 1U, 0U,
        0U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U
    };
    int fd;

    make_log_path(directory, path);
    watch = open_watch(path);
    assert(lh_watch_add(watch, "alice", "http://example.test/one",
                        LH_WATCH_DAILY, 10, &first_id) == LH_WATCH_OK);
    first_size = file_size(path);
    assert(lh_watch_add(watch, "alice", "http://example.test/two",
                        LH_WATCH_DAILY, 10, &lost_id) == LH_WATCH_OK);
    complete_size = file_size(path);
    assert(complete_size > first_size);
    lh_watch_close(watch);

    truncated_size = first_size + (complete_size - first_size) / 2;
    assert(truncate(path, truncated_size) == 0);
    watch = open_watch(path);
    lh_watch_get_stats(watch, &stats);
    assert(stats.active_subscriptions == 1U);
    assert(stats.recovered_tail_bytes ==
           (uint64_t)(truncated_size - first_size));
    assert(file_size(path) == first_size);
    assert(lh_watch_add(watch, "alice",
                        "http://example.test/replacement",
                        LH_WATCH_WEEKLY, 20,
                        &replacement_id) == LH_WATCH_OK);
    assert(replacement_id == lost_id);
    lh_watch_close(watch);

    watch = open_watch(path);
    assert(lh_watch_list(watch, "alice", NULL, 0U) == 2U);
    lh_watch_close(watch);

    repaired_size = file_size(path);
    fd = open(path, O_WRONLY | O_APPEND);
    assert(fd >= 0);
    assert(write(fd, corrupt_record, sizeof(corrupt_record)) ==
           (ssize_t)sizeof(corrupt_record));
    assert(close(fd) == 0);
    watch = open_watch(path);
    lh_watch_get_stats(watch, &stats);
    assert(stats.active_subscriptions == 2U);
    assert(stats.recovered_tail_bytes == sizeof(corrupt_record));
    assert(file_size(path) == repaired_size);
    lh_watch_close(watch);
    remove_log_path(directory, path);
}

static void test_compaction_preserves_active_state(void)
{
    char directory[TEST_PATH_BYTES];
    char path[TEST_PATH_BYTES];
    lh_watch *watch;
    uint64_t first_id;
    uint64_t second_id;
    lh_watch_fetch_result fetch;
    lh_watch_change change;
    lh_watch_subscription view;
    off_t before;
    off_t after;

    make_log_path(directory, path);
    watch = open_watch(path);
    assert(lh_watch_add(watch, "alice", "http://example.test/old",
                        LH_WATCH_DAILY, 1, &first_id) == LH_WATCH_OK);
    assert(lh_watch_add(watch, "alice", "http://example.test/keep",
                        LH_WATCH_DAILY, 1, &second_id) == LH_WATCH_OK);
    fetch = content_result("first\nsecond", "date", "title", 123U);
    assert(lh_watch_record_fetch(watch, "alice", second_id, 2,
                                 &fetch, &change) == LH_WATCH_OK);
    assert(lh_watch_remove(watch, "alice", first_id) == LH_WATCH_OK);
    before = file_size(path);
    assert(lh_watch_compact(watch) == LH_WATCH_OK);
    after = file_size(path);
    assert(after < before);
    lh_watch_close(watch);

    watch = open_watch(path);
    assert(lh_watch_list(watch, "alice", &view, 1U) == 1U);
    assert(view.id == second_id);
    assert(view.last_checked == 2);
    assert(view.last_body_hash == 123U);
    lh_watch_close(watch);
    remove_log_path(directory, path);
}

int main(void)
{
    test_persistence_schedule_and_metadata_only_update();
    test_change_classification_and_bounded_summary();
    test_user_isolation_remove_and_failed_fetch();
    test_truncated_tail_recovery_and_continued_writes();
    test_compaction_preserves_active_state();
    puts("test_watch: ok");
    return 0;
}
