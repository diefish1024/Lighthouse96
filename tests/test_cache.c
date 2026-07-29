#define _POSIX_C_SOURCE 200809L

#include "lh_cache.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define TEST_PATH_BYTES 1400U
#define TEST_TEMP_PREFIX "/tmp/lh-cache-test-"

static const lh_cache_namespace public_namespace = {
    LH_CACHE_SCOPE_PUBLIC, NULL
};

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
    count = snprintf(root, TEST_PATH_BYTES, "%s/nested/cache", base);
    assert(count > 0);
    assert((size_t)count < TEST_PATH_BYTES);
}

static lh_cache *open_cache(const char *root, size_t max_body)
{
    lh_cache_options options;
    lh_cache *cache = NULL;

    options.root = root;
    options.max_body_bytes = max_body;
    assert(lh_cache_open(&cache, &options) == 0);
    assert(cache != NULL);
    return cache;
}

static lh_cache_response response_for(const char *body,
                                      int64_t stored_at,
                                      int64_t expires_at)
{
    lh_cache_response response;

    response.status_code = 200;
    response.content_type = "text/plain; charset=us-ascii";
    response.body = (const unsigned char *)body;
    response.body_size = strlen(body);
    response.stored_at = stored_at;
    response.expires_at = expires_at;
    return response;
}

static void metadata_path(char output[TEST_PATH_BYTES],
                          const char *root,
                          const lh_cache_namespace *name_space,
                          const char *url)
{
    uint64_t hash = lh_cache_key_hash(name_space, url);
    int count = snprintf(output, TEST_PATH_BYTES,
                         "%s/metadata/%02x/%016" PRIx64 ".lhm",
                         root, (unsigned int)(hash >> 56), hash);

    assert(hash != 0U);
    assert(count > 0);
    assert((size_t)count < TEST_PATH_BYTES);
}

static void object_path(char output[TEST_PATH_BYTES],
                        const char *root,
                        const void *body,
                        size_t body_size)
{
    uint64_t hash = lh_cache_content_hash(body, body_size);
    int count = snprintf(output, TEST_PATH_BYTES,
                         "%s/objects/%02x/%016" PRIx64 ".lho",
                         root, (unsigned int)(hash >> 56), hash);

    assert(count > 0);
    assert((size_t)count < TEST_PATH_BYTES);
}

static void assert_entry_body(const lh_cache_entry *entry,
                              const char *expected)
{
    assert(entry->body_size == strlen(expected));
    assert(memcmp(entry->body, expected, entry->body_size) == 0);
}

static void test_public_compatibility_expiry_and_persistence(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    const char *url = "http://example.test/course/news.html";
    lh_cache_response response = response_for("alpha", 100, 200);
    lh_cache_stats stats;
    lh_cache_entry entry;
    lh_cache *cache;

    make_temp_root(base, root);
    cache = open_cache(root, 1024U);
    assert(lh_cache_lookup(cache, url, 150, &entry) == LH_CACHE_MISS);
    assert(lh_cache_store(cache, url, &response) == LH_CACHE_STORE_OK);
    assert(lh_cache_lookup(cache, url, 199, &entry) == LH_CACHE_HIT);
    assert(strcmp(entry.url, url) == 0);
    assert(strcmp(entry.content_type, response.content_type) == 0);
    assert(entry.scope == LH_CACHE_SCOPE_PUBLIC);
    assert(entry.identity == NULL);
    assert(entry.etag == NULL);
    assert_entry_body(&entry, "alpha");
    assert(entry.content_hash == lh_cache_content_hash("alpha", 5U));
    lh_cache_entry_free(&entry);

    assert(lh_cache_lookup(cache, url, 200, &entry) == LH_CACHE_STALE);
    assert_entry_body(&entry, "alpha");
    lh_cache_entry_free(&entry);
    lh_cache_get_stats(cache, &stats);
    assert(stats.stores == 1U);
    assert(stats.hits == 1U);
    assert(stats.misses == 2U);
    assert(stats.stales == 1U);
    assert(stats.bytes_written == 5U);
    assert(stats.bytes_served == 10U);
    assert(stats.url_entries == 1U);
    assert(stats.body_objects == 1U);
    assert(stats.disk_usage_bytes ==
           stats.metadata_bytes + stats.object_bytes +
           stats.journal_bytes);
    lh_cache_close(cache);

    cache = open_cache(root, 1024U);
    assert(lh_cache_lookup(cache, url, 150, &entry) == LH_CACHE_HIT);
    assert_entry_body(&entry, "alpha");
    lh_cache_entry_free(&entry);
    lh_cache_close(cache);
    remove_test_tree(base);
}

static void test_true_cross_url_and_cross_scope_dedup(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    const char *first_url = "http://dedup.test/one";
    const char *second_url = "http://dedup.test/two";
    lh_cache_namespace group = {LH_CACHE_SCOPE_GROUP, "physics"};
    lh_cache_response response = response_for("shared-body", 10, 0);
    lh_cache_stats stats;
    lh_cache_entry entry;
    lh_cache *cache;

    make_temp_root(base, root);
    cache = open_cache(root, 1024U);
    assert(lh_cache_store(cache, first_url, &response) == LH_CACHE_STORE_OK);
    assert(lh_cache_store_scoped(cache, &group, second_url,
                                 &response, NULL) == LH_CACHE_STORE_OK);
    lh_cache_get_stats(cache, &stats);
    assert(stats.url_entries == 2U);
    assert(stats.body_objects == 1U);
    assert(stats.unique_body_bytes == strlen("shared-body"));
    assert(stats.dedup_hits == 1U);
    assert(stats.deduplicated_bytes == strlen("shared-body"));

    assert(lh_cache_remove(cache, first_url) == 1);
    lh_cache_get_stats(cache, &stats);
    assert(stats.url_entries == 1U);
    assert(stats.body_objects == 1U);
    assert(lh_cache_lookup_scoped(cache, &group, second_url,
                                  20, &entry) == LH_CACHE_HIT);
    assert_entry_body(&entry, "shared-body");
    lh_cache_entry_free(&entry);

    assert(lh_cache_remove_scoped(cache, &group, second_url) == 1);
    lh_cache_get_stats(cache, &stats);
    assert(stats.url_entries == 0U);
    assert(stats.body_objects == 0U);
    lh_cache_close(cache);
    remove_test_tree(base);
}

static void store_and_expect(lh_cache *cache,
                             const lh_cache_namespace *name_space,
                             const char *url,
                             const char *body)
{
    lh_cache_response response = response_for(body, 100, 0);
    lh_cache_entry entry;

    assert(lh_cache_store_scoped(cache, name_space, url,
                                 &response, NULL) == LH_CACHE_STORE_OK);
    assert(lh_cache_lookup_scoped(cache, name_space, url,
                                  110, &entry) == LH_CACHE_HIT);
    assert_entry_body(&entry, body);
    assert(entry.scope == name_space->scope);
    if (name_space->identity == NULL) {
        assert(entry.identity == NULL);
    } else {
        assert(strcmp(entry.identity, name_space->identity) == 0);
    }
    lh_cache_entry_free(&entry);
}

static void test_scopes_never_fall_through(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    const char *url = "http://scope.test/document";
    lh_cache_namespace group_a = {LH_CACHE_SCOPE_GROUP, "team-a"};
    lh_cache_namespace group_b = {LH_CACHE_SCOPE_GROUP, "team-b"};
    lh_cache_namespace group_missing = {LH_CACHE_SCOPE_GROUP, "team-c"};
    lh_cache_namespace private_alice = {LH_CACHE_SCOPE_PRIVATE, "alice"};
    lh_cache_namespace private_bob = {LH_CACHE_SCOPE_PRIVATE, "bob"};
    lh_cache_namespace admin = {LH_CACHE_SCOPE_ADMIN, "root"};
    lh_cache_namespace invalid_public = {LH_CACHE_SCOPE_PUBLIC, "alice"};
    lh_cache_namespace invalid_private = {LH_CACHE_SCOPE_PRIVATE, NULL};
    lh_cache_response response = response_for("bad", 1, 0);
    lh_cache_entry entry;
    lh_cache *cache;

    make_temp_root(base, root);
    cache = open_cache(root, 1024U);
    store_and_expect(cache, &public_namespace, url, "public");
    store_and_expect(cache, &group_a, url, "group-a");
    store_and_expect(cache, &group_b, url, "group-b");
    store_and_expect(cache, &private_alice, url, "alice");
    store_and_expect(cache, &admin, url, "admin");

    assert(lh_cache_lookup_scoped(cache, &group_missing, url,
                                  110, &entry) == LH_CACHE_MISS);
    assert(lh_cache_lookup_scoped(cache, &private_bob, url,
                                  110, &entry) == LH_CACHE_MISS);
    assert(lh_cache_store_scoped(cache, &invalid_public, url,
                                 &response, NULL) == LH_CACHE_STORE_ERROR);
    assert(lh_cache_store_scoped(cache, &invalid_private, url,
                                 &response, NULL) == LH_CACHE_STORE_ERROR);
    lh_cache_close(cache);
    remove_test_tree(base);
}

static void test_validators_pin_and_restart(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    const char *url = "http://validators.test/item";
    lh_cache_namespace private_name = {LH_CACHE_SCOPE_PRIVATE, "lin"};
    lh_cache_validators validators = {
        "\"686897696a7c876b7e\"",
        "Wed, 21 Oct 2015 07:28:00 GMT"
    };
    lh_cache_response response = response_for("versioned", 1000, 2000);
    lh_cache_stats stats;
    lh_cache_entry entry;
    lh_cache *cache;

    make_temp_root(base, root);
    cache = open_cache(root, 1024U);
    assert(lh_cache_store_scoped(cache, &private_name, url,
                                 &response, &validators) ==
           LH_CACHE_STORE_OK);
    assert(lh_cache_pin_scoped(cache, &private_name, url) == 1);
    lh_cache_close(cache);

    cache = open_cache(root, 1024U);
    assert(lh_cache_lookup_scoped(cache, &private_name, url,
                                  1500, &entry) == LH_CACHE_HIT);
    assert(strcmp(entry.etag, validators.etag) == 0);
    assert(strcmp(entry.last_modified, validators.last_modified) == 0);
    assert(entry.pinned == 1);
    assert(entry.scope == LH_CACHE_SCOPE_PRIVATE);
    assert(strcmp(entry.identity, "lin") == 0);
    lh_cache_entry_free(&entry);
    lh_cache_get_stats(cache, &stats);
    assert(stats.pinned_entries == 1U);
    assert(lh_cache_unpin_scoped(cache, &private_name, url) == 1);
    assert(lh_cache_unpin_scoped(cache, &private_name,
                                 "http://missing.test/") == 0);
    lh_cache_close(cache);
    remove_test_tree(base);
}

static void test_capacity_lru_and_pins(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    const char *pinned_url = "http://prune.test/pinned";
    const char *recent_url = "http://prune.test/recent";
    const char *old_url = "http://prune.test/old";
    lh_cache_response pinned_response = response_for("pin-body", 1, 0);
    lh_cache_response recent_response = response_for("recent-body", 2, 0);
    lh_cache_response old_response = response_for("old-body", 3, 0);
    lh_cache_prune_result prune_result;
    lh_cache_stats before;
    lh_cache_stats after;
    lh_cache_entry entry;
    lh_cache *cache;

    make_temp_root(base, root);
    cache = open_cache(root, 1024U);
    assert(lh_cache_store(cache, pinned_url,
                          &pinned_response) == LH_CACHE_STORE_OK);
    assert(lh_cache_pin(cache, pinned_url) == 1);
    assert(lh_cache_store(cache, recent_url,
                          &recent_response) == LH_CACHE_STORE_OK);
    assert(lh_cache_lookup(cache, recent_url, 100, &entry) == LH_CACHE_HIT);
    lh_cache_entry_free(&entry);
    assert(lh_cache_store(cache, old_url,
                          &old_response) == LH_CACHE_STORE_OK);
    assert(lh_cache_compact_journal(cache) == 0);
    lh_cache_get_stats(cache, &before);
    assert(before.url_entries == 3U);
    assert(lh_cache_set_capacity(cache, before.disk_usage_bytes - 1U) == 0);
    lh_cache_get_stats(cache, &after);
    assert(after.url_entries == 2U);
    assert(lh_cache_lookup(cache, old_url, 101, &entry) == LH_CACHE_MISS);
    assert(lh_cache_lookup(cache, recent_url, 101, &entry) == LH_CACHE_HIT);
    lh_cache_entry_free(&entry);
    assert(lh_cache_lookup(cache, pinned_url, 101, &entry) == LH_CACHE_HIT);
    assert(entry.pinned == 1);
    lh_cache_entry_free(&entry);

    assert(lh_cache_set_capacity(cache, 0U) == 0);
    assert(lh_cache_prune(cache, 0U, &prune_result) == 0);
    assert(prune_result.entries_removed == 1U);
    assert(prune_result.pinned_skipped == 1U);
    assert(prune_result.target_met == 0);
    lh_cache_get_stats(cache, &after);
    assert(after.url_entries == 1U);
    assert(after.pinned_entries == 1U);

    assert(lh_cache_unpin(cache, pinned_url) == 1);
    assert(lh_cache_prune(cache, 0U, &prune_result) == 0);
    assert(prune_result.target_met == 1);
    assert(prune_result.after_bytes == 0U);
    lh_cache_get_stats(cache, &after);
    assert(after.url_entries == 0U);
    assert(after.body_objects == 0U);
    lh_cache_close(cache);
    remove_test_tree(base);
}

static void test_truncated_journal_and_temp_recovery(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    char journal[TEST_PATH_BYTES];
    char temporary[TEST_PATH_BYTES];
    const char *first_url = "http://journal.test/one";
    const char *second_url = "http://journal.test/two";
    lh_cache_response first = response_for("one", 10, 0);
    lh_cache_response second = response_for("two", 20, 0);
    lh_cache_stats stats;
    lh_cache_entry entry;
    lh_cache *cache;
    struct stat before_status;
    struct stat after_status;
    int descriptor;
    int count;

    make_temp_root(base, root);
    cache = open_cache(root, 1024U);
    assert(lh_cache_store(cache, first_url, &first) == LH_CACHE_STORE_OK);
    assert(lh_cache_store(cache, second_url, &second) == LH_CACHE_STORE_OK);
    assert(lh_cache_compact_journal(cache) == 0);
    count = snprintf(journal, sizeof(journal), "%s/url.journal", root);
    assert(count > 0 && (size_t)count < sizeof(journal));
    assert(stat(journal, &before_status) == 0);
    lh_cache_close(cache);

    descriptor = open(journal, O_WRONLY | O_APPEND);
    assert(descriptor >= 0);
    assert(write(descriptor, "partial", 7U) == 7);
    assert(close(descriptor) == 0);
    count = snprintf(temporary, sizeof(temporary), "%s/.tmp-crash", root);
    assert(count > 0 && (size_t)count < sizeof(temporary));
    descriptor = open(temporary, O_WRONLY | O_CREAT | O_EXCL, 0600);
    assert(descriptor >= 0);
    assert(write(descriptor, "orphan", 6U) == 6);
    assert(close(descriptor) == 0);

    cache = open_cache(root, 1024U);
    assert(stat(journal, &after_status) == 0);
    assert(after_status.st_size == before_status.st_size);
    assert(access(temporary, F_OK) == -1);
    assert(errno == ENOENT);
    lh_cache_get_stats(cache, &stats);
    assert(stats.recovery_repairs >= 2U);
    assert(lh_cache_lookup(cache, first_url, 30, &entry) == LH_CACHE_HIT);
    assert_entry_body(&entry, "one");
    lh_cache_entry_free(&entry);
    assert(lh_cache_lookup(cache, second_url, 30, &entry) == LH_CACHE_HIT);
    assert_entry_body(&entry, "two");
    lh_cache_entry_free(&entry);

    assert(lh_cache_remove(cache, first_url) == 1);
    lh_cache_close(cache);
    cache = open_cache(root, 1024U);
    assert(lh_cache_lookup(cache, first_url, 30, &entry) == LH_CACHE_MISS);
    assert(lh_cache_lookup(cache, second_url, 30, &entry) == LH_CACHE_HIT);
    lh_cache_entry_free(&entry);
    lh_cache_close(cache);
    remove_test_tree(base);
}

static void test_body_first_crash_orphan_cleanup(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    char metadata[TEST_PATH_BYTES];
    char object[TEST_PATH_BYTES];
    char journal[TEST_PATH_BYTES];
    const char *url = "http://recovery.test/body-first";
    const char *body = "unreferenced-body";
    lh_cache_response response = response_for(body, 10, 0);
    lh_cache_stats stats;
    lh_cache *cache;
    int count;

    make_temp_root(base, root);
    cache = open_cache(root, 1024U);
    assert(lh_cache_store(cache, url, &response) == LH_CACHE_STORE_OK);
    metadata_path(metadata, root, &public_namespace, url);
    object_path(object, root, body, strlen(body));
    count = snprintf(journal, sizeof(journal), "%s/url.journal", root);
    assert(count > 0 && (size_t)count < sizeof(journal));
    /*
     * Simulate a crash after the content-addressed body was committed but
     * before its WAL record/metadata became durable.
     */
    assert(unlink(metadata) == 0);
    assert(truncate(journal, 0) == 0);
    lh_cache_close(cache);

    cache = open_cache(root, 1024U);
    assert(access(object, F_OK) == -1);
    assert(errno == ENOENT);
    lh_cache_get_stats(cache, &stats);
    assert(stats.url_entries == 0U);
    assert(stats.body_objects == 0U);
    assert(stats.recovery_repairs >= 1U);
    lh_cache_close(cache);
    remove_test_tree(base);
}

static void test_corruption_and_key_collision_are_safe(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    char first_path[TEST_PATH_BYTES];
    char second_path[TEST_PATH_BYTES];
    char second_shard[TEST_PATH_BYTES];
    char body_path[TEST_PATH_BYTES];
    const char *first_url = "http://collision.test/a";
    const char *second_url = "http://collision.test/b";
    const char *corrupt_url = "http://corrupt.test/body";
    lh_cache_response collision_response = response_for("one", 100, 0);
    lh_cache_response corrupt_response = response_for("verify-me", 100, 0);
    lh_cache_stats stats;
    lh_cache_entry entry;
    lh_cache *cache;
    char *slash;
    int descriptor;

    make_temp_root(base, root);
    cache = open_cache(root, 1024U);
    assert(lh_cache_store(cache, first_url,
                          &collision_response) == LH_CACHE_STORE_OK);
    metadata_path(first_path, root, &public_namespace, first_url);
    metadata_path(second_path, root, &public_namespace, second_url);
    strcpy(second_shard, second_path);
    slash = strrchr(second_shard, '/');
    assert(slash != NULL);
    *slash = '\0';
    if (mkdir(second_shard, 0700) != 0) {
        assert(errno == EEXIST);
    }
    assert(rename(first_path, second_path) == 0);
    assert(lh_cache_store(cache, second_url, &collision_response) ==
           LH_CACHE_STORE_COLLISION);
    assert(lh_cache_lookup(cache, second_url, 110, &entry) == LH_CACHE_MISS);

    assert(lh_cache_store(cache, corrupt_url,
                          &corrupt_response) == LH_CACHE_STORE_OK);
    metadata_path(first_path, root, &public_namespace, corrupt_url);
    assert(truncate(first_path, 20) == 0);
    assert(lh_cache_lookup(cache, corrupt_url, 110, &entry) == LH_CACHE_MISS);
    assert(lh_cache_store(cache, corrupt_url,
                          &corrupt_response) == LH_CACHE_STORE_OK);
    object_path(body_path, root, "verify-me", strlen("verify-me"));
    descriptor = open(body_path, O_RDWR);
    assert(descriptor >= 0);
    assert(lseek(descriptor, -1, SEEK_END) >= 0);
    assert(write(descriptor, "X", 1U) == 1);
    assert(close(descriptor) == 0);
    assert(lh_cache_lookup(cache, corrupt_url, 110, &entry) == LH_CACHE_MISS);
    lh_cache_close(cache);

    cache = open_cache(root, 1024U);
    assert(lh_cache_lookup(cache, corrupt_url, 110, &entry) == LH_CACHE_MISS);
    lh_cache_get_stats(cache, &stats);
    assert(stats.recovery_repairs >= 2U);
    lh_cache_close(cache);
    remove_test_tree(base);
}

static void test_bounds_and_arguments(void)
{
    char base[TEST_PATH_BYTES];
    char root[TEST_PATH_BYTES];
    char long_root[LH_CACHE_MAX_ROOT_BYTES + 2U];
    char long_url[LH_CACHE_MAX_URL_BYTES + 2U];
    char long_identity[LH_CACHE_MAX_IDENTITY_BYTES + 2U];
    lh_cache_options options;
    lh_cache_response response;
    lh_cache_namespace private_name;
    lh_cache_entry entry;
    lh_cache *cache = NULL;
    unsigned char body[5] = {0U, 1U, 2U, 3U, 4U};

    make_temp_root(base, root);
    options.root = root;
    options.max_body_bytes = LH_CACHE_ABSOLUTE_MAX_BODY_BYTES + 1U;
    assert(lh_cache_open(&cache, &options) == -1);
    options.root = "/";
    options.max_body_bytes = 1U;
    assert(lh_cache_open(&cache, &options) == -1);
    memset(long_root, 'r', sizeof(long_root) - 1U);
    long_root[sizeof(long_root) - 1U] = '\0';
    options.root = long_root;
    assert(lh_cache_open(&cache, &options) == -1);

    cache = open_cache(root, 4U);
    memset(long_url, 'u', sizeof(long_url) - 1U);
    long_url[sizeof(long_url) - 1U] = '\0';
    assert(lh_cache_lookup(cache, long_url, 0, &entry) == LH_CACHE_MISS);
    response.status_code = 200;
    response.content_type = "application/octet-stream";
    response.body = body;
    response.body_size = sizeof(body);
    response.stored_at = 1;
    response.expires_at = 0;
    assert(lh_cache_store(cache, "http://bounds.test/large", &response) ==
           LH_CACHE_STORE_TOO_LARGE);

    memset(long_identity, 'i', sizeof(long_identity) - 1U);
    long_identity[sizeof(long_identity) - 1U] = '\0';
    private_name.scope = LH_CACHE_SCOPE_PRIVATE;
    private_name.identity = long_identity;
    response.body = NULL;
    response.body_size = 0U;
    assert(lh_cache_store_scoped(cache, &private_name,
                                 "http://bounds.test/private",
                                 &response, NULL) ==
           LH_CACHE_STORE_ERROR);
    assert(lh_cache_store(cache, "http://bounds.test/empty", &response) ==
           LH_CACHE_STORE_OK);
    assert(lh_cache_lookup(cache, "http://bounds.test/empty",
                           10, &entry) == LH_CACHE_HIT);
    assert(entry.body == NULL);
    assert(entry.body_size == 0U);
    lh_cache_entry_free(&entry);
    lh_cache_close(cache);
    remove_test_tree(base);
}

int main(void)
{
    test_public_compatibility_expiry_and_persistence();
    test_true_cross_url_and_cross_scope_dedup();
    test_scopes_never_fall_through();
    test_validators_pin_and_restart();
    test_capacity_lru_and_pins();
    test_truncated_journal_and_temp_recovery();
    test_body_first_crash_orphan_cleanup();
    test_corruption_and_key_collision_are_safe();
    test_bounds_and_arguments();
    puts("test_cache: ok");
    return 0;
}
