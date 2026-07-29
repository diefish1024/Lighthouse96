#define _POSIX_C_SOURCE 200809L

#include "lh_pack.h"

#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void remove_tree(const char *path)
{
    DIR *directory = opendir(path);

    if (directory == NULL) {
        assert(unlink(path) == 0);
        return;
    }
    for (;;) {
        struct dirent *item = readdir(directory);
        char child[512];

        if (item == NULL) {
            break;
        }
        if (strcmp(item->d_name, ".") == 0 ||
            strcmp(item->d_name, "..") == 0) {
            continue;
        }
        assert(snprintf(child, sizeof(child), "%s/%s", path,
                        item->d_name) > 0);
        remove_tree(child);
    }
    assert(closedir(directory) == 0);
    assert(rmdir(path) == 0);
}

static void test_incremental_pack_and_volumes(void)
{
    char root[] = "/tmp/lh-pack-test-XXXXXX";
    char index_path[512];
    char index[4096];
    const unsigned char first[] = "<p>alpha</p>";
    const unsigned char second[] = "bravo";
    lh_pack_document documents[2];
    lh_pack_options options;
    lh_pack_stats stats;
    FILE *file;
    size_t size;

    assert(mkdtemp(root) != NULL);
    options.root = root;
    options.user_id = "alice";
    options.volume_bytes = sizeof(first) - 1u;
    documents[0].source_url = "http://example.test/a";
    documents[0].title = "A <course>";
    documents[0].content_type = "text/html";
    documents[0].data = first;
    documents[0].size = sizeof(first) - 1u;
    documents[0].fetched_at = 100;
    documents[1].source_url = "http://example.test/b";
    documents[1].title = "B & notes";
    documents[1].content_type = "text/plain";
    documents[1].data = second;
    documents[1].size = sizeof(second) - 1u;
    documents[1].fetched_at = 101;

    assert(lh_pack_build(&options, documents, 2u, &stats) == LH_PACK_OK);
    assert(stats.documents == 2u && stats.volumes == 2u);
    assert(stats.new_objects == 2u && stats.reused_objects == 0u);
    assert(lh_pack_build(&options, documents, 2u, &stats) == LH_PACK_OK);
    assert(stats.new_objects == 0u && stats.reused_objects == 2u);
    assert(snprintf(index_path, sizeof(index_path), "%s/alice/index.html",
                    root) > 0);
    file = fopen(index_path, "rb");
    assert(file != NULL);
    size = fread(index, 1u, sizeof(index) - 1u, file);
    assert(fclose(file) == 0);
    index[size] = '\0';
    assert(strstr(index, "A &lt;course&gt;") != NULL);
    assert(strstr(index, "B &amp; notes") != NULL);
    assert(strstr(index, "volume-001/") != NULL);
    assert(strstr(index, "volume-002/") != NULL);

    remove_tree(root);
}

static void test_rejects_unsafe_user_and_oversize(void)
{
    char root[] = "/tmp/lh-pack-test-XXXXXX";
    const unsigned char data[] = "12345";
    lh_pack_document document = {
        "http://example.test/", "title", "text/plain", data,
        sizeof(data) - 1u, 1
    };
    lh_pack_options options;

    assert(mkdtemp(root) != NULL);
    options.root = root;
    options.user_id = "../escape";
    options.volume_bytes = 10u;
    assert(lh_pack_build(&options, &document, 1u, NULL) == LH_PACK_INVALID);
    options.user_id = "alice";
    options.volume_bytes = 4u;
    assert(lh_pack_build(&options, &document, 1u, NULL) ==
           LH_PACK_TOO_LARGE);
    remove_tree(root);
}

int main(void)
{
    test_incremental_pack_and_volumes();
    test_rejects_unsafe_user_and_oversize();
    puts("test_pack: ok");
    return 0;
}
