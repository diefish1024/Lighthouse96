#define _POSIX_C_SOURCE 200809L

#include "lh_auth.h"

#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void test_authentication_persistence_and_recovery(void)
{
    char directory[] = "/tmp/lh-auth-test-XXXXXX";
    char path[256];
    lh_auth_options options;
    lh_auth_user user;
    lh_auth *auth = NULL;
    uint64_t id;
    int fd;

    assert(mkdtemp(directory) != NULL);
    assert(snprintf(path, sizeof(path), "%s/users.db", directory) > 0);
    options.path = path;
    options.max_users = 4u;
    assert(lh_auth_open(&auth, &options) == LH_AUTH_OK);
    assert(lh_auth_add_user(auth, "Alice", "signal-lamp", 5u, 1, &id) ==
           LH_AUTH_OK);
    assert(id == 1u);
    assert(lh_auth_add_user(auth, "alice", "other", 0u, 0, NULL) ==
           LH_AUTH_EXISTS);
    assert(lh_auth_verify(auth, "ALICE", "wrong", &user) ==
           LH_AUTH_DENIED);
    assert(lh_auth_verify(auth, "alice", "signal-lamp", &user) ==
           LH_AUTH_OK);
    assert(user.id == 1u && user.group_mask == 5u && user.administrator);
    assert(lh_auth_set_password(auth, "alice", "new-password") ==
           LH_AUTH_OK);
    assert(lh_auth_verify(auth, "alice", "signal-lamp", NULL) ==
           LH_AUTH_DENIED);
    assert(lh_auth_verify(auth, "alice", "new-password", NULL) == LH_AUTH_OK);
    lh_auth_close(auth);

    /* A partial tail is discarded without losing the last complete update. */
    fd = open(path, O_WRONLY | O_APPEND);
    assert(fd >= 0);
    assert(write(fd, "partial", 7u) == 7);
    assert(close(fd) == 0);
    assert(lh_auth_open(&auth, &options) == LH_AUTH_OK);
    assert(lh_auth_verify(auth, "alice", "new-password", &user) == LH_AUTH_OK);
    assert(lh_auth_set_disabled(auth, "alice", 1) == LH_AUTH_OK);
    assert(lh_auth_verify(auth, "alice", "new-password", NULL) ==
           LH_AUTH_DENIED);
    assert(lh_auth_set_disabled(auth, "alice", 0) == LH_AUTH_OK);
    assert(lh_auth_verify(auth, "alice", "new-password", NULL) == LH_AUTH_OK);
    lh_auth_close(auth);

    assert(unlink(path) == 0);
    assert(rmdir(directory) == 0);
}

static void test_basic_decode(void)
{
    char username[32];
    char password[129];

    assert(lh_auth_decode_basic("Basic QWxpY2U6c2lnbmFsLWxhbXA=",
                                username, sizeof(username), password,
                                sizeof(password)) == LH_AUTH_OK);
    assert(strcmp(username, "Alice") == 0);
    assert(strcmp(password, "signal-lamp") == 0);
    assert(lh_auth_decode_basic("Bearer token", username, sizeof(username),
                                password, sizeof(password)) ==
           LH_AUTH_INVALID);
    assert(lh_auth_decode_basic("Basic bm9jb2xvbg==", username,
                                sizeof(username), password,
                                sizeof(password)) == LH_AUTH_INVALID);
}

int main(void)
{
    test_authentication_persistence_and_recovery();
    test_basic_decode();
    puts("test_auth: ok");
    return 0;
}
