#ifndef LH_AUTH_H
#define LH_AUTH_H

#include <stddef.h>
#include <stdint.h>

#define LH_AUTH_MAX_USERNAME_BYTES 31u
#define LH_AUTH_MAX_PASSWORD_BYTES 128u
#define LH_AUTH_DEFAULT_MAX_USERS 1024u
#define LH_AUTH_PBKDF2_ITERATIONS 4096u

typedef struct lh_auth lh_auth;

typedef enum {
    LH_AUTH_OK = 0,
    LH_AUTH_INVALID = -1,
    LH_AUTH_IO_ERROR = -2,
    LH_AUTH_NO_MEMORY = -3,
    LH_AUTH_EXISTS = -4,
    LH_AUTH_NOT_FOUND = -5,
    LH_AUTH_DENIED = -6,
    LH_AUTH_LIMIT = -7
} lh_auth_result;

typedef struct {
    const char *path;
    size_t max_users;
} lh_auth_options;

typedef struct {
    uint64_t id;
    const char *username;
    uint64_t group_mask;
    int administrator;
    int disabled;
} lh_auth_user;

/* Opens an append-only user database and recovers a partial final record. */
lh_auth_result lh_auth_open(lh_auth **out, const lh_auth_options *options);
void lh_auth_close(lh_auth *auth);

lh_auth_result lh_auth_add_user(lh_auth *auth, const char *username,
                                const char *password, uint64_t group_mask,
                                int administrator, uint64_t *id_out);
lh_auth_result lh_auth_set_password(lh_auth *auth, const char *username,
                                    const char *password);
lh_auth_result lh_auth_set_disabled(lh_auth *auth, const char *username,
                                    int disabled);

/*
 * Password comparison is constant-time. A disabled user returns DENIED.
 * The returned view is borrowed until the next mutation or close.
 */
lh_auth_result lh_auth_verify(const lh_auth *auth, const char *username,
                              const char *password, lh_auth_user *out);
size_t lh_auth_list(const lh_auth *auth, lh_auth_user *out, size_t capacity);

/*
 * Decode an RFC 7617-shaped "Basic base64(username:password)" header into
 * caller buffers. Only printable usernames/passwords within the product
 * limits are accepted. This function does not authenticate.
 */
lh_auth_result lh_auth_decode_basic(const char *header, char *username,
                                    size_t username_capacity, char *password,
                                    size_t password_capacity);

const char *lh_auth_strerror(lh_auth_result result);

#endif

