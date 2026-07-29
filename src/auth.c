#include "lh_auth.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define LH_AUTH_RECORD_BYTES 144u
#define LH_AUTH_MAGIC "LHAUTH1"
#define LH_AUTH_VERSION 1u
#define LH_AUTH_SALT_BYTES 16u
#define LH_AUTH_HASH_BYTES 32u
#define LH_AUTH_FLAG_ADMIN 1u
#define LH_AUTH_FLAG_DISABLED 2u

typedef struct {
    uint64_t id;
    char username[LH_AUTH_MAX_USERNAME_BYTES + 1u];
    uint64_t group_mask;
    uint32_t iterations;
    uint32_t flags;
    unsigned char salt[LH_AUTH_SALT_BYTES];
    unsigned char password_hash[LH_AUTH_HASH_BYTES];
} auth_user_record;

struct lh_auth {
    char *path;
    int fd;
    auth_user_record *users;
    size_t user_count;
    size_t user_capacity;
    size_t max_users;
    uint64_t next_id;
};

typedef struct {
    uint32_t state[8];
    uint64_t bit_count;
    unsigned char block[64];
    size_t block_size;
} sha256_context;

static uint32_t rotate_right(uint32_t value, unsigned int count)
{
    return (value >> count) | (value << (32u - count));
}

static uint32_t read_u32(const unsigned char *input)
{
    return ((uint32_t)input[0] << 24) | ((uint32_t)input[1] << 16) |
           ((uint32_t)input[2] << 8) | (uint32_t)input[3];
}

static uint64_t read_u64(const unsigned char *input)
{
    return ((uint64_t)read_u32(input) << 32) |
           (uint64_t)read_u32(input + 4u);
}

static void write_u32(unsigned char *output, uint32_t value)
{
    output[0] = (unsigned char)(value >> 24);
    output[1] = (unsigned char)(value >> 16);
    output[2] = (unsigned char)(value >> 8);
    output[3] = (unsigned char)value;
}

static void write_u64(unsigned char *output, uint64_t value)
{
    write_u32(output, (uint32_t)(value >> 32));
    write_u32(output + 4u, (uint32_t)value);
}

static uint64_t checksum64(const unsigned char *data, size_t size)
{
    uint64_t value = UINT64_C(14695981039346656037);
    size_t index;

    for (index = 0u; index < size; ++index) {
        value ^= (uint64_t)data[index];
        value *= UINT64_C(1099511628211);
    }
    return value;
}

static void sha256_transform(sha256_context *context,
                             const unsigned char block[64])
{
    static const uint32_t constants[64] = {
        UINT32_C(0x428a2f98), UINT32_C(0x71374491),
        UINT32_C(0xb5c0fbcf), UINT32_C(0xe9b5dba5),
        UINT32_C(0x3956c25b), UINT32_C(0x59f111f1),
        UINT32_C(0x923f82a4), UINT32_C(0xab1c5ed5),
        UINT32_C(0xd807aa98), UINT32_C(0x12835b01),
        UINT32_C(0x243185be), UINT32_C(0x550c7dc3),
        UINT32_C(0x72be5d74), UINT32_C(0x80deb1fe),
        UINT32_C(0x9bdc06a7), UINT32_C(0xc19bf174),
        UINT32_C(0xe49b69c1), UINT32_C(0xefbe4786),
        UINT32_C(0x0fc19dc6), UINT32_C(0x240ca1cc),
        UINT32_C(0x2de92c6f), UINT32_C(0x4a7484aa),
        UINT32_C(0x5cb0a9dc), UINT32_C(0x76f988da),
        UINT32_C(0x983e5152), UINT32_C(0xa831c66d),
        UINT32_C(0xb00327c8), UINT32_C(0xbf597fc7),
        UINT32_C(0xc6e00bf3), UINT32_C(0xd5a79147),
        UINT32_C(0x06ca6351), UINT32_C(0x14292967),
        UINT32_C(0x27b70a85), UINT32_C(0x2e1b2138),
        UINT32_C(0x4d2c6dfc), UINT32_C(0x53380d13),
        UINT32_C(0x650a7354), UINT32_C(0x766a0abb),
        UINT32_C(0x81c2c92e), UINT32_C(0x92722c85),
        UINT32_C(0xa2bfe8a1), UINT32_C(0xa81a664b),
        UINT32_C(0xc24b8b70), UINT32_C(0xc76c51a3),
        UINT32_C(0xd192e819), UINT32_C(0xd6990624),
        UINT32_C(0xf40e3585), UINT32_C(0x106aa070),
        UINT32_C(0x19a4c116), UINT32_C(0x1e376c08),
        UINT32_C(0x2748774c), UINT32_C(0x34b0bcb5),
        UINT32_C(0x391c0cb3), UINT32_C(0x4ed8aa4a),
        UINT32_C(0x5b9cca4f), UINT32_C(0x682e6ff3),
        UINT32_C(0x748f82ee), UINT32_C(0x78a5636f),
        UINT32_C(0x84c87814), UINT32_C(0x8cc70208),
        UINT32_C(0x90befffa), UINT32_C(0xa4506ceb),
        UINT32_C(0xbef9a3f7), UINT32_C(0xc67178f2)
    };
    uint32_t words[64];
    uint32_t a;
    uint32_t b;
    uint32_t c;
    uint32_t d;
    uint32_t e;
    uint32_t f;
    uint32_t g;
    uint32_t h;
    size_t index;

    for (index = 0u; index < 16u; ++index) {
        words[index] = read_u32(block + (index * 4u));
    }
    for (index = 16u; index < 64u; ++index) {
        uint32_t x = words[index - 15u];
        uint32_t y = words[index - 2u];
        uint32_t small0 =
            rotate_right(x, 7u) ^ rotate_right(x, 18u) ^ (x >> 3u);
        uint32_t small1 =
            rotate_right(y, 17u) ^ rotate_right(y, 19u) ^ (y >> 10u);

        words[index] = words[index - 16u] + small0 +
                       words[index - 7u] + small1;
    }
    a = context->state[0];
    b = context->state[1];
    c = context->state[2];
    d = context->state[3];
    e = context->state[4];
    f = context->state[5];
    g = context->state[6];
    h = context->state[7];

    for (index = 0u; index < 64u; ++index) {
        uint32_t big1 =
            rotate_right(e, 6u) ^ rotate_right(e, 11u) ^
            rotate_right(e, 25u);
        uint32_t choose = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + big1 + choose + constants[index] + words[index];
        uint32_t big0 =
            rotate_right(a, 2u) ^ rotate_right(a, 13u) ^
            rotate_right(a, 22u);
        uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = big0 + majority;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }
    context->state[0] += a;
    context->state[1] += b;
    context->state[2] += c;
    context->state[3] += d;
    context->state[4] += e;
    context->state[5] += f;
    context->state[6] += g;
    context->state[7] += h;
}

static void sha256_init(sha256_context *context)
{
    static const uint32_t initial[8] = {
        UINT32_C(0x6a09e667), UINT32_C(0xbb67ae85),
        UINT32_C(0x3c6ef372), UINT32_C(0xa54ff53a),
        UINT32_C(0x510e527f), UINT32_C(0x9b05688c),
        UINT32_C(0x1f83d9ab), UINT32_C(0x5be0cd19)
    };

    (void)memset(context, 0, sizeof(*context));
    (void)memcpy(context->state, initial, sizeof(initial));
}

static void sha256_update(sha256_context *context, const void *input,
                          size_t size)
{
    const unsigned char *data = input;

    while (size > 0u) {
        size_t space = sizeof(context->block) - context->block_size;
        size_t copied = size < space ? size : space;

        (void)memcpy(context->block + context->block_size, data, copied);
        context->block_size += copied;
        context->bit_count += (uint64_t)copied * UINT64_C(8);
        data += copied;
        size -= copied;
        if (context->block_size == sizeof(context->block)) {
            sha256_transform(context, context->block);
            context->block_size = 0u;
        }
    }
}

static void sha256_finish(sha256_context *context,
                          unsigned char output[LH_AUTH_HASH_BYTES])
{
    size_t index;

    context->block[context->block_size++] = 0x80u;
    if (context->block_size > 56u) {
        while (context->block_size < 64u) {
            context->block[context->block_size++] = 0u;
        }
        sha256_transform(context, context->block);
        context->block_size = 0u;
    }
    while (context->block_size < 56u) {
        context->block[context->block_size++] = 0u;
    }
    write_u64(context->block + 56u, context->bit_count);
    sha256_transform(context, context->block);
    for (index = 0u; index < 8u; ++index) {
        write_u32(output + (index * 4u), context->state[index]);
    }
    (void)memset(context, 0, sizeof(*context));
}

static void hmac_sha256(const unsigned char *key, size_t key_size,
                        const unsigned char *data_a, size_t size_a,
                        const unsigned char *data_b, size_t size_b,
                        unsigned char output[LH_AUTH_HASH_BYTES])
{
    unsigned char normalized[64];
    unsigned char inner_hash[LH_AUTH_HASH_BYTES];
    unsigned char pad[64];
    sha256_context context;
    size_t index;

    (void)memset(normalized, 0, sizeof(normalized));
    if (key_size > sizeof(normalized)) {
        sha256_init(&context);
        sha256_update(&context, key, key_size);
        sha256_finish(&context, normalized);
    } else {
        (void)memcpy(normalized, key, key_size);
    }
    for (index = 0u; index < sizeof(pad); ++index) {
        pad[index] = normalized[index] ^ 0x36u;
    }
    sha256_init(&context);
    sha256_update(&context, pad, sizeof(pad));
    sha256_update(&context, data_a, size_a);
    sha256_update(&context, data_b, size_b);
    sha256_finish(&context, inner_hash);
    for (index = 0u; index < sizeof(pad); ++index) {
        pad[index] = normalized[index] ^ 0x5cu;
    }
    sha256_init(&context);
    sha256_update(&context, pad, sizeof(pad));
    sha256_update(&context, inner_hash, sizeof(inner_hash));
    sha256_finish(&context, output);
    (void)memset(normalized, 0, sizeof(normalized));
    (void)memset(inner_hash, 0, sizeof(inner_hash));
    (void)memset(pad, 0, sizeof(pad));
}

static void derive_password(const char *password,
                            const unsigned char salt[LH_AUTH_SALT_BYTES],
                            uint32_t iterations,
                            unsigned char output[LH_AUTH_HASH_BYTES])
{
    unsigned char block_number[4] = {0u, 0u, 0u, 1u};
    unsigned char value[LH_AUTH_HASH_BYTES];
    unsigned char accumulated[LH_AUTH_HASH_BYTES];
    const unsigned char *key = (const unsigned char *)password;
    size_t key_size = strlen(password);
    uint32_t round;
    size_t index;

    hmac_sha256(key, key_size, salt, LH_AUTH_SALT_BYTES, block_number,
                sizeof(block_number), value);
    (void)memcpy(accumulated, value, sizeof(accumulated));
    for (round = 1u; round < iterations; ++round) {
        hmac_sha256(key, key_size, value, sizeof(value), NULL, 0u, value);
        for (index = 0u; index < sizeof(accumulated); ++index) {
            accumulated[index] ^= value[index];
        }
    }
    (void)memcpy(output, accumulated, sizeof(accumulated));
    (void)memset(value, 0, sizeof(value));
    (void)memset(accumulated, 0, sizeof(accumulated));
}

static int valid_username(const char *username, size_t *size_out)
{
    size_t size;
    size_t index;

    if (username == NULL) {
        return 0;
    }
    size = strlen(username);
    if (size == 0u || size > LH_AUTH_MAX_USERNAME_BYTES) {
        return 0;
    }
    for (index = 0u; index < size; ++index) {
        unsigned char value = (unsigned char)username[index];

        if (!((value >= (unsigned char)'a' &&
               value <= (unsigned char)'z') ||
              (value >= (unsigned char)'A' &&
               value <= (unsigned char)'Z') ||
              (value >= (unsigned char)'0' &&
               value <= (unsigned char)'9') ||
              value == (unsigned char)'.' || value == (unsigned char)'_' ||
              value == (unsigned char)'-')) {
            return 0;
        }
    }
    if (size_out != NULL) {
        *size_out = size;
    }
    return 1;
}

static int valid_password(const char *password)
{
    size_t size;
    size_t index;

    if (password == NULL) {
        return 0;
    }
    size = strlen(password);
    if (size == 0u || size > LH_AUTH_MAX_PASSWORD_BYTES) {
        return 0;
    }
    for (index = 0u; index < size; ++index) {
        unsigned char value = (unsigned char)password[index];

        if (value < 32u || value == 127u) {
            return 0;
        }
    }
    return 1;
}

static int username_equal(const char *left, const char *right)
{
    while (*left != '\0' && *right != '\0') {
        unsigned char a = (unsigned char)*left++;
        unsigned char b = (unsigned char)*right++;

        if (a >= (unsigned char)'A' && a <= (unsigned char)'Z') {
            a = (unsigned char)(a + 32u);
        }
        if (b >= (unsigned char)'A' && b <= (unsigned char)'Z') {
            b = (unsigned char)(b + 32u);
        }
        if (a != b) {
            return 0;
        }
    }
    return *left == '\0' && *right == '\0';
}

static auth_user_record *find_user(lh_auth *auth, const char *username)
{
    size_t index;

    for (index = 0u; index < auth->user_count; ++index) {
        if (username_equal(auth->users[index].username, username)) {
            return &auth->users[index];
        }
    }
    return NULL;
}

static const auth_user_record *find_user_const(const lh_auth *auth,
                                                const char *username)
{
    size_t index;

    for (index = 0u; index < auth->user_count; ++index) {
        if (username_equal(auth->users[index].username, username)) {
            return &auth->users[index];
        }
    }
    return NULL;
}

static int reserve_users(lh_auth *auth, size_t wanted)
{
    auth_user_record *replacement;
    size_t capacity;

    if (wanted <= auth->user_capacity) {
        return 0;
    }
    capacity = auth->user_capacity == 0u ? 16u : auth->user_capacity * 2u;
    if (capacity < wanted) {
        capacity = wanted;
    }
    if (capacity > auth->max_users) {
        capacity = auth->max_users;
    }
    if (capacity < wanted) {
        return -1;
    }
    replacement = realloc(auth->users, capacity * sizeof(*replacement));
    if (replacement == NULL) {
        return -1;
    }
    auth->users = replacement;
    auth->user_capacity = capacity;
    return 0;
}

static void encode_record(const auth_user_record *user,
                          unsigned char record[LH_AUTH_RECORD_BYTES])
{
    size_t username_size = strlen(user->username);

    (void)memset(record, 0, LH_AUTH_RECORD_BYTES);
    (void)memcpy(record, LH_AUTH_MAGIC, 7u);
    write_u32(record + 8u, LH_AUTH_VERSION);
    write_u32(record + 12u, LH_AUTH_RECORD_BYTES);
    write_u64(record + 16u, user->id);
    write_u64(record + 24u, user->group_mask);
    write_u32(record + 32u, user->flags);
    write_u32(record + 36u, user->iterations);
    write_u32(record + 40u, (uint32_t)username_size);
    (void)memcpy(record + 44u, user->username, username_size);
    (void)memcpy(record + 76u, user->salt, LH_AUTH_SALT_BYTES);
    (void)memcpy(record + 92u, user->password_hash, LH_AUTH_HASH_BYTES);
    write_u64(record + 124u, checksum64(record, 124u));
}

static int decode_record(const unsigned char record[LH_AUTH_RECORD_BYTES],
                         auth_user_record *user)
{
    uint32_t username_size;

    if (memcmp(record, LH_AUTH_MAGIC, 7u) != 0 ||
        read_u32(record + 8u) != LH_AUTH_VERSION ||
        read_u32(record + 12u) != LH_AUTH_RECORD_BYTES ||
        read_u64(record + 124u) != checksum64(record, 124u)) {
        return -1;
    }
    username_size = read_u32(record + 40u);
    if (username_size == 0u || username_size > LH_AUTH_MAX_USERNAME_BYTES ||
        read_u64(record + 16u) == 0u ||
        read_u32(record + 36u) == 0u) {
        return -1;
    }
    (void)memset(user, 0, sizeof(*user));
    user->id = read_u64(record + 16u);
    user->group_mask = read_u64(record + 24u);
    user->flags = read_u32(record + 32u);
    user->iterations = read_u32(record + 36u);
    (void)memcpy(user->username, record + 44u, username_size);
    user->username[username_size] = '\0';
    if (!valid_username(user->username, NULL)) {
        return -1;
    }
    (void)memcpy(user->salt, record + 76u, LH_AUTH_SALT_BYTES);
    (void)memcpy(user->password_hash, record + 92u, LH_AUTH_HASH_BYTES);
    return 0;
}

static int read_record(int fd, unsigned char record[LH_AUTH_RECORD_BYTES],
                       size_t *received_out)
{
    size_t received = 0u;

    while (received < LH_AUTH_RECORD_BYTES) {
        ssize_t count =
            read(fd, record + received, LH_AUTH_RECORD_BYTES - received);

        if (count > 0) {
            received += (size_t)count;
        } else if (count == 0) {
            break;
        } else if (errno != EINTR) {
            return -1;
        }
    }
    *received_out = received;
    return 0;
}

static int write_all(int fd, const void *data, size_t size)
{
    const unsigned char *cursor = data;

    while (size > 0u) {
        ssize_t count = write(fd, cursor, size);

        if (count > 0) {
            cursor += (size_t)count;
            size -= (size_t)count;
        } else if (count == 0) {
            errno = EIO;
            return -1;
        } else if (errno != EINTR) {
            return -1;
        }
    }
    return 0;
}

static int append_user(lh_auth *auth, const auth_user_record *user)
{
    unsigned char record[LH_AUTH_RECORD_BYTES];

    encode_record(user, record);
    if (lseek(auth->fd, 0, SEEK_END) < 0 ||
        write_all(auth->fd, record, sizeof(record)) != 0 ||
        fsync(auth->fd) != 0) {
        return -1;
    }
    return 0;
}

static void make_salt(unsigned char salt[LH_AUTH_SALT_BYTES],
                      const char *username)
{
    int fd = open("/dev/urandom", O_RDONLY);
    size_t received = 0u;

    if (fd >= 0) {
        while (received < LH_AUTH_SALT_BYTES) {
            ssize_t count =
                read(fd, salt + received, LH_AUTH_SALT_BYTES - received);
            if (count > 0) {
                received += (size_t)count;
            } else if (count < 0 && errno == EINTR) {
                continue;
            } else {
                break;
            }
        }
        (void)close(fd);
    }
    if (received < LH_AUTH_SALT_BYTES) {
        sha256_context context;
        unsigned char digest[LH_AUTH_HASH_BYTES];
        struct timespec now;
        pid_t process = getpid();

        (void)clock_gettime(CLOCK_REALTIME, &now);
        sha256_init(&context);
        sha256_update(&context, username, strlen(username));
        sha256_update(&context, &now, sizeof(now));
        sha256_update(&context, &process, sizeof(process));
        sha256_finish(&context, digest);
        (void)memcpy(salt, digest, LH_AUTH_SALT_BYTES);
        (void)memset(digest, 0, sizeof(digest));
    }
}

lh_auth_result lh_auth_open(lh_auth **out, const lh_auth_options *options)
{
    lh_auth *auth;
    size_t path_size;
    off_t valid_size = 0;

    if (out == NULL || options == NULL || options->path == NULL) {
        return LH_AUTH_INVALID;
    }
    *out = NULL;
    path_size = strlen(options->path);
    if (path_size == 0u || path_size > 1024u) {
        return LH_AUTH_INVALID;
    }
    auth = calloc(1u, sizeof(*auth));
    if (auth == NULL) {
        return LH_AUTH_NO_MEMORY;
    }
    auth->path = malloc(path_size + 1u);
    if (auth->path == NULL) {
        free(auth);
        return LH_AUTH_NO_MEMORY;
    }
    (void)memcpy(auth->path, options->path, path_size + 1u);
    auth->max_users = options->max_users == 0u ?
                          LH_AUTH_DEFAULT_MAX_USERS :
                          options->max_users;
    auth->next_id = 1u;
    auth->fd = open(auth->path, O_RDWR | O_CREAT, 0600);
    if (auth->fd < 0) {
        lh_auth_close(auth);
        return LH_AUTH_IO_ERROR;
    }
    for (;;) {
        unsigned char encoded[LH_AUTH_RECORD_BYTES];
        auth_user_record decoded;
        auth_user_record *existing;
        size_t received;

        if (read_record(auth->fd, encoded, &received) != 0) {
            lh_auth_close(auth);
            return LH_AUTH_IO_ERROR;
        }
        if (received == 0u) {
            break;
        }
        if (received != sizeof(encoded) ||
            decode_record(encoded, &decoded) != 0) {
            if (ftruncate(auth->fd, valid_size) != 0 ||
                fsync(auth->fd) != 0) {
                lh_auth_close(auth);
                return LH_AUTH_IO_ERROR;
            }
            break;
        }
        existing = find_user(auth, decoded.username);
        if (existing != NULL) {
            *existing = decoded;
        } else {
            if (auth->user_count >= auth->max_users ||
                reserve_users(auth, auth->user_count + 1u) != 0) {
                lh_auth_close(auth);
                return LH_AUTH_LIMIT;
            }
            auth->users[auth->user_count++] = decoded;
        }
        if (decoded.id >= auth->next_id) {
            auth->next_id = decoded.id + 1u;
        }
        valid_size += (off_t)sizeof(encoded);
    }
    *out = auth;
    return LH_AUTH_OK;
}

void lh_auth_close(lh_auth *auth)
{
    if (auth == NULL) {
        return;
    }
    if (auth->fd >= 0) {
        (void)close(auth->fd);
    }
    if (auth->users != NULL) {
        (void)memset(auth->users, 0,
                     auth->user_capacity * sizeof(*auth->users));
    }
    free(auth->users);
    free(auth->path);
    free(auth);
}

lh_auth_result lh_auth_add_user(lh_auth *auth, const char *username,
                                const char *password, uint64_t group_mask,
                                int administrator, uint64_t *id_out)
{
    auth_user_record user;

    if (auth == NULL || !valid_username(username, NULL) ||
        !valid_password(password)) {
        return LH_AUTH_INVALID;
    }
    if (find_user(auth, username) != NULL) {
        return LH_AUTH_EXISTS;
    }
    if (auth->user_count >= auth->max_users ||
        reserve_users(auth, auth->user_count + 1u) != 0) {
        return LH_AUTH_LIMIT;
    }
    (void)memset(&user, 0, sizeof(user));
    user.id = auth->next_id;
    user.group_mask = group_mask;
    user.iterations = LH_AUTH_PBKDF2_ITERATIONS;
    user.flags = administrator ? LH_AUTH_FLAG_ADMIN : 0u;
    (void)memcpy(user.username, username, strlen(username) + 1u);
    make_salt(user.salt, username);
    derive_password(password, user.salt, user.iterations,
                    user.password_hash);
    if (append_user(auth, &user) != 0) {
        (void)memset(&user, 0, sizeof(user));
        return LH_AUTH_IO_ERROR;
    }
    auth->users[auth->user_count++] = user;
    ++auth->next_id;
    if (id_out != NULL) {
        *id_out = user.id;
    }
    return LH_AUTH_OK;
}

static lh_auth_result update_user(lh_auth *auth, auth_user_record *user)
{
    if (append_user(auth, user) != 0) {
        return LH_AUTH_IO_ERROR;
    }
    return LH_AUTH_OK;
}

lh_auth_result lh_auth_set_password(lh_auth *auth, const char *username,
                                    const char *password)
{
    auth_user_record *user;
    auth_user_record replacement;
    lh_auth_result result;

    if (auth == NULL || !valid_username(username, NULL) ||
        !valid_password(password)) {
        return LH_AUTH_INVALID;
    }
    user = find_user(auth, username);
    if (user == NULL) {
        return LH_AUTH_NOT_FOUND;
    }
    replacement = *user;
    make_salt(replacement.salt, username);
    replacement.iterations = LH_AUTH_PBKDF2_ITERATIONS;
    derive_password(password, replacement.salt, replacement.iterations,
                    replacement.password_hash);
    result = update_user(auth, &replacement);
    if (result == LH_AUTH_OK) {
        *user = replacement;
    }
    (void)memset(&replacement, 0, sizeof(replacement));
    return result;
}

lh_auth_result lh_auth_set_disabled(lh_auth *auth, const char *username,
                                    int disabled)
{
    auth_user_record *user;
    auth_user_record replacement;
    lh_auth_result result;

    if (auth == NULL || !valid_username(username, NULL)) {
        return LH_AUTH_INVALID;
    }
    user = find_user(auth, username);
    if (user == NULL) {
        return LH_AUTH_NOT_FOUND;
    }
    replacement = *user;
    if (disabled) {
        replacement.flags |= LH_AUTH_FLAG_DISABLED;
    } else {
        replacement.flags &= ~LH_AUTH_FLAG_DISABLED;
    }
    result = update_user(auth, &replacement);
    if (result == LH_AUTH_OK) {
        *user = replacement;
    }
    return result;
}

lh_auth_result lh_auth_verify(const lh_auth *auth, const char *username,
                              const char *password, lh_auth_user *out)
{
    const auth_user_record *user;
    unsigned char derived[LH_AUTH_HASH_BYTES];
    unsigned int difference = 0u;
    size_t index;

    if (auth == NULL || !valid_username(username, NULL) ||
        !valid_password(password)) {
        return LH_AUTH_DENIED;
    }
    user = find_user_const(auth, username);
    if (user == NULL || (user->flags & LH_AUTH_FLAG_DISABLED) != 0u) {
        return LH_AUTH_DENIED;
    }
    derive_password(password, user->salt, user->iterations, derived);
    for (index = 0u; index < sizeof(derived); ++index) {
        difference |=
            (unsigned int)(derived[index] ^ user->password_hash[index]);
    }
    (void)memset(derived, 0, sizeof(derived));
    if (difference != 0u) {
        return LH_AUTH_DENIED;
    }
    if (out != NULL) {
        out->id = user->id;
        out->username = user->username;
        out->group_mask = user->group_mask;
        out->administrator =
            (user->flags & LH_AUTH_FLAG_ADMIN) != 0u;
        out->disabled = 0;
    }
    return LH_AUTH_OK;
}

size_t lh_auth_list(const lh_auth *auth, lh_auth_user *out, size_t capacity)
{
    size_t index;

    if (auth == NULL) {
        return 0u;
    }
    for (index = 0u; index < auth->user_count && index < capacity; ++index) {
        out[index].id = auth->users[index].id;
        out[index].username = auth->users[index].username;
        out[index].group_mask = auth->users[index].group_mask;
        out[index].administrator =
            (auth->users[index].flags & LH_AUTH_FLAG_ADMIN) != 0u;
        out[index].disabled =
            (auth->users[index].flags & LH_AUTH_FLAG_DISABLED) != 0u;
    }
    return auth->user_count;
}

static int base64_value(unsigned char value)
{
    if (value >= (unsigned char)'A' && value <= (unsigned char)'Z') {
        return (int)(value - (unsigned char)'A');
    }
    if (value >= (unsigned char)'a' && value <= (unsigned char)'z') {
        return (int)(value - (unsigned char)'a') + 26;
    }
    if (value >= (unsigned char)'0' && value <= (unsigned char)'9') {
        return (int)(value - (unsigned char)'0') + 52;
    }
    if (value == (unsigned char)'+') {
        return 62;
    }
    if (value == (unsigned char)'/') {
        return 63;
    }
    return -1;
}

lh_auth_result lh_auth_decode_basic(const char *header, char *username,
                                    size_t username_capacity, char *password,
                                    size_t password_capacity)
{
    unsigned char decoded[LH_AUTH_MAX_USERNAME_BYTES +
                          LH_AUTH_MAX_PASSWORD_BYTES + 2u];
    const unsigned char *input;
    size_t input_size;
    size_t cursor = 0u;
    size_t output_size = 0u;
    size_t colon;

    if (header == NULL || username == NULL || password == NULL ||
        username_capacity == 0u || password_capacity == 0u ||
        strncmp(header, "Basic ", 6u) != 0) {
        return LH_AUTH_INVALID;
    }
    input = (const unsigned char *)header + 6u;
    input_size = strlen(header + 6u);
    if (input_size == 0u || input_size % 4u != 0u) {
        return LH_AUTH_INVALID;
    }
    while (cursor < input_size) {
        int a = base64_value(input[cursor]);
        int b = base64_value(input[cursor + 1u]);
        int c = input[cursor + 2u] == (unsigned char)'=' ?
                    -2 : base64_value(input[cursor + 2u]);
        int d = input[cursor + 3u] == (unsigned char)'=' ?
                    -2 : base64_value(input[cursor + 3u]);
        uint32_t bits;

        if (a < 0 || b < 0 || c == -1 || d == -1 ||
            (c == -2 && d != -2) ||
            ((c == -2 || d == -2) && cursor + 4u != input_size)) {
            return LH_AUTH_INVALID;
        }
        bits = ((uint32_t)a << 18) | ((uint32_t)b << 12);
        if (c >= 0) {
            bits |= (uint32_t)c << 6;
        }
        if (d >= 0) {
            bits |= (uint32_t)d;
        }
        if (output_size >= sizeof(decoded)) {
            return LH_AUTH_INVALID;
        }
        decoded[output_size++] = (unsigned char)(bits >> 16);
        if (c >= 0) {
            if (output_size >= sizeof(decoded)) {
                return LH_AUTH_INVALID;
            }
            decoded[output_size++] = (unsigned char)(bits >> 8);
        }
        if (d >= 0) {
            if (output_size >= sizeof(decoded)) {
                return LH_AUTH_INVALID;
            }
            decoded[output_size++] = (unsigned char)bits;
        }
        cursor += 4u;
    }
    colon = 0u;
    while (colon < output_size && decoded[colon] != (unsigned char)':') {
        ++colon;
    }
    if (colon == 0u || colon == output_size ||
        colon + 1u >= output_size ||
        colon >= username_capacity ||
        output_size - colon > password_capacity) {
        return LH_AUTH_INVALID;
    }
    (void)memcpy(username, decoded, colon);
    username[colon] = '\0';
    (void)memcpy(password, decoded + colon + 1u,
                 output_size - colon - 1u);
    password[output_size - colon - 1u] = '\0';
    (void)memset(decoded, 0, sizeof(decoded));
    if (!valid_username(username, NULL) || !valid_password(password)) {
        (void)memset(password, 0, password_capacity);
        return LH_AUTH_INVALID;
    }
    return LH_AUTH_OK;
}

const char *lh_auth_strerror(lh_auth_result result)
{
    switch (result) {
    case LH_AUTH_OK:
        return "success";
    case LH_AUTH_INVALID:
        return "invalid authentication input";
    case LH_AUTH_IO_ERROR:
        return "authentication database I/O error";
    case LH_AUTH_NO_MEMORY:
        return "out of memory";
    case LH_AUTH_EXISTS:
        return "user already exists";
    case LH_AUTH_NOT_FOUND:
        return "user not found";
    case LH_AUTH_DENIED:
        return "authentication denied";
    case LH_AUTH_LIMIT:
        return "user limit reached";
    default:
        return "unknown authentication error";
    }
}

