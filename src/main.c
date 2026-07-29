#include "lh_server.h"
#include "lh_auth.h"
#include "lh_mail.h"
#include "lh_version.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define LH_DEFAULT_PORT UINT16_C(8080)
#define LH_DEFAULT_CACHE_CAPACITY (UINT64_C(512) * UINT64_C(1024) * UINT64_C(1024))
#define LH_DEFAULT_MAX_OBJECT (4u * 1024u * 1024u)

static void usage(FILE *stream, const char *program)
{
    (void)fprintf(
        stream,
        "%s %s\n"
        "Usage: %s [options]\n"
        "  --listen ADDRESS       bind address (default 127.0.0.1)\n"
        "  --port PORT            TCP port (default 8080)\n"
        "  --portal-host HOST     built-in UI hostname (default lighthouse.local)\n"
        "  --cache DIRECTORY      cache root (default var/cache)\n"
        "  --state DIRECTORY      durable application state (default var/state)\n"
        "  --capacity BYTES       cache accounting capacity (default 512 MiB)\n"
        "  --ttl SECONDS          successful response lifetime (default 3600)\n"
        "  --max-object BYTES     largest cached/fetched body (default 4 MiB)\n"
        "  --timeout SECONDS      upstream I/O timeout (default 15)\n"
        "  --help                  show this help\n",
        LH_PRODUCT, LH_VERSION, program);
}

static void useradd_usage(FILE *stream, const char *program)
{
    (void)fprintf(
        stream,
        "Usage: %s useradd --state DIRECTORY --username NAME "
        "--password-file FILE [--groups MASK] [--admin]\n"
        "Use --password-file - to read one password line from standard input.\n",
        program);
}

static void mail_import_usage(FILE *stream, const char *program)
{
    (void)fprintf(
        stream,
        "Usage: %s mail-import --state DIRECTORY --username NAME "
        "--file RFC822_FILE\n",
        program);
}

static int parse_u64(const char *text, uint64_t minimum, uint64_t maximum,
                     uint64_t *value)
{
    char *end = NULL;
    unsigned long long parsed;

    if (text == NULL || text[0] == '\0' || value == NULL) {
        return -1;
    }
    errno = 0;
    parsed = strtoull(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0') {
        return -1;
    }
    if ((uint64_t)parsed < minimum || (uint64_t)parsed > maximum) {
        return -1;
    }
    *value = (uint64_t)parsed;
    return 0;
}

static int make_directory_tree(const char *path)
{
    char partial[1100];
    size_t size;
    size_t index;

    if (path == NULL) {
        return -1;
    }
    size = strlen(path);
    if (size == 0u || size >= sizeof(partial)) {
        return -1;
    }
    (void)memcpy(partial, path, size + 1u);
    for (index = 1u; index < size; ++index) {
        if (partial[index] == '/') {
            partial[index] = '\0';
            if (partial[0] != '\0' && mkdir(partial, 0700) != 0 &&
                errno != EEXIST) {
                return -1;
            }
            partial[index] = '/';
        }
    }
    if (mkdir(partial, 0700) != 0 && errno != EEXIST) {
        return -1;
    }
    return 0;
}

static int read_password(const char *path,
                         char password[LH_AUTH_MAX_PASSWORD_BYTES + 2u])
{
    FILE *stream;
    size_t size;

    if (strcmp(path, "-") == 0) {
        stream = stdin;
    } else {
        stream = fopen(path, "rb");
        if (stream == NULL) {
            return -1;
        }
    }
    if (fgets(password, (int)LH_AUTH_MAX_PASSWORD_BYTES + 2, stream) ==
        NULL) {
        if (stream != stdin) {
            (void)fclose(stream);
        }
        return -1;
    }
    if (stream != stdin && fclose(stream) != 0) {
        return -1;
    }
    size = strlen(password);
    while (size > 0u &&
           (password[size - 1u] == '\n' ||
            password[size - 1u] == '\r')) {
        password[--size] = '\0';
    }
    return size > 0u ? 0 : -1;
}

static int run_useradd(int argc, char **argv)
{
    const char *state = "var/state";
    const char *username = NULL;
    const char *password_file = NULL;
    uint64_t groups = 0u;
    int administrator = 0;
    char password[LH_AUTH_MAX_PASSWORD_BYTES + 2u];
    char database[1200];
    lh_auth_options options;
    lh_auth *auth = NULL;
    lh_auth_result result;
    uint64_t id = 0u;
    int index;
    int exit_code = EXIT_FAILURE;

    (void)memset(password, 0, sizeof(password));
    for (index = 2; index < argc; ++index) {
        const char *option = argv[index];
        uint64_t parsed;

        if (strcmp(option, "--admin") == 0) {
            administrator = 1;
            continue;
        }
        if (index + 1 >= argc) {
            useradd_usage(stderr, argv[0]);
            goto done;
        }
        if (strcmp(option, "--state") == 0) {
            state = argv[++index];
        } else if (strcmp(option, "--username") == 0) {
            username = argv[++index];
        } else if (strcmp(option, "--password-file") == 0) {
            password_file = argv[++index];
        } else if (strcmp(option, "--groups") == 0) {
            if (parse_u64(argv[++index], 0u, UINT64_MAX, &parsed) != 0) {
                (void)fprintf(stderr, "invalid group mask\n");
                goto done;
            }
            groups = parsed;
        } else {
            (void)fprintf(stderr, "unknown useradd option: %s\n", option);
            useradd_usage(stderr, argv[0]);
            goto done;
        }
    }
    if (username == NULL || password_file == NULL ||
        make_directory_tree(state) != 0 ||
        snprintf(database, sizeof(database), "%s/users.db", state) < 0) {
        useradd_usage(stderr, argv[0]);
        goto done;
    }
    if (read_password(password_file, password) != 0) {
        (void)fprintf(stderr, "cannot read a valid password\n");
        goto done;
    }
    options.path = database;
    options.max_users = LH_AUTH_DEFAULT_MAX_USERS;
    result = lh_auth_open(&auth, &options);
    if (result == LH_AUTH_OK) {
        result = lh_auth_add_user(auth, username, password, groups,
                                  administrator, &id);
    }
    if (result != LH_AUTH_OK) {
        (void)fprintf(stderr, "cannot add user: %s\n",
                      lh_auth_strerror(result));
        goto done;
    }
    (void)fprintf(stdout, "created user %s with id %" PRIu64 "\n",
                  username, id);
    exit_code = EXIT_SUCCESS;

done:
    lh_auth_close(auth);
    (void)memset(password, 0, sizeof(password));
    return exit_code;
}

static int run_mail_import(int argc, char **argv)
{
    const char *state = "var/state";
    const char *username = NULL;
    const char *source_path = NULL;
    char database[1200];
    char mailbox_path[1200];
    lh_auth_options auth_options;
    lh_auth_user users[LH_AUTH_DEFAULT_MAX_USERS];
    lh_auth *auth = NULL;
    lh_mail_options mail_options;
    lh_mail_store *mail = NULL;
    FILE *source = NULL;
    unsigned char *raw = NULL;
    long source_size;
    size_t user_count;
    size_t index;
    uint64_t message_id = 0u;
    int argument;
    int exit_code = EXIT_FAILURE;

    for (argument = 2; argument < argc; ++argument) {
        const char *option = argv[argument];

        if (argument + 1 >= argc) {
            mail_import_usage(stderr, argv[0]);
            goto done;
        }
        if (strcmp(option, "--state") == 0) {
            state = argv[++argument];
        } else if (strcmp(option, "--username") == 0) {
            username = argv[++argument];
        } else if (strcmp(option, "--file") == 0) {
            source_path = argv[++argument];
        } else {
            mail_import_usage(stderr, argv[0]);
            goto done;
        }
    }
    if (username == NULL || source_path == NULL ||
        snprintf(database, sizeof(database), "%s/users.db", state) < 0) {
        mail_import_usage(stderr, argv[0]);
        goto done;
    }
    auth_options.path = database;
    auth_options.max_users = LH_AUTH_DEFAULT_MAX_USERS;
    if (lh_auth_open(&auth, &auth_options) != LH_AUTH_OK) {
        (void)fprintf(stderr, "cannot open user database\n");
        goto done;
    }
    user_count = lh_auth_list(auth, users, LH_AUTH_DEFAULT_MAX_USERS);
    for (index = 0u; index < user_count; ++index) {
        if (strcmp(users[index].username, username) == 0) {
            break;
        }
    }
    if (index == user_count) {
        (void)fprintf(stderr, "unknown user: %s\n", username);
        goto done;
    }
    if (snprintf(mailbox_path, sizeof(mailbox_path),
                 "%s/users/%" PRIu64 "/mail", state, users[index].id) < 0) {
        goto done;
    }
    (void)memset(&mail_options, 0, sizeof(mail_options));
    mail_options.root = mailbox_path;
    mail_options.max_message_bytes = LH_MAIL_DEFAULT_MESSAGE_BYTES;
    mail_options.spam_threshold = 50;
    if (lh_mail_open(&mail, &mail_options) != 0) {
        (void)fprintf(stderr, "cannot open mailbox\n");
        goto done;
    }
    source = fopen(source_path, "rb");
    if (source == NULL || fseek(source, 0, SEEK_END) != 0) {
        (void)fprintf(stderr, "cannot open mail source\n");
        goto done;
    }
    source_size = ftell(source);
    if (source_size <= 0 ||
        (uint64_t)source_size > LH_MAIL_DEFAULT_MESSAGE_BYTES ||
        fseek(source, 0, SEEK_SET) != 0) {
        (void)fprintf(stderr, "mail source is empty or too large\n");
        goto done;
    }
    raw = malloc((size_t)source_size);
    if (raw == NULL ||
        fread(raw, 1u, (size_t)source_size, source) !=
            (size_t)source_size) {
        (void)fprintf(stderr, "cannot read mail source\n");
        goto done;
    }
    if (lh_mail_receive(mail, raw, (size_t)source_size,
                        (int64_t)time(NULL), &message_id) !=
        LH_MAIL_RECEIVE_OK) {
        (void)fprintf(stderr, "mail import was rejected\n");
        goto done;
    }
    (void)fprintf(stdout, "imported message %" PRIu64 " for %s\n",
                  message_id, username);
    exit_code = EXIT_SUCCESS;

done:
    if (raw != NULL && source_size > 0) {
        (void)memset(raw, 0, (size_t)source_size);
    }
    free(raw);
    if (source != NULL) {
        (void)fclose(source);
    }
    lh_mail_close(mail);
    lh_auth_close(auth);
    return exit_code;
}

int main(int argc, char **argv)
{
    lh_server_config config;
    int i;

    if (argc > 1 && strcmp(argv[1], "useradd") == 0) {
        return run_useradd(argc, argv);
    }
    if (argc > 1 && strcmp(argv[1], "mail-import") == 0) {
        return run_mail_import(argc, argv);
    }

    config.listen_address = "127.0.0.1";
    config.listen_port = LH_DEFAULT_PORT;
    config.portal_host = "lighthouse.local";
    config.cache_root = "var/cache";
    config.state_root = "var/state";
    config.cache_capacity_bytes = LH_DEFAULT_CACHE_CAPACITY;
    config.default_ttl_seconds = UINT64_C(3600);
    config.max_object_bytes = LH_DEFAULT_MAX_OBJECT;
    config.upstream_timeout_seconds = 15u;

    for (i = 1; i < argc; ++i) {
        const char *option = argv[i];
        const char *argument;
        uint64_t parsed;

        if (strcmp(option, "--help") == 0) {
            usage(stdout, argv[0]);
            return EXIT_SUCCESS;
        }
        if (i + 1 >= argc) {
            (void)fprintf(stderr, "missing value after %s\n", option);
            usage(stderr, argv[0]);
            return EXIT_FAILURE;
        }
        argument = argv[++i];

        if (strcmp(option, "--listen") == 0) {
            config.listen_address = argument;
        } else if (strcmp(option, "--portal-host") == 0) {
            config.portal_host = argument;
        } else if (strcmp(option, "--cache") == 0) {
            config.cache_root = argument;
        } else if (strcmp(option, "--state") == 0) {
            config.state_root = argument;
        } else if (strcmp(option, "--port") == 0) {
            if (parse_u64(argument, UINT64_C(1), UINT16_MAX, &parsed) != 0) {
                (void)fprintf(stderr, "invalid port: %s\n", argument);
                return EXIT_FAILURE;
            }
            config.listen_port = (uint16_t)parsed;
        } else if (strcmp(option, "--capacity") == 0) {
            if (parse_u64(argument, UINT64_C(1), UINT64_MAX, &parsed) != 0) {
                (void)fprintf(stderr, "invalid capacity: %s\n", argument);
                return EXIT_FAILURE;
            }
            config.cache_capacity_bytes = parsed;
        } else if (strcmp(option, "--ttl") == 0) {
            if (parse_u64(argument, UINT64_C(1), UINT64_MAX, &parsed) != 0) {
                (void)fprintf(stderr, "invalid TTL: %s\n", argument);
                return EXIT_FAILURE;
            }
            config.default_ttl_seconds = parsed;
        } else if (strcmp(option, "--max-object") == 0) {
            if (parse_u64(argument, UINT64_C(1), (uint64_t)SIZE_MAX,
                          &parsed) != 0) {
                (void)fprintf(stderr, "invalid maximum object size: %s\n",
                              argument);
                return EXIT_FAILURE;
            }
            config.max_object_bytes = (size_t)parsed;
        } else if (strcmp(option, "--timeout") == 0) {
            if (parse_u64(argument, UINT64_C(1), UINT_MAX, &parsed) != 0) {
                (void)fprintf(stderr, "invalid timeout: %s\n", argument);
                return EXIT_FAILURE;
            }
            config.upstream_timeout_seconds = (unsigned int)parsed;
        } else {
            (void)fprintf(stderr, "unknown option: %s\n", option);
            usage(stderr, argv[0]);
            return EXIT_FAILURE;
        }
    }

    return lh_server_run(&config) == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
