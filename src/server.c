#include "lh_server.h"

#include "lh_auth.h"
#include "lh_cache.h"
#include "lh_html.h"
#include "lh_http.h"
#include "lh_index.h"
#include "lh_mail.h"
#include "lh_pack.h"
#include "lh_ui.h"
#include "lh_version.h"
#include "lh_watch.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define LH_MAX_CLIENTS 32u
#define LH_LISTEN_BACKLOG 32
#define LH_ORIGIN_HEADER_BYTES 16384u
#define LH_RESPONSE_HEADER_BYTES 1024u
#define LH_UPSTREAM_REQUEST_BYTES 20000u
#define LH_CLIENT_IDLE_SECONDS 15
#define LH_MAILBOX_SLOTS 4u
#define LH_WEB_RESULT_LIMIT 20u
#define LH_WEB_LIST_LIMIT 50u
#define LH_INDEX_TEXT_LIMIT (1024u * 1024u)

typedef struct {
    uint64_t user_id;
    lh_mail_store *store;
    int64_t last_used;
} lh_mailbox_slot;

typedef struct {
    int fd;
    size_t used;
    int64_t last_activity;
    char input[LH_HTTP_MAX_HEADER_BYTES + 1u];
} lh_client_slot;

typedef struct {
    int status_code;
    char content_type[LH_CACHE_MAX_CONTENT_TYPE_BYTES + 1u];
    char etag[LH_CACHE_MAX_VALIDATOR_BYTES + 1u];
    char last_modified[LH_CACHE_MAX_VALIDATOR_BYTES + 1u];
    unsigned char *body;
    size_t body_size;
} lh_origin_response;

typedef struct {
    lh_server_config config;
    lh_cache *cache;
    int listener;
    int64_t started_at;
    uint64_t requests;
    uint64_t upstream_requests;
    uint64_t saved_bytes;
    int64_t last_watch_poll;
    lh_auth *auth;
    lh_index *index;
    lh_watch *watch;
    lh_mailbox_slot mailboxes[LH_MAILBOX_SLOTS];
    lh_client_slot clients[LH_MAX_CLIENTS];
} lh_server;

static volatile sig_atomic_t lh_stop_requested = 0;

static void request_stop(int signal_number)
{
    (void)signal_number;
    lh_stop_requested = 1;
}

static int64_t unix_now(void)
{
    time_t now = time(NULL);

    if (now == (time_t)-1) {
        return 0;
    }
    return (int64_t)now;
}

static int64_t monotonic_milliseconds(void)
{
    struct timespec value;

    if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) {
        return 0;
    }
    return ((int64_t)value.tv_sec * INT64_C(1000)) +
           ((int64_t)value.tv_nsec / INT64_C(1000000));
}

static int remaining_milliseconds(int64_t deadline)
{
    int64_t remaining = deadline - monotonic_milliseconds();

    if (remaining <= 0) {
        return 0;
    }
    if (remaining > INT_MAX) {
        return INT_MAX;
    }
    return (int)remaining;
}

static int set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);

    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        return -1;
    }
    return 0;
}

static int write_all_with_deadline(int fd, const void *data, size_t length,
                                   int64_t deadline)
{
    const unsigned char *cursor = data;
    size_t sent = 0;

    while (sent < length) {
        ssize_t count = send(fd, cursor + sent, length - sent, 0);

        if (count > 0) {
            sent += (size_t)count;
            continue;
        }
        if (count == 0) {
            return -1;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            struct pollfd item;
            int wait_ms = remaining_milliseconds(deadline);
            int ready;

            if (wait_ms == 0) {
                return -1;
            }
            item.fd = fd;
            item.events = POLLOUT;
            item.revents = 0;
            ready = poll(&item, 1, wait_ms);
            if (ready <= 0) {
                if (ready < 0 && errno == EINTR) {
                    continue;
                }
                return -1;
            }
            continue;
        }
        return -1;
    }
    return 0;
}

static const char *reason_phrase(unsigned int status)
{
    switch (status) {
    case 200u:
        return "OK";
    case 400u:
        return "Bad Request";
    case 401u:
        return "Unauthorized";
    case 404u:
        return "Not Found";
    case 405u:
        return "Method Not Allowed";
    case 413u:
        return "Content Too Large";
    case 431u:
        return "Request Header Fields Too Large";
    case 500u:
        return "Internal Server Error";
    case 501u:
        return "Not Implemented";
    case 502u:
        return "Bad Gateway";
    case 503u:
        return "Service Unavailable";
    case 504u:
        return "Gateway Timeout";
    default:
        return "Response";
    }
}

static int send_response(int fd, unsigned int status, const char *content_type,
                         const unsigned char *body, size_t body_size,
                         int head_only, const char *cache_result,
                         const char *warning)
{
    char header[LH_RESPONSE_HEADER_BYTES];
    int written;
    int64_t deadline = monotonic_milliseconds() + INT64_C(15000);

    if (content_type == NULL || content_type[0] == '\0') {
        content_type = "application/octet-stream";
    }
    if (cache_result == NULL) {
        cache_result = "BYPASS";
    }
    if (warning == NULL) {
        warning = "";
    }
    written = snprintf(header, sizeof(header),
                       "HTTP/1.0 %u %s\r\n"
                       "Server: Lighthouse96/%s\r\n"
                       "Content-Type: %s\r\n"
                       "Content-Length: %zu\r\n"
                       "Connection: close\r\n"
                       "X-Lighthouse-Cache: %s\r\n"
                       "%s"
                       "\r\n",
                       status, reason_phrase(status), LH_VERSION, content_type,
                       body_size, cache_result, warning);
    if (written < 0 || (size_t)written >= sizeof(header)) {
        return -1;
    }
    if (write_all_with_deadline(fd, header, (size_t)written, deadline) != 0) {
        return -1;
    }
    if (!head_only && body_size > 0u &&
        write_all_with_deadline(fd, body, body_size, deadline) != 0) {
        return -1;
    }
    return 0;
}

static void send_error(int fd, unsigned int status, const char *message,
                       int head_only)
{
    char page[4096];
    size_t needed = lh_ui_render_error(page, sizeof(page), status,
                                       reason_phrase(status), message,
                                       LH_VERSION);
    size_t length = needed < sizeof(page) ? needed : sizeof(page) - 1u;

    (void)send_response(fd, status, "text/html; charset=us-ascii",
                        (const unsigned char *)page, length, head_only,
                        "BYPASS", NULL);
}

static int create_listener(const char *address, uint16_t port)
{
    struct addrinfo hints;
    struct addrinfo *addresses = NULL;
    struct addrinfo *current;
    char service[6];
    int listener = -1;
    int result;

    (void)memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    (void)snprintf(service, sizeof(service), "%" PRIu16, port);

    result = getaddrinfo(address, service, &hints, &addresses);
    if (result != 0) {
        (void)fprintf(stderr, "listen address lookup failed: %s\n",
                      gai_strerror(result));
        return -1;
    }
    for (current = addresses; current != NULL; current = current->ai_next) {
        int enabled = 1;

        listener = socket(current->ai_family, current->ai_socktype,
                          current->ai_protocol);
        if (listener < 0) {
            continue;
        }
        (void)setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &enabled,
                         (socklen_t)sizeof(enabled));
        if (bind(listener, current->ai_addr, current->ai_addrlen) == 0 &&
            listen(listener, LH_LISTEN_BACKLOG) == 0 &&
            set_nonblocking(listener) == 0) {
            break;
        }
        (void)close(listener);
        listener = -1;
    }
    freeaddrinfo(addresses);
    return listener;
}

static int make_directory_tree(const char *path)
{
    char partial[1200];
    size_t size;
    size_t index;
    struct stat status;

    if (path == NULL) {
        return -1;
    }
    size = strlen(path);
    if (size == 0u || size >= sizeof(partial)) {
        errno = ENAMETOOLONG;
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
    if (stat(partial, &status) != 0 || !S_ISDIR(status.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }
    return 0;
}

static int format_state_path(const lh_server *server, const char *suffix,
                             char *output, size_t capacity)
{
    int count = snprintf(output, capacity, "%s/%s",
                         server->config.state_root, suffix);

    if (count < 0 || (size_t)count >= capacity) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

static int open_application_services(lh_server *server)
{
    char path[1400];
    lh_auth_options auth_options;
    lh_index_options index_options;
    lh_watch_options watch_options;

    if (make_directory_tree(server->config.state_root) != 0) {
        return -1;
    }
    if (format_state_path(server, "users.db", path, sizeof(path)) != 0) {
        return -1;
    }
    auth_options.path = path;
    auth_options.max_users = LH_AUTH_DEFAULT_MAX_USERS;
    if (lh_auth_open(&server->auth, &auth_options) != LH_AUTH_OK) {
        return -1;
    }

    if (format_state_path(server, "index", path, sizeof(path)) != 0) {
        return -1;
    }
    (void)memset(&index_options, 0, sizeof(index_options));
    index_options.root = path;
    index_options.max_body_bytes = LH_INDEX_TEXT_LIMIT;
    index_options.max_documents = LH_INDEX_DEFAULT_MAX_DOCUMENTS;
    index_options.max_terms = LH_INDEX_DEFAULT_MAX_TERMS;
    if (lh_index_open(&server->index, &index_options) != LH_INDEX_OK) {
        return -1;
    }

    if (format_state_path(server, "watch.log", path, sizeof(path)) != 0) {
        return -1;
    }
    watch_options.path = path;
    watch_options.max_subscriptions = LH_WATCH_DEFAULT_MAX_SUBSCRIPTIONS;
    if (lh_watch_open(&server->watch, &watch_options) != LH_WATCH_OK) {
        return -1;
    }
    return 0;
}

static void close_application_services(lh_server *server)
{
    size_t index;

    for (index = 0u; index < LH_MAILBOX_SLOTS; ++index) {
        lh_mail_close(server->mailboxes[index].store);
        server->mailboxes[index].store = NULL;
    }
    lh_watch_close(server->watch);
    server->watch = NULL;
    lh_index_close(server->index);
    server->index = NULL;
    lh_auth_close(server->auth);
    server->auth = NULL;
}

static lh_mail_store *mailbox_for_user(lh_server *server,
                                       const lh_auth_user *user)
{
    lh_mailbox_slot *slot = NULL;
    size_t index;
    char relative[128];
    char path[1400];
    lh_mail_options options;

    for (index = 0u; index < LH_MAILBOX_SLOTS; ++index) {
        if (server->mailboxes[index].store != NULL &&
            server->mailboxes[index].user_id == user->id) {
            server->mailboxes[index].last_used = unix_now();
            return server->mailboxes[index].store;
        }
        if (server->mailboxes[index].store == NULL) {
            slot = &server->mailboxes[index];
        }
    }
    if (slot == NULL) {
        slot = &server->mailboxes[0];
        for (index = 1u; index < LH_MAILBOX_SLOTS; ++index) {
            if (server->mailboxes[index].last_used < slot->last_used) {
                slot = &server->mailboxes[index];
            }
        }
        lh_mail_close(slot->store);
        slot->store = NULL;
    }
    if (snprintf(relative, sizeof(relative), "users/%" PRIu64 "/mail",
                 user->id) < 0 ||
        format_state_path(server, relative, path, sizeof(path)) != 0) {
        return NULL;
    }
    (void)memset(&options, 0, sizeof(options));
    options.root = path;
    options.max_message_bytes = LH_MAIL_DEFAULT_MESSAGE_BYTES;
    options.spam_threshold = 50;
    if (lh_mail_open(&slot->store, &options) != 0) {
        slot->store = NULL;
        return NULL;
    }
    slot->user_id = user->id;
    slot->last_used = unix_now();
    return slot->store;
}

static int find_header_end(const char *data, size_t size, size_t *end)
{
    size_t index;

    if (size < 4u) {
        return 0;
    }
    for (index = 0; index + 3u < size; ++index) {
        if (data[index] == '\r' && data[index + 1u] == '\n' &&
            data[index + 2u] == '\r' && data[index + 3u] == '\n') {
            if (end != NULL) {
                *end = index + 4u;
            }
            return 1;
        }
    }
    return 0;
}

static int ascii_equal_nocase(const char *left, const char *right,
                              size_t length)
{
    size_t index;

    for (index = 0; index < length; ++index) {
        unsigned char a = (unsigned char)left[index];
        unsigned char b = (unsigned char)right[index];

        if (tolower(a) != tolower(b)) {
            return 0;
        }
    }
    return 1;
}

static int parse_decimal_size(const char *value, size_t length, size_t *out)
{
    size_t parsed = 0;
    size_t index;

    if (length == 0u || out == NULL) {
        return -1;
    }
    for (index = 0; index < length; ++index) {
        unsigned char byte = (unsigned char)value[index];
        unsigned int digit;

        if (byte < (unsigned char)'0' || byte > (unsigned char)'9') {
            return -1;
        }
        digit = (unsigned int)(byte - (unsigned char)'0');
        if (parsed > (SIZE_MAX - (size_t)digit) / 10u) {
            return -1;
        }
        parsed = (parsed * 10u) + (size_t)digit;
    }
    *out = parsed;
    return 0;
}

static int parse_origin_headers(const char *data, size_t header_size,
                                int *status_code, char *content_type,
                                size_t content_type_capacity,
                                char *etag, size_t etag_capacity,
                                char *last_modified,
                                size_t last_modified_capacity,
                                int *has_content_length,
                                size_t *content_length)
{
    size_t line_end = 0;
    size_t cursor;
    int status;

    while (line_end + 1u < header_size &&
           !(data[line_end] == '\r' && data[line_end + 1u] == '\n')) {
        ++line_end;
    }
    if (line_end + 1u >= header_size || line_end < 12u ||
        memcmp(data, "HTTP/1.", 7u) != 0 ||
        data[8] != ' ' ||
        !isdigit((unsigned char)data[9]) ||
        !isdigit((unsigned char)data[10]) ||
        !isdigit((unsigned char)data[11])) {
        return -1;
    }
    status = ((data[9] - '0') * 100) + ((data[10] - '0') * 10) +
             (data[11] - '0');
    if (status < 100 || status > 599) {
        return -1;
    }

    content_type[0] = '\0';
    etag[0] = '\0';
    last_modified[0] = '\0';
    *has_content_length = 0;
    *content_length = 0u;
    cursor = line_end + 2u;

    while (cursor + 1u < header_size) {
        size_t end = cursor;
        size_t colon = cursor;
        size_t value_start;
        size_t value_end;
        size_t name_length;
        size_t value_length;

        if (data[cursor] == '\r' && data[cursor + 1u] == '\n') {
            *status_code = status;
            return 0;
        }
        while (end + 1u < header_size &&
               !(data[end] == '\r' && data[end + 1u] == '\n')) {
            ++end;
        }
        if (end + 1u >= header_size) {
            return -1;
        }
        while (colon < end && data[colon] != ':') {
            ++colon;
        }
        if (colon == cursor || colon == end) {
            return -1;
        }
        name_length = colon - cursor;
        value_start = colon + 1u;
        while (value_start < end &&
               (data[value_start] == ' ' || data[value_start] == '\t')) {
            ++value_start;
        }
        value_end = end;
        while (value_end > value_start &&
               (data[value_end - 1u] == ' ' ||
                data[value_end - 1u] == '\t')) {
            --value_end;
        }
        value_length = value_end - value_start;
        {
            size_t value_index;

            for (value_index = 0u; value_index < value_length;
                 ++value_index) {
                unsigned char value_byte =
                    (unsigned char)data[value_start + value_index];

                if (value_byte < 32u || value_byte == 127u) {
                    return -1;
                }
            }
        }

        if (name_length == 12u &&
            ascii_equal_nocase(data + cursor, "Content-Type", 12u)) {
            if (value_length == 0u ||
                value_length >= content_type_capacity) {
                return -1;
            }
            (void)memcpy(content_type, data + value_start, value_length);
            content_type[value_length] = '\0';
        } else if (name_length == 4u &&
                   ascii_equal_nocase(data + cursor, "ETag", 4u)) {
            if (value_length >= etag_capacity) {
                return -1;
            }
            (void)memcpy(etag, data + value_start, value_length);
            etag[value_length] = '\0';
        } else if (name_length == 13u &&
                   ascii_equal_nocase(data + cursor, "Last-Modified",
                                      13u)) {
            if (value_length >= last_modified_capacity) {
                return -1;
            }
            (void)memcpy(last_modified, data + value_start, value_length);
            last_modified[value_length] = '\0';
        } else if (name_length == 14u &&
                   ascii_equal_nocase(data + cursor, "Content-Length",
                                      14u)) {
            size_t parsed;

            if (parse_decimal_size(data + value_start, value_length,
                                   &parsed) != 0) {
                return -1;
            }
            if (*has_content_length && parsed != *content_length) {
                return -1;
            }
            *has_content_length = 1;
            *content_length = parsed;
        } else if (name_length == 17u &&
                   ascii_equal_nocase(data + cursor, "Transfer-Encoding",
                                      17u) &&
                   value_length > 0u) {
            /*
             * The upstream request is HTTP/1.0. Reject an origin that still
             * selects transfer codings rather than risk caching framing.
             */
            return -1;
        }
        cursor = end + 2u;
    }
    return -1;
}

static int append_body(lh_origin_response *response, size_t *capacity,
                       const unsigned char *data, size_t size,
                       size_t maximum)
{
    size_t required;

    if (size == 0u) {
        return 0;
    }
    if (response->body_size > maximum ||
        size > maximum - response->body_size) {
        return -2;
    }
    required = response->body_size + size;
    if (required > *capacity) {
        size_t next = *capacity == 0u ?
                          (maximum < 8192u ? maximum : 8192u) :
                          *capacity;
        unsigned char *replacement;

        while (next < required) {
            if (next > maximum / 2u) {
                next = maximum;
                break;
            }
            next *= 2u;
        }
        if (next < required) {
            return -2;
        }
        replacement = realloc(response->body, next);
        if (replacement == NULL) {
            return -1;
        }
        response->body = replacement;
        *capacity = next;
    }
    (void)memcpy(response->body + response->body_size, data, size);
    response->body_size = required;
    return 0;
}

static int connect_origin(const char *host, uint16_t port, int64_t deadline)
{
    struct addrinfo hints;
    struct addrinfo *addresses = NULL;
    struct addrinfo *current;
    char service[6];
    int connected = -1;
    int lookup;

    (void)memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    (void)snprintf(service, sizeof(service), "%" PRIu16, port);
    lookup = getaddrinfo(host, service, &hints, &addresses);
    if (lookup != 0) {
        return -1;
    }

    for (current = addresses; current != NULL; current = current->ai_next) {
        int fd = socket(current->ai_family, current->ai_socktype,
                        current->ai_protocol);

        if (fd < 0) {
            continue;
        }
        if (set_nonblocking(fd) != 0) {
            (void)close(fd);
            continue;
        }
        if (connect(fd, current->ai_addr, current->ai_addrlen) == 0) {
            connected = fd;
            break;
        }
        if (errno == EINPROGRESS) {
            struct pollfd item;
            int ready;
            int socket_error = 0;
            socklen_t error_size = (socklen_t)sizeof(socket_error);

            item.fd = fd;
            item.events = POLLOUT;
            item.revents = 0;
            ready = poll(&item, 1, remaining_milliseconds(deadline));
            if (ready > 0 &&
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error,
                           &error_size) == 0 &&
                socket_error == 0) {
                connected = fd;
                break;
            }
        }
        (void)close(fd);
        if (remaining_milliseconds(deadline) == 0) {
            break;
        }
    }
    freeaddrinfo(addresses);
    return connected;
}

/*
 * Returns 0 on success, -2 when the response body exceeds the configured
 * maximum, and -1 for protocol/network errors.
 */
static int fetch_origin(const lh_http_request_t *request, size_t maximum_body,
                        unsigned int timeout_seconds,
                        lh_origin_response *response)
{
    char upstream[LH_UPSTREAM_REQUEST_BYTES];
    char headers[LH_ORIGIN_HEADER_BYTES + 1u];
    size_t upstream_size = 0u;
    size_t header_used = 0u;
    size_t header_end = 0u;
    size_t body_capacity = 0u;
    size_t content_length = 0u;
    int has_content_length = 0;
    int64_t timeout_ms = (int64_t)timeout_seconds * INT64_C(1000);
    int64_t deadline = monotonic_milliseconds() + timeout_ms;
    int fd;
    int result = -1;

    (void)memset(response, 0, sizeof(*response));
    if (lh_http_build_upstream(request, upstream, sizeof(upstream),
                               &upstream_size) != LH_HTTP_OK) {
        return -1;
    }
    fd = connect_origin(request->host, request->port, deadline);
    if (fd < 0) {
        return -1;
    }
    if (write_all_with_deadline(fd, upstream, upstream_size, deadline) != 0) {
        (void)close(fd);
        return -1;
    }

    while (!find_header_end(headers, header_used, &header_end)) {
        struct pollfd item;
        ssize_t count;
        int ready;

        if (header_used == LH_ORIGIN_HEADER_BYTES) {
            goto finished;
        }
        item.fd = fd;
        item.events = POLLIN;
        item.revents = 0;
        ready = poll(&item, 1, remaining_milliseconds(deadline));
        if (ready <= 0) {
            if (ready < 0 && errno == EINTR) {
                continue;
            }
            goto finished;
        }
        count = recv(fd, headers + header_used,
                     LH_ORIGIN_HEADER_BYTES - header_used, 0);
        if (count <= 0) {
            if (count < 0 && errno == EINTR) {
                continue;
            }
            goto finished;
        }
        header_used += (size_t)count;
    }
    if (parse_origin_headers(headers, header_end, &response->status_code,
                             response->content_type,
                             sizeof(response->content_type),
                             response->etag, sizeof(response->etag),
                             response->last_modified,
                             sizeof(response->last_modified),
                             &has_content_length, &content_length) != 0) {
        goto finished;
    }
    if (response->content_type[0] == '\0') {
        (void)memcpy(response->content_type, "application/octet-stream",
                     sizeof("application/octet-stream"));
    }
    if (has_content_length && content_length > maximum_body) {
        result = -2;
        goto finished;
    }
    if (request->method == LH_HTTP_METHOD_HEAD) {
        result = 0;
        goto finished;
    }
    if (header_used > header_end) {
        size_t available = header_used - header_end;

        if (has_content_length && available > content_length) {
            available = content_length;
        }
        result = append_body(response, &body_capacity,
                             (const unsigned char *)headers + header_end,
                             available, maximum_body);
        if (result != 0) {
            goto finished;
        }
    }
    while (!has_content_length || response->body_size < content_length) {
        unsigned char chunk[8192];
        size_t wanted = sizeof(chunk);
        struct pollfd item;
        ssize_t count;
        int ready;

        if (has_content_length &&
            wanted > content_length - response->body_size) {
            wanted = content_length - response->body_size;
        }
        item.fd = fd;
        item.events = POLLIN;
        item.revents = 0;
        ready = poll(&item, 1, remaining_milliseconds(deadline));
        if (ready <= 0) {
            if (ready < 0 && errno == EINTR) {
                continue;
            }
            goto finished;
        }
        count = recv(fd, chunk, wanted, 0);
        if (count == 0) {
            if (has_content_length) {
                goto finished;
            }
            result = 0;
            goto finished;
        }
        if (count < 0) {
            if (errno == EINTR || errno == EAGAIN ||
                errno == EWOULDBLOCK) {
                continue;
            }
            goto finished;
        }
        result = append_body(response, &body_capacity, chunk, (size_t)count,
                             maximum_body);
        if (result != 0) {
            goto finished;
        }
    }
    result = 0;

finished:
    (void)close(fd);
    if (result != 0) {
        free(response->body);
        (void)memset(response, 0, sizeof(*response));
    }
    return result;
}

static int build_canonical_url(const lh_http_request_t *request,
                               char *output, size_t capacity)
{
    int written;

    if (request->port == UINT16_C(80)) {
        written = snprintf(output, capacity, "http://%s%s", request->host,
                           request->path);
    } else {
        written = snprintf(output, capacity, "http://%s:%" PRIu16 "%s",
                           request->host, request->port, request->path);
    }
    if (written < 0 || (size_t)written >= capacity) {
        return -1;
    }
    return 0;
}

static int request_is_local(const lh_server *server,
                            const lh_http_request_t *request)
{
    size_t configured_size = strlen(server->config.portal_host);
    size_t request_size = strlen(request->host);

    return (configured_size == request_size &&
            ascii_equal_nocase(request->host, server->config.portal_host,
                               request_size)) ||
           strcmp(request->host, "lighthouse.local") == 0 ||
           strcmp(request->host, "lighthouse") == 0;
}

static int route_equal(const char *path, const char *route)
{
    size_t route_size = strlen(route);

    return strncmp(path, route, route_size) == 0 &&
           (path[route_size] == '\0' || path[route_size] == '?');
}

static int route_under(const char *path, const char *route)
{
    size_t route_size = strlen(route);

    return strncmp(path, route, route_size) == 0 &&
           (path[route_size] == '\0' || path[route_size] == '?' ||
            path[route_size] == '/');
}

static int hex_value(unsigned char value)
{
    if (value >= (unsigned char)'0' && value <= (unsigned char)'9') {
        return (int)(value - (unsigned char)'0');
    }
    if (value >= (unsigned char)'a' && value <= (unsigned char)'f') {
        return (int)(value - (unsigned char)'a') + 10;
    }
    if (value >= (unsigned char)'A' && value <= (unsigned char)'F') {
        return (int)(value - (unsigned char)'A') + 10;
    }
    return -1;
}

/*
 * Returns 1 when found, 0 when absent, and -1 when malformed or too large.
 */
static int query_parameter(const char *path, const char *name, char *output,
                           size_t capacity)
{
    const char *cursor = strchr(path, '?');
    size_t name_size = strlen(name);

    if (capacity == 0u) {
        return -1;
    }
    output[0] = '\0';
    if (cursor == NULL) {
        return 0;
    }
    ++cursor;
    while (*cursor != '\0') {
        const char *key = cursor;
        const char *equals;
        const char *end = strchr(cursor, '&');
        size_t key_size;

        if (end == NULL) {
            end = cursor + strlen(cursor);
        }
        equals = memchr(cursor, '=', (size_t)(end - cursor));
        if (equals == NULL) {
            key_size = (size_t)(end - key);
        } else {
            key_size = (size_t)(equals - key);
        }
        if (key_size == name_size &&
            memcmp(key, name, name_size) == 0) {
            const char *value = equals == NULL ? end : equals + 1;
            size_t used = 0u;

            while (value < end) {
                unsigned char decoded;

                if (*value == '+') {
                    decoded = (unsigned char)' ';
                    ++value;
                } else if (*value == '%') {
                    int high;
                    int low;

                    if (end - value < 3) {
                        return -1;
                    }
                    high = hex_value((unsigned char)value[1]);
                    low = hex_value((unsigned char)value[2]);
                    if (high < 0 || low < 0) {
                        return -1;
                    }
                    decoded = (unsigned char)((high << 4) | low);
                    value += 3;
                } else {
                    decoded = (unsigned char)*value++;
                }
                if (decoded == 0u || decoded == 127u ||
                    (decoded < 32u && decoded != (unsigned char)'\t') ||
                    used + 1u >= capacity) {
                    return -1;
                }
                output[used++] = (char)decoded;
            }
            output[used] = '\0';
            return 1;
        }
        cursor = *end == '&' ? end + 1 : end;
    }
    return 0;
}

static int parse_identifier(const char *path, uint64_t *identifier)
{
    char value[32];
    char *end = NULL;
    unsigned long long parsed;

    if (query_parameter(path, "id", value, sizeof(value)) != 1) {
        return -1;
    }
    errno = 0;
    parsed = strtoull(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0' || parsed == 0u) {
        return -1;
    }
    *identifier = (uint64_t)parsed;
    return 0;
}

static void send_unauthorized(int fd, int head_only)
{
    char page[4096];
    size_t needed = lh_ui_render_error(
        page, sizeof(page), 401u, "Authentication required",
        "Use a Lighthouse user name and password for this private area.",
        LH_VERSION);
    size_t size = needed < sizeof(page) ? needed : sizeof(page) - 1u;

    (void)send_response(
        fd, 401u, "text/html; charset=us-ascii",
        (const unsigned char *)page, size, head_only, "LOCAL",
        "WWW-Authenticate: Basic realm=\"Lighthouse 96\"\r\n");
}

/*
 * Returns 1 for a verified user, 0 when no credentials were sent, and -1 for
 * invalid credentials. Password bytes are cleared before returning.
 */
static int authenticate_local(const lh_server *server,
                              const lh_http_request_t *request,
                              lh_auth_user *user)
{
    const char *authorization =
        lh_http_get_header(request, "Authorization");
    char username[LH_AUTH_MAX_USERNAME_BYTES + 1u];
    char password[LH_AUTH_MAX_PASSWORD_BYTES + 1u];
    lh_auth_result result;

    if (authorization == NULL) {
        return 0;
    }
    (void)memset(password, 0, sizeof(password));
    result = lh_auth_decode_basic(authorization, username, sizeof(username),
                                  password, sizeof(password));
    if (result == LH_AUTH_OK) {
        result = lh_auth_verify(server->auth, username, password, user);
    }
    (void)memset(password, 0, sizeof(password));
    return result == LH_AUTH_OK ? 1 : -1;
}

static uint32_t visibility_for_user(const lh_auth_user *user)
{
    uint32_t mask = LH_INDEX_VISIBILITY_PUBLIC;

    if (user != NULL) {
        mask |= (uint32_t)(user->group_mask & UINT64_C(0x7ffffffe));
        if (user->administrator) {
            mask |= LH_INDEX_VISIBILITY_ADMIN;
        }
    }
    return mask;
}

static const char *document_type_name(lh_index_document_type type)
{
    switch (type) {
    case LH_INDEX_DOCUMENT_WEB:
        return "web";
    case LH_INDEX_DOCUMENT_MAIL:
        return "mail";
    case LH_INDEX_DOCUMENT_NEWS:
        return "news";
    default:
        return "document";
    }
}

static void index_response(lh_server *server, const char *url,
                           const char *content_type,
                           const unsigned char *body, size_t body_size,
                           int64_t timestamp)
{
    lh_index_document document;
    char *text;
    size_t capacity = body_size + 1u;
    lh_html_document html;
    const char *title = url;

    if (strncmp(content_type, "text/html", 9u) != 0 &&
        strncmp(content_type, "text/plain", 10u) != 0) {
        return;
    }
    if (capacity > LH_INDEX_TEXT_LIMIT + 1u) {
        capacity = LH_INDEX_TEXT_LIMIT + 1u;
    }
    text = malloc(capacity);
    if (text == NULL) {
        return;
    }
    if (strncmp(content_type, "text/html", 9u) == 0) {
        if (lh_html_extract(body,
                            body_size < LH_INDEX_TEXT_LIMIT ?
                                body_size : LH_INDEX_TEXT_LIMIT,
                            text, capacity, &html) != 0) {
            free(text);
            return;
        }
        if (html.title[0] != '\0') {
            title = html.title;
        }
    } else {
        size_t copied = body_size < capacity - 1u ?
                            body_size : capacity - 1u;

        (void)memcpy(text, body, copied);
        text[copied] = '\0';
    }
    (void)memset(&document, 0, sizeof(document));
    document.id = lh_cache_url_hash(url);
    if (document.id == 0u) {
        document.id = 1u;
    }
    document.visibility_mask = LH_INDEX_VISIBILITY_PUBLIC;
    document.type = LH_INDEX_DOCUMENT_WEB;
    document.url = url;
    document.title = title;
    document.body = text;
    document.timestamp = timestamp;
    (void)lh_index_upsert(server->index, &document);
    free(text);
}

static int request_for_absolute_url(const char *url,
                                    lh_http_request_t *request)
{
    char wire[LH_HTTP_MAX_HEADER_BYTES];
    int count = snprintf(wire, sizeof(wire), "GET %s HTTP/1.0\r\n\r\n",
                         url);

    if (count < 0 || (size_t)count >= sizeof(wire)) {
        return -1;
    }
    return lh_http_parse_request(wire, (size_t)count, request) ==
                   LH_HTTP_OK ?
               0 : -1;
}

static void process_one_due_subscription(lh_server *server)
{
    lh_watch_subscription due;
    lh_http_request_t request;
    lh_origin_response origin;
    lh_watch_fetch_result fetch;
    lh_watch_change change;
    char user[LH_WATCH_MAX_USER_BYTES + 1u];
    char url[LH_WATCH_MAX_URL_BYTES + 1u];
    char previous_modified[LH_WATCH_MAX_LAST_MODIFIED_BYTES + 1u];
    char *text = NULL;
    char title[LH_WATCH_MAX_TITLE_BYTES + 1u];
    int64_t now = unix_now();
    int fetched;

    if (now == server->last_watch_poll) {
        return;
    }
    server->last_watch_poll = now;
    if (lh_watch_list_due_admin(server->watch, now, &due, 1u) == 0u) {
        return;
    }
    if (due.user_id == NULL || due.url == NULL ||
        due.last_modified == NULL ||
        strlen(due.user_id) > LH_WATCH_MAX_USER_BYTES ||
        strlen(due.url) > LH_WATCH_MAX_URL_BYTES ||
        strlen(due.last_modified) > LH_WATCH_MAX_LAST_MODIFIED_BYTES) {
        return;
    }
    (void)memcpy(user, due.user_id, strlen(due.user_id) + 1u);
    (void)memcpy(url, due.url, strlen(due.url) + 1u);
    (void)memcpy(previous_modified, due.last_modified,
                 strlen(due.last_modified) + 1u);
    if (request_for_absolute_url(url, &request) != 0) {
        (void)memset(&fetch, 0, sizeof(fetch));
        fetch.kind = LH_WATCH_FETCH_FAILED;
        (void)lh_watch_record_fetch(server->watch, user, due.id, now,
                                    &fetch, &change);
        return;
    }
    if (previous_modified[0] != '\0' &&
        request.header_count < LH_HTTP_MAX_HEADERS) {
        lh_http_header_t *header =
            &request.headers[request.header_count++];

        (void)memcpy(header->name, "If-Modified-Since",
                     sizeof("If-Modified-Since"));
        (void)memcpy(header->value, previous_modified,
                     strlen(previous_modified) + 1u);
    }
    ++server->upstream_requests;
    fetched = fetch_origin(&request, server->config.max_object_bytes,
                           server->config.upstream_timeout_seconds, &origin);
    (void)memset(&fetch, 0, sizeof(fetch));
    title[0] = '\0';
    if (fetched != 0) {
        fetch.kind = LH_WATCH_FETCH_FAILED;
    } else if (origin.status_code == 304) {
        fetch.kind = LH_WATCH_FETCH_NOT_MODIFIED;
        fetch.last_modified = previous_modified;
    } else if (origin.status_code == 200 &&
               (strncmp(origin.content_type, "text/html", 9u) == 0 ||
                strncmp(origin.content_type, "text/plain", 10u) == 0)) {
        size_t capacity = origin.body_size + 1u;

        if (capacity > LH_WATCH_MAX_TEXT_BYTES + 1u) {
            capacity = LH_WATCH_MAX_TEXT_BYTES + 1u;
        }
        text = malloc(capacity);
        if (text == NULL) {
            fetch.kind = LH_WATCH_FETCH_FAILED;
        } else if (strncmp(origin.content_type, "text/html", 9u) == 0) {
            lh_html_document html;

            if (lh_html_extract(
                    origin.body,
                    origin.body_size < LH_WATCH_MAX_TEXT_BYTES ?
                        origin.body_size : LH_WATCH_MAX_TEXT_BYTES,
                    text, capacity, &html) != 0) {
                fetch.kind = LH_WATCH_FETCH_FAILED;
            } else {
                (void)memcpy(title, html.title, strlen(html.title) + 1u);
                fetch.kind = LH_WATCH_FETCH_CONTENT;
            }
        } else {
            size_t copied = origin.body_size < capacity - 1u ?
                                origin.body_size : capacity - 1u;

            (void)memcpy(text, origin.body, copied);
            text[copied] = '\0';
            fetch.kind = LH_WATCH_FETCH_CONTENT;
        }
        if (fetch.kind == LH_WATCH_FETCH_CONTENT) {
            lh_cache_response response;
            lh_cache_namespace name_space;
            lh_cache_validators validators;

            fetch.last_modified = origin.last_modified[0] != '\0' ?
                                      origin.last_modified :
                                      previous_modified;
            fetch.title = title;
            fetch.body_hash =
                lh_cache_content_hash(origin.body, origin.body_size);
            fetch.text = text;
            response.status_code = origin.status_code;
            response.content_type = origin.content_type;
            response.body = origin.body;
            response.body_size = origin.body_size;
            response.stored_at = now;
            if (server->config.default_ttl_seconds >
                (uint64_t)(INT64_MAX - now)) {
                response.expires_at = INT64_MAX;
            } else {
                response.expires_at =
                    now +
                    (int64_t)server->config.default_ttl_seconds;
            }
            name_space.scope = LH_CACHE_SCOPE_PUBLIC;
            name_space.identity = NULL;
            validators.etag = origin.etag;
            validators.last_modified = origin.last_modified;
            (void)lh_cache_store_scoped(server->cache, &name_space, url,
                                        &response, &validators);
            index_response(server, url, origin.content_type, origin.body,
                           origin.body_size, now);
        }
    } else {
        fetch.kind = LH_WATCH_FETCH_FAILED;
    }
    (void)lh_watch_record_fetch(server->watch, user, due.id, now,
                                &fetch, &change);
    free(text);
    free(origin.body);
}

static void serve_home(lh_server *server, int fd, int head_only)
{
    char page[LH_UI_HOME_MAX_BYTES + 1u];
    lh_ui_status status;
    lh_cache_stats cache_stats;
    size_t needed;

    lh_cache_get_stats(server->cache, &cache_stats);
    (void)memset(&status, 0, sizeof(status));
    status.connected = 1;
    status.request_count = server->requests;
    status.cache_hit_count = cache_stats.hits;
    status.cache_miss_count = cache_stats.misses;
    status.external_request_count = server->upstream_requests;
    status.saved_bytes = server->saved_bytes;
    status.cache_used_bytes = cache_stats.disk_usage_bytes;
    status.cache_capacity_bytes = server->config.cache_capacity_bytes;
    status.startup_time = (uint64_t)server->started_at;
    status.version = LH_VERSION;
    needed = lh_ui_render_home(page, sizeof(page), &status);
    if (needed > LH_UI_HOME_MAX_BYTES) {
        send_error(fd, 500u, "The status page exceeded its size budget.",
                   head_only);
        return;
    }
    (void)send_response(fd, 200u, "text/html; charset=us-ascii",
                        (const unsigned char *)page, needed, head_only,
                        "LOCAL", NULL);
}

static void send_rendered_page(int fd, int head_only, const char *page,
                               size_t needed, size_t capacity)
{
    size_t size = needed < capacity ? needed : capacity - 1u;

    (void)send_response(fd, 200u, "text/html; charset=us-ascii",
                        (const unsigned char *)page, size, head_only,
                        "LOCAL", NULL);
}

static void serve_search(lh_server *server, int fd,
                         const lh_http_request_t *request,
                         const lh_auth_user *user, int head_only)
{
    char query[LH_INDEX_MAX_QUERY_BYTES + 1u];
    char page[LH_UI_PAGE_MAX_BYTES + 1u];
    lh_ui_search_item items[LH_WEB_RESULT_LIMIT * 2u];
    char explanations[LH_WEB_RESULT_LIMIT * 2u][240];
    char mail_urls[LH_WEB_RESULT_LIMIT][64];
    lh_index_result_set results;
    lh_index_query index_query;
    size_t item_count = 0u;
    size_t total_count = 0u;
    size_t index;
    int query_result = query_parameter(request->path, "q", query,
                                       sizeof(query));

    (void)memset(&results, 0, sizeof(results));
    (void)memset(items, 0, sizeof(items));
    if (query_result < 0) {
        send_error(fd, 400u, "The search query is malformed.", head_only);
        return;
    }
    if (query_result == 1 && query[0] != '\0') {
        (void)memset(&index_query, 0, sizeof(index_query));
        index_query.query = query;
        index_query.visibility_mask = visibility_for_user(user);
        index_query.type_mask = LH_INDEX_TYPE_ALL;
        index_query.limit = LH_WEB_RESULT_LIMIT;
        index_query.now = unix_now();
        if (lh_index_search(server->index, &index_query, &results) !=
            LH_INDEX_OK) {
            send_error(fd, 500u, "The search index could not answer.",
                       head_only);
            return;
        }
        total_count = results.count;
        for (index = 0u;
             index < results.count &&
             item_count < LH_WEB_RESULT_LIMIT * 2u;
             ++index) {
            const lh_index_result *result = &results.items[index];
            double scaled = result->score * 1000.0;
            int count;

            if (scaled > (double)INT32_MAX) {
                scaled = (double)INT32_MAX;
            } else if (scaled < (double)INT32_MIN) {
                scaled = (double)INT32_MIN;
            }
            count = snprintf(
                explanations[item_count], sizeof(explanations[item_count]),
                "text %.2f; phrase %.2f; fresh %.2f; links %.2f; "
                "community %.2f%s",
                result->explanation.text_score,
                result->explanation.phrase_bonus,
                result->explanation.freshness_boost,
                result->explanation.link_boost,
                result->explanation.community_boost,
                result->duplicate_count > 0u ? "; duplicates folded" : "");
            if (count < 0 ||
                (size_t)count >= sizeof(explanations[item_count])) {
                explanations[item_count][0] = '\0';
            }
            items[item_count].title = result->title;
            items[item_count].url = result->url;
            items[item_count].source_type =
                document_type_name(result->type);
            items[item_count].explanation = explanations[item_count];
            items[item_count].score_milli = (int32_t)scaled;
            items[item_count].cached =
                result->type == LH_INDEX_DOCUMENT_WEB;
            ++item_count;
        }

        if (user != NULL && item_count < LH_WEB_RESULT_LIMIT * 2u) {
            lh_mail_store *mail = mailbox_for_user(server, user);

            if (mail != NULL) {
                lh_mail_search_hit hits[LH_WEB_RESULT_LIMIT];
                size_t matches =
                    lh_mail_search(mail, query, hits, LH_WEB_RESULT_LIMIT);
                size_t available = matches < LH_WEB_RESULT_LIMIT ?
                                       matches : LH_WEB_RESULT_LIMIT;

                total_count += matches;
                for (index = 0u; index < available &&
                                 item_count < LH_WEB_RESULT_LIMIT * 2u;
                     ++index) {
                    int count = snprintf(mail_urls[index],
                                         sizeof(mail_urls[index]),
                                         "/mail/view?id=%" PRIu64,
                                         hits[index].id);

                    if (count < 0 ||
                        (size_t)count >= sizeof(mail_urls[index])) {
                        continue;
                    }
                    items[item_count].title = hits[index].subject;
                    items[item_count].url = mail_urls[index];
                    items[item_count].source_type = "mail";
                    items[item_count].explanation =
                        "private mail subject, sender, or body matched";
                    items[item_count].score_milli =
                        INT32_C(1000) - (int32_t)index;
                    items[item_count].cached = 1;
                    ++item_count;
                }
            }
        }
    } else {
        query[0] = '\0';
    }

    {
        size_t needed = lh_ui_render_search(
            page, sizeof(page), query, items, item_count, total_count,
            user != NULL ? user->username : "public", LH_VERSION);
        send_rendered_page(fd, head_only, page, needed, sizeof(page));
    }
    lh_index_result_set_free(&results);
}

static const char *watch_interval_name(lh_watch_interval interval)
{
    switch (interval) {
    case LH_WATCH_IMMEDIATE:
        return "immediate";
    case LH_WATCH_DAILY:
        return "daily";
    case LH_WATCH_WEEKLY:
        return "weekly";
    default:
        return "unknown";
    }
}

static int canonicalize_subscription_url(const char *input, char *output,
                                         size_t capacity)
{
    char request_text[LH_HTTP_MAX_HEADER_BYTES];
    lh_http_request_t parsed;
    int count = snprintf(request_text, sizeof(request_text),
                         "GET %s HTTP/1.0\r\n\r\n", input);

    if (count < 0 || (size_t)count >= sizeof(request_text) ||
        lh_http_parse_request(request_text, (size_t)count, &parsed) !=
            LH_HTTP_OK) {
        return -1;
    }
    return build_canonical_url(&parsed, output, capacity);
}

static void render_subscriptions(lh_server *server, int fd,
                                 const lh_auth_user *user,
                                 const char *notice, int head_only)
{
    lh_watch_subscription subscriptions[LH_WEB_LIST_LIMIT];
    lh_ui_subscription_item items[LH_WEB_LIST_LIMIT];
    char page[LH_UI_PAGE_MAX_BYTES + 1u];
    size_t total = lh_watch_list(server->watch, user->username,
                                 subscriptions, LH_WEB_LIST_LIMIT);
    size_t count = total < LH_WEB_LIST_LIMIT ? total : LH_WEB_LIST_LIMIT;
    size_t index;
    size_t needed;

    for (index = 0u; index < count; ++index) {
        items[index].id = subscriptions[index].id;
        items[index].url = subscriptions[index].url;
        items[index].interval =
            watch_interval_name(subscriptions[index].interval);
        items[index].next_due = subscriptions[index].next_due;
        items[index].last_checked = subscriptions[index].last_checked;
        items[index].last_title = subscriptions[index].last_title;
    }
    needed = lh_ui_render_subscriptions(
        page, sizeof(page), items, count, user->username, notice, LH_VERSION);
    send_rendered_page(fd, head_only, page, needed, sizeof(page));
}

static void serve_subscriptions(lh_server *server, int fd,
                                const lh_http_request_t *request,
                                const lh_auth_user *user, int head_only)
{
    if (route_equal(request->path, "/subscriptions/add")) {
        char input[LH_WATCH_MAX_URL_BYTES + 1u];
        char canonical[LH_WATCH_MAX_URL_BYTES + 1u];
        char interval_text[24];
        lh_watch_interval interval = LH_WATCH_DAILY;
        uint64_t identifier;

        if (query_parameter(request->path, "url", input, sizeof(input)) != 1 ||
            query_parameter(request->path, "interval", interval_text,
                            sizeof(interval_text)) < 0 ||
            canonicalize_subscription_url(input, canonical,
                                          sizeof(canonical)) != 0) {
            send_error(fd, 400u, "The subscription URL is invalid.",
                       head_only);
            return;
        }
        if (strcmp(interval_text, "immediate") == 0) {
            interval = LH_WATCH_IMMEDIATE;
        } else if (strcmp(interval_text, "weekly") == 0) {
            interval = LH_WATCH_WEEKLY;
        }
        if (lh_watch_add(server->watch, user->username, canonical, interval,
                         unix_now(), &identifier) != LH_WATCH_OK) {
            render_subscriptions(server, fd, user,
                                 "The page was already subscribed or the "
                                 "subscription limit was reached.",
                                 head_only);
            return;
        }
        render_subscriptions(server, fd, user, "Subscription added.",
                             head_only);
        return;
    }
    if (route_equal(request->path, "/subscriptions/remove")) {
        uint64_t identifier;

        if (parse_identifier(request->path, &identifier) != 0 ||
            lh_watch_remove(server->watch, user->username, identifier) !=
                LH_WATCH_OK) {
            send_error(fd, 400u, "The subscription could not be removed.",
                       head_only);
            return;
        }
        render_subscriptions(server, fd, user, "Subscription removed.",
                             head_only);
        return;
    }
    render_subscriptions(server, fd, user, NULL, head_only);
}

static void render_mailbox(lh_server *server, int fd,
                           const lh_auth_user *user, const char *query,
                           int head_only)
{
    lh_mail_store *mail = mailbox_for_user(server, user);
    lh_ui_mail_item items[LH_WEB_LIST_LIMIT];
    lh_mail_message messages[LH_WEB_LIST_LIMIT];
    lh_mail_summary summaries[LH_WEB_LIST_LIMIT];
    char page[LH_UI_PAGE_MAX_BYTES + 1u];
    size_t total = 0u;
    size_t count = 0u;
    size_t index;
    size_t needed;

    (void)memset(messages, 0, sizeof(messages));
    if (mail == NULL) {
        send_error(fd, 500u, "The private mailbox could not be opened.",
                   head_only);
        return;
    }
    if (query != NULL && query[0] != '\0') {
        lh_mail_search_hit hits[LH_WEB_LIST_LIMIT];

        total = lh_mail_search(mail, query, hits, LH_WEB_LIST_LIMIT);
        count = total < LH_WEB_LIST_LIMIT ? total : LH_WEB_LIST_LIMIT;
        for (index = 0u; index < count; ++index) {
            if (lh_mail_get(mail, hits[index].id, &messages[index]) != 1) {
                break;
            }
            items[index].id = messages[index].id;
            items[index].thread_id = messages[index].thread_id;
            items[index].received_at = messages[index].received_at;
            items[index].from = messages[index].from;
            items[index].subject = messages[index].subject;
            items[index].quarantined = messages[index].quarantined;
            items[index].spam_score = messages[index].spam_score;
        }
        count = index;
    } else {
        total = lh_mail_list(mail, 0, summaries, LH_WEB_LIST_LIMIT);
        count = total < LH_WEB_LIST_LIMIT ? total : LH_WEB_LIST_LIMIT;
        for (index = 0u; index < count; ++index) {
            items[index].id = summaries[index].id;
            items[index].thread_id = summaries[index].thread_id;
            items[index].received_at = summaries[index].received_at;
            items[index].from = summaries[index].from;
            items[index].subject = summaries[index].subject;
            items[index].quarantined = summaries[index].quarantined;
            items[index].spam_score = summaries[index].spam_score;
        }
    }
    needed = lh_ui_render_mailbox(
        page, sizeof(page), items, count, total, user->username,
        query != NULL ? query : "", LH_VERSION);
    send_rendered_page(fd, head_only, page, needed, sizeof(page));
    for (index = 0u; index < count; ++index) {
        lh_mail_message_free(&messages[index]);
    }
}

static void serve_mail(lh_server *server, int fd,
                       const lh_http_request_t *request,
                       const lh_auth_user *user, int head_only)
{
    lh_mail_store *mail = mailbox_for_user(server, user);
    uint64_t identifier;

    if (mail == NULL) {
        send_error(fd, 500u, "The private mailbox could not be opened.",
                   head_only);
        return;
    }
    if (route_equal(request->path, "/mail/view")) {
        lh_mail_message message;
        char page[LH_UI_PAGE_MAX_BYTES + 1u];
        size_t needed;

        if (parse_identifier(request->path, &identifier) != 0 ||
            lh_mail_get(mail, identifier, &message) != 1) {
            send_error(fd, 404u, "The requested message was not found.",
                       head_only);
            return;
        }
        needed = lh_ui_render_message(
            page, sizeof(page), message.id, message.from, message.to,
            message.subject, message.date, message.plain_body,
            message.quarantined, message.spam_score,
            message.spam_explanation, LH_VERSION);
        send_rendered_page(fd, head_only, page, needed, sizeof(page));
        lh_mail_message_free(&message);
        return;
    }
    if (route_equal(request->path, "/mail/delete") ||
        route_equal(request->path, "/mail/spam") ||
        route_equal(request->path, "/mail/not-spam")) {
        int action_result;

        if (parse_identifier(request->path, &identifier) != 0) {
            send_error(fd, 400u, "The message identifier is invalid.",
                       head_only);
            return;
        }
        if (route_equal(request->path, "/mail/delete")) {
            action_result = lh_mail_delete(mail, identifier);
        } else if (route_equal(request->path, "/mail/spam")) {
            action_result = lh_mail_mark_spam(mail, identifier);
        } else {
            action_result = lh_mail_correct_spam(mail, identifier);
        }
        if (action_result != 0) {
            send_error(fd, 404u, "The message action could not be applied.",
                       head_only);
            return;
        }
        render_mailbox(server, fd, user, NULL, head_only);
        return;
    }
    {
        char query[256];
        int result = query_parameter(request->path, "q", query,
                                     sizeof(query));

        if (result < 0) {
            send_error(fd, 400u, "The mail query is malformed.", head_only);
            return;
        }
        render_mailbox(server, fd, user, result == 1 ? query : NULL,
                       head_only);
    }
}

static void serve_packs(lh_server *server, int fd,
                        const lh_http_request_t *request,
                        const lh_auth_user *user, int head_only)
{
    char query[LH_INDEX_MAX_QUERY_BYTES + 1u];
    char page[LH_UI_PAGE_MAX_BYTES + 1u];
    int query_result = query_parameter(request->path, "q", query,
                                       sizeof(query));

    if (query_result < 0) {
        send_error(fd, 400u, "The pack topic is malformed.", head_only);
        return;
    }
    if (query_result == 0 || query[0] == '\0') {
        size_t needed = lh_ui_render_pack_report(
            page, sizeof(page), user->username, 0u, 0u, 0u, 0u, NULL,
            LH_VERSION);
        send_rendered_page(fd, head_only, page, needed, sizeof(page));
        return;
    }
    {
        lh_index_query search;
        lh_index_result_set results;
        lh_cache_entry entries[LH_WEB_RESULT_LIMIT];
        lh_pack_document documents[LH_WEB_RESULT_LIMIT];
        lh_pack_options options;
        lh_pack_stats stats;
        char pack_root[1400];
        char pack_path[1500];
        size_t document_count = 0u;
        size_t index;
        size_t needed;

        (void)memset(&search, 0, sizeof(search));
        (void)memset(&results, 0, sizeof(results));
        (void)memset(entries, 0, sizeof(entries));
        search.query = query;
        search.visibility_mask = visibility_for_user(user);
        search.type_mask = LH_INDEX_TYPE_WEB;
        search.limit = LH_WEB_RESULT_LIMIT;
        search.now = unix_now();
        if (lh_index_search(server->index, &search, &results) !=
            LH_INDEX_OK) {
            send_error(fd, 500u, "The pack search failed.", head_only);
            return;
        }
        for (index = 0u; index < results.count; ++index) {
            if (lh_cache_lookup(server->cache, results.items[index].url,
                                unix_now(), &entries[document_count]) ==
                LH_CACHE_HIT) {
                documents[document_count].source_url =
                    results.items[index].url;
                documents[document_count].title =
                    results.items[index].title;
                documents[document_count].content_type =
                    entries[document_count].content_type;
                documents[document_count].data =
                    entries[document_count].body;
                documents[document_count].size =
                    entries[document_count].body_size;
                documents[document_count].fetched_at =
                    entries[document_count].stored_at;
                ++document_count;
            }
        }
        if (format_state_path(server, "packs", pack_root,
                              sizeof(pack_root)) != 0) {
            send_error(fd, 500u, "The pack path is too long.", head_only);
            goto pack_cleanup;
        }
        options.root = pack_root;
        options.user_id = user->username;
        options.volume_bytes = LH_PACK_DEFAULT_VOLUME_BYTES;
        if (lh_pack_build(&options, documents, document_count, &stats) !=
            LH_PACK_OK) {
            send_error(fd, 500u, "The offline pack could not be built.",
                       head_only);
            goto pack_cleanup;
        }
        if (snprintf(pack_path, sizeof(pack_path), "%s/%s/index.html",
                     pack_root, user->username) < 0) {
            pack_path[0] = '\0';
        }
        needed = lh_ui_render_pack_report(
            page, sizeof(page), user->username, stats.documents,
            stats.volumes, stats.bytes_written, stats.logical_bytes,
            pack_path, LH_VERSION);
        send_rendered_page(fd, head_only, page, needed, sizeof(page));

pack_cleanup:
        for (index = 0u; index < document_count; ++index) {
            lh_cache_entry_free(&entries[index]);
        }
        lh_index_result_set_free(&results);
    }
}

static void serve_admin(lh_server *server, int fd,
                        const lh_auth_user *user, int head_only)
{
    char page[LH_UI_PAGE_MAX_BYTES + 1u];
    lh_ui_status status;
    lh_cache_stats cache_stats;
    lh_watch_stats watch_stats;
    lh_index_stats index_stats;
    size_t users;
    size_t needed;

    if (!user->administrator) {
        send_error(fd, 404u, "The requested page was not found.", head_only);
        return;
    }
    lh_cache_get_stats(server->cache, &cache_stats);
    lh_watch_get_stats(server->watch, &watch_stats);
    lh_index_get_stats(server->index, &index_stats);
    users = lh_auth_list(server->auth, NULL, 0u);
    (void)memset(&status, 0, sizeof(status));
    status.connected = 1;
    status.request_count = server->requests;
    status.cache_hit_count = cache_stats.hits;
    status.cache_miss_count = cache_stats.misses;
    status.external_request_count = server->upstream_requests;
    status.saved_bytes = server->saved_bytes;
    status.cache_used_bytes = cache_stats.disk_usage_bytes;
    status.cache_capacity_bytes = server->config.cache_capacity_bytes;
    status.startup_time = (uint64_t)server->started_at;
    status.version = LH_VERSION;
    needed = lh_ui_render_admin(
        page, sizeof(page), &status, users, watch_stats.active_subscriptions,
        index_stats.live_documents, 0u, LH_VERSION);
    send_rendered_page(fd, head_only, page, needed, sizeof(page));
}

static void serve_local(lh_server *server, int fd,
                        const lh_http_request_t *request, int head_only)
{
    lh_auth_user user;
    int authentication = authenticate_local(server, request, &user);
    const lh_auth_user *optional_user =
        authentication == 1 ? &user : NULL;
    int private_route =
        route_under(request->path, "/subscriptions") ||
        route_under(request->path, "/mail") ||
        route_under(request->path, "/packs") ||
        route_under(request->path, "/admin");

    if (authentication < 0 || (private_route && authentication != 1)) {
        send_unauthorized(fd, head_only);
        return;
    }
    if (strcmp(request->path, "/") == 0) {
        serve_home(server, fd, head_only);
    } else if (route_equal(request->path, "/search")) {
        serve_search(server, fd, request, optional_user, head_only);
    } else if (route_under(request->path, "/subscriptions")) {
        serve_subscriptions(server, fd, request, &user, head_only);
    } else if (route_under(request->path, "/mail")) {
        serve_mail(server, fd, request, &user, head_only);
    } else if (route_under(request->path, "/packs")) {
        serve_packs(server, fd, request, &user, head_only);
    } else if (route_under(request->path, "/admin")) {
        serve_admin(server, fd, &user, head_only);
    } else {
        send_error(fd, 404u, "The requested Lighthouse route was not found.",
                   head_only);
    }
}

static void serve_cache_entry(lh_server *server, int fd,
                              const lh_http_request_t *request,
                              const lh_cache_entry *entry,
                              const char *cache_result, int stale)
{
    if (request->method == LH_HTTP_METHOD_GET) {
        server->saved_bytes += (uint64_t)entry->body_size;
    }
    (void)send_response(
        fd, (unsigned int)entry->status_code, entry->content_type, entry->body,
        entry->body_size, request->method == LH_HTTP_METHOD_HEAD, cache_result,
        stale ? "Warning: 110 Lighthouse96 \"Response is stale\"\r\n" : NULL);
}

static void process_request(lh_server *server, int fd, const char *input,
                            size_t input_size)
{
    lh_http_request_t request;
    lh_http_error_t parse_result;
    char canonical[LH_CACHE_MAX_URL_BYTES + 1u];
    lh_cache_entry cached;
    lh_cache_lookup_result lookup;
    lh_origin_response origin;
    int fetch_result;
    int head_only;

    ++server->requests;
    parse_result = lh_http_parse_request(input, input_size, &request);
    if (parse_result != LH_HTTP_OK) {
        unsigned int status =
            parse_result == LH_HTTP_METHOD_NOT_ALLOWED ? 405u : 400u;
        send_error(fd, status, lh_http_strerror(parse_result), 0);
        return;
    }
    head_only = request.method == LH_HTTP_METHOD_HEAD;
    if (request_is_local(server, &request)) {
        serve_local(server, fd, &request, head_only);
        return;
    }
    if (build_canonical_url(&request, canonical, sizeof(canonical)) != 0) {
        send_error(fd, 400u, "The normalized URL is too long.", head_only);
        return;
    }

    (void)memset(&cached, 0, sizeof(cached));
    lookup = lh_cache_lookup(server->cache, canonical, unix_now(), &cached);
    if (lookup == LH_CACHE_HIT) {
        serve_cache_entry(server, fd, &request, &cached, "HIT", 0);
        lh_cache_entry_free(&cached);
        return;
    }

    ++server->upstream_requests;
    fetch_result = fetch_origin(&request, server->config.max_object_bytes,
                                server->config.upstream_timeout_seconds,
                                &origin);
    if (fetch_result != 0) {
        if (lookup == LH_CACHE_STALE) {
            serve_cache_entry(server, fd, &request, &cached, "STALE", 1);
            lh_cache_entry_free(&cached);
            return;
        }
        if (lookup == LH_CACHE_LOOKUP_ERROR) {
            send_error(fd, 500u, "The cache could not be read.", head_only);
        } else if (fetch_result == -2) {
            send_error(fd, 413u,
                       "The origin response exceeds the configured limit.",
                       head_only);
        } else {
            send_error(fd, 502u,
                       "The origin did not return a valid HTTP/1.0 response.",
                       head_only);
        }
        return;
    }

    if (lookup == LH_CACHE_STALE) {
        lh_cache_entry_free(&cached);
    }
    if (request.method == LH_HTTP_METHOD_GET &&
        origin.status_code == 200) {
        lh_cache_response response;
        lh_cache_namespace name_space;
        lh_cache_validators validators;
        int64_t stored_at = unix_now();
        uint64_t ttl = server->config.default_ttl_seconds;

        response.status_code = origin.status_code;
        response.content_type = origin.content_type;
        response.body = origin.body;
        response.body_size = origin.body_size;
        response.stored_at = stored_at;
        if (ttl > (uint64_t)(INT64_MAX - stored_at)) {
            response.expires_at = INT64_MAX;
        } else {
            response.expires_at = stored_at + (int64_t)ttl;
        }
        name_space.scope = LH_CACHE_SCOPE_PUBLIC;
        name_space.identity = NULL;
        validators.etag = origin.etag;
        validators.last_modified = origin.last_modified;
        (void)lh_cache_store_scoped(server->cache, &name_space, canonical,
                                    &response, &validators);
        index_response(server, canonical, origin.content_type, origin.body,
                       origin.body_size, stored_at);
    }
    (void)send_response(fd, (unsigned int)origin.status_code,
                        origin.content_type, origin.body, origin.body_size,
                        head_only, "MISS", NULL);
    free(origin.body);
}

static void close_client(lh_client_slot *slot)
{
    if (slot->fd >= 0) {
        (void)close(slot->fd);
    }
    slot->fd = -1;
    slot->used = 0u;
    slot->last_activity = 0;
}

static lh_client_slot *free_client_slot(lh_server *server)
{
    size_t index;

    for (index = 0; index < LH_MAX_CLIENTS; ++index) {
        if (server->clients[index].fd < 0) {
            return &server->clients[index];
        }
    }
    return NULL;
}

static void accept_clients(lh_server *server)
{
    for (;;) {
        int fd = accept(server->listener, NULL, NULL);
        lh_client_slot *slot;

        if (fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            return;
        }
        if (set_nonblocking(fd) != 0) {
            (void)close(fd);
            continue;
        }
        slot = free_client_slot(server);
        if (slot == NULL) {
            send_error(fd, 503u, "All client slots are busy.", 0);
            (void)close(fd);
            continue;
        }
        slot->fd = fd;
        slot->used = 0u;
        slot->last_activity = unix_now();
    }
}

static void read_client(lh_server *server, lh_client_slot *slot)
{
    ssize_t received;
    size_t header_end = 0u;

    if (slot->used == LH_HTTP_MAX_HEADER_BYTES) {
        send_error(slot->fd, 431u, "The request header is too large.", 0);
        close_client(slot);
        return;
    }
    received = recv(slot->fd, slot->input + slot->used,
                    LH_HTTP_MAX_HEADER_BYTES - slot->used, 0);
    if (received == 0) {
        close_client(slot);
        return;
    }
    if (received < 0) {
        if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
            close_client(slot);
        }
        return;
    }
    slot->used += (size_t)received;
    slot->input[slot->used] = '\0';
    slot->last_activity = unix_now();
    if (find_header_end(slot->input, slot->used, &header_end)) {
        process_request(server, slot->fd, slot->input, header_end);
        close_client(slot);
    } else if (slot->used == LH_HTTP_MAX_HEADER_BYTES) {
        send_error(slot->fd, 431u, "The request header is too large.", 0);
        close_client(slot);
    }
}

static void close_idle_clients(lh_server *server)
{
    int64_t now = unix_now();
    size_t index;

    for (index = 0; index < LH_MAX_CLIENTS; ++index) {
        lh_client_slot *slot = &server->clients[index];

        if (slot->fd >= 0 &&
            now - slot->last_activity >= LH_CLIENT_IDLE_SECONDS) {
            send_error(slot->fd, 400u, "The request header timed out.", 0);
            close_client(slot);
        }
    }
}

static int install_signal_handlers(void)
{
    struct sigaction action;
    struct sigaction ignore;

    (void)memset(&action, 0, sizeof(action));
    action.sa_handler = request_stop;
    (void)sigemptyset(&action.sa_mask);
    (void)memset(&ignore, 0, sizeof(ignore));
    ignore.sa_handler = SIG_IGN;
    (void)sigemptyset(&ignore.sa_mask);

    if (sigaction(SIGINT, &action, NULL) != 0 ||
        sigaction(SIGTERM, &action, NULL) != 0 ||
        sigaction(SIGPIPE, &ignore, NULL) != 0) {
        return -1;
    }
    return 0;
}

int lh_server_run(const lh_server_config *config)
{
    lh_server server;
    lh_cache_options cache_options;
    size_t index;
    int exit_code = -1;

    if (config == NULL || config->listen_address == NULL ||
        config->portal_host == NULL || config->portal_host[0] == '\0' ||
        config->cache_root == NULL || config->state_root == NULL ||
        config->max_object_bytes == 0u ||
        config->upstream_timeout_seconds == 0u) {
        return -1;
    }
    (void)memset(&server, 0, sizeof(server));
    server.config = *config;
    server.listener = -1;
    server.started_at = unix_now();
    for (index = 0; index < LH_MAX_CLIENTS; ++index) {
        server.clients[index].fd = -1;
    }
    cache_options.root = config->cache_root;
    cache_options.max_body_bytes = config->max_object_bytes;
    if (lh_cache_open(&server.cache, &cache_options) != 0) {
        (void)fprintf(stderr, "cannot open cache at %s: %s\n",
                      config->cache_root, strerror(errno));
        return -1;
    }
    if (lh_cache_set_capacity(server.cache,
                              config->cache_capacity_bytes) != 0) {
        (void)fprintf(stderr, "cannot set cache capacity: %s\n",
                      strerror(errno));
        goto cleanup;
    }
    if (open_application_services(&server) != 0) {
        (void)fprintf(stderr,
                      "cannot open application state at %s: %s\n",
                      config->state_root, strerror(errno));
        goto cleanup;
    }
    if (install_signal_handlers() != 0) {
        (void)fprintf(stderr, "cannot install signal handlers: %s\n",
                      strerror(errno));
        goto cleanup;
    }
    server.listener = create_listener(config->listen_address,
                                      config->listen_port);
    if (server.listener < 0) {
        (void)fprintf(stderr, "cannot listen on %s:%" PRIu16 ": %s\n",
                      config->listen_address, config->listen_port,
                      strerror(errno));
        goto cleanup;
    }

    (void)fprintf(stderr,
                  "%s %s listening on %s:%" PRIu16
                  " (cache %s, max object %zu bytes)\n",
                  LH_PRODUCT, LH_VERSION, config->listen_address,
                  config->listen_port, config->cache_root,
                  config->max_object_bytes);

    while (!lh_stop_requested) {
        struct pollfd items[1u + LH_MAX_CLIENTS];
        lh_client_slot *mapping[1u + LH_MAX_CLIENTS];
        nfds_t count = 1u;
        int ready;

        items[0].fd = server.listener;
        items[0].events = POLLIN;
        items[0].revents = 0;
        mapping[0] = NULL;
        for (index = 0; index < LH_MAX_CLIENTS; ++index) {
            if (server.clients[index].fd >= 0) {
                items[count].fd = server.clients[index].fd;
                items[count].events = POLLIN;
                items[count].revents = 0;
                mapping[count] = &server.clients[index];
                ++count;
            }
        }

        ready = poll(items, count, 1000);
        if (ready < 0) {
            if (errno == EINTR) {
                continue;
            }
            (void)fprintf(stderr, "poll failed: %s\n", strerror(errno));
            goto cleanup;
        }
        if (ready > 0 && (items[0].revents & POLLIN) != 0) {
            accept_clients(&server);
        }
        for (index = 1u; index < (size_t)count; ++index) {
            short events = items[index].revents;

            if ((events & POLLIN) != 0) {
                read_client(&server, mapping[index]);
            } else if ((events & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                close_client(mapping[index]);
            }
        }
        close_idle_clients(&server);
        process_one_due_subscription(&server);
    }
    exit_code = 0;

cleanup:
    if (server.listener >= 0) {
        (void)close(server.listener);
    }
    for (index = 0; index < LH_MAX_CLIENTS; ++index) {
        close_client(&server.clients[index]);
    }
    close_application_services(&server);
    lh_cache_close(server.cache);
    return exit_code;
}
