#define _POSIX_C_SOURCE 200809L

#include "lh_mail_protocol.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PROTOCOL_HOSTNAME_BYTES 255U
#define SMTP_MAILBOX_BYTES 320U

typedef struct {
    uint64_t id;
    size_t size;
    int marked_deleted;
} pop3_item;

typedef enum {
    POP3_PENDING_NONE = 0,
    POP3_PENDING_LIST = 1,
    POP3_PENDING_RETRIEVE = 2
} pop3_pending_kind;

struct lh_smtp_session {
    char hostname[PROTOCOL_HOSTNAME_BYTES + 1U];
    char local_recipient[SMTP_MAILBOX_BYTES + 1U];
    char mail_from[SMTP_MAILBOX_BYTES + 1U];
    lh_mail_store *store;
    lh_smtp_delivery_fn delivery;
    void *delivery_context;
    size_t max_message_bytes;
    size_t max_recipients;
    size_t recipient_count;
    unsigned char *message;
    size_t message_size;
    size_t message_capacity;
    lh_smtp_state state;
};

struct lh_pop3_session {
    char hostname[PROTOCOL_HOSTNAME_BYTES + 1U];
    char username[LH_POP3_MAX_USER_BYTES + 1U];
    lh_mail_store *store;
    lh_pop3_verify_fn verify;
    void *verify_context;
    pop3_item *items;
    size_t item_count;
    lh_pop3_state state;
    pop3_pending_kind pending;
    size_t list_cursor;
    lh_mail_message retrieval;
    size_t retrieval_cursor;
    int retrieval_at_line_start;
    size_t terminal_cursor;
};

static size_t bounded_string_size(const char *text, size_t maximum)
{
    const char *end;

    if (text == NULL) {
        return maximum + 1U;
    }
    end = memchr(text, '\0', maximum + 1U);
    return end == NULL ? maximum + 1U : (size_t)(end - text);
}

static int set_reply(char *reply, size_t capacity, const char *text)
{
    size_t size;

    if (reply == NULL || capacity == 0U) {
        errno = EINVAL;
        return -1;
    }
    size = strlen(text);
    if (size + 1U > capacity) {
        errno = EMSGSIZE;
        return -1;
    }
    memcpy(reply, text, size + 1U);
    return 0;
}

static int format_reply(char *reply,
                        size_t capacity,
                        const char *format,
                        const char *text,
                        uint64_t value)
{
    int count;

    if (reply == NULL || capacity == 0U) {
        errno = EINVAL;
        return -1;
    }
    count = snprintf(reply, capacity, format, text, value);
    if (count < 0 || (size_t)count >= capacity) {
        errno = EMSGSIZE;
        return -1;
    }
    return 0;
}

static int ascii_equal_ci(const char *left, const char *right)
{
    size_t left_size = strlen(left);
    size_t right_size = strlen(right);
    size_t i;

    if (left_size != right_size) {
        return 0;
    }
    for (i = 0U; i < left_size; ++i) {
        if (tolower((unsigned char)left[i]) !=
            tolower((unsigned char)right[i])) {
            return 0;
        }
    }
    return 1;
}

static int ascii_prefix_ci(const char *text, const char *prefix)
{
    size_t prefix_size = strlen(prefix);
    size_t i;

    if (strlen(text) < prefix_size) {
        return 0;
    }
    for (i = 0U; i < prefix_size; ++i) {
        if (tolower((unsigned char)text[i]) !=
            tolower((unsigned char)prefix[i])) {
            return 0;
        }
    }
    return 1;
}

static void lowercase(char *text)
{
    while (*text != '\0') {
        *text = (char)tolower((unsigned char)*text);
        ++text;
    }
}

static int safe_atom(const char *text)
{
    const unsigned char *cursor = (const unsigned char *)text;

    if (*cursor == '\0') {
        return 0;
    }
    while (*cursor != '\0') {
        if (*cursor <= 0x20U || *cursor == 0x7fU) {
            return 0;
        }
        ++cursor;
    }
    return 1;
}

static int valid_crlf_line(const void *line, size_t line_size)
{
    const unsigned char *bytes = line;

    return line != NULL && line_size >= 2U &&
           bytes[line_size - 2U] == '\r' &&
           bytes[line_size - 1U] == '\n' &&
           memchr(bytes, '\r', line_size - 2U) == NULL &&
           memchr(bytes, '\n', line_size - 2U) == NULL;
}

static int command_copy(const void *line,
                        size_t line_size,
                        size_t maximum,
                        char *command,
                        size_t command_capacity)
{
    const unsigned char *bytes = line;
    size_t size;

    if (!valid_crlf_line(line, line_size)) {
        errno = EINVAL;
        return -1;
    }
    if (line_size > maximum) {
        return 1;
    }
    size = line_size - 2U;
    if (size + 1U > command_capacity ||
        memchr(bytes, '\0', size) != NULL) {
        return 1;
    }
    memcpy(command, bytes, size);
    command[size] = '\0';
    return 0;
}

static char *split_command(char *line, char **argument_out)
{
    char *cursor = line;

    while (*cursor != '\0' && !isspace((unsigned char)*cursor)) {
        ++cursor;
    }
    if (*cursor == '\0') {
        *argument_out = cursor;
        return line;
    }
    *cursor++ = '\0';
    while (*cursor != '\0' && isspace((unsigned char)*cursor)) {
        ++cursor;
    }
    *argument_out = cursor;
    return line;
}

static int copy_mailbox_path(const char *argument,
                             const char *prefix,
                             int allow_empty,
                             char output[SMTP_MAILBOX_BYTES + 1U])
{
    const char *cursor = argument;
    const char *end;
    size_t size;

    if (!ascii_prefix_ci(cursor, prefix)) {
        return 0;
    }
    cursor += strlen(prefix);
    while (*cursor != '\0' && isspace((unsigned char)*cursor)) {
        ++cursor;
    }
    if (*cursor != '<') {
        return 0;
    }
    ++cursor;
    end = strchr(cursor, '>');
    if (end == NULL) {
        return 0;
    }
    size = (size_t)(end - cursor);
    ++end;
    while (*end != '\0' && isspace((unsigned char)*end)) {
        ++end;
    }
    if (*end != '\0' || (!allow_empty && size == 0U) ||
        size > SMTP_MAILBOX_BYTES ||
        memchr(cursor, '\r', size) != NULL ||
        memchr(cursor, '\n', size) != NULL ||
        memchr(cursor, ' ', size) != NULL ||
        memchr(cursor, '\t', size) != NULL) {
        return 0;
    }
    memcpy(output, cursor, size);
    output[size] = '\0';
    lowercase(output);
    return 1;
}

static void smtp_reset_envelope(lh_smtp_session *session)
{
    session->mail_from[0] = '\0';
    session->recipient_count = 0U;
    session->message_size = 0U;
    if (session->state != LH_SMTP_STATE_GREET &&
        session->state != LH_SMTP_STATE_CLOSED) {
        session->state = LH_SMTP_STATE_READY;
    }
}

static int smtp_append_data(lh_smtp_session *session,
                            const unsigned char *data,
                            size_t size)
{
    size_t required;
    size_t capacity;
    unsigned char *expanded;

    if (size > session->max_message_bytes ||
        session->message_size > session->max_message_bytes - size) {
        return 1;
    }
    required = session->message_size + size;
    if (required > session->message_capacity) {
        capacity = session->message_capacity == 0U ?
                   4096U : session->message_capacity;
        while (capacity < required) {
            if (capacity > session->max_message_bytes / 2U) {
                capacity = session->max_message_bytes;
                break;
            }
            capacity *= 2U;
        }
        expanded = realloc(session->message, capacity);
        if (expanded == NULL) {
            return -1;
        }
        session->message = expanded;
        session->message_capacity = capacity;
    }
    memcpy(session->message + session->message_size, data, size);
    session->message_size += size;
    return 0;
}

static int smtp_bound_delivery(lh_smtp_session *session,
                               int64_t received_at,
                               uint64_t *message_id)
{
    static const unsigned char empty_message[] = "\r\n";
    const unsigned char *raw = session->message;
    size_t raw_size = session->message_size;

    if (raw_size == 0U) {
        raw = empty_message;
        raw_size = sizeof(empty_message) - 1U;
    }
    if (session->delivery != NULL) {
        return session->delivery(session->delivery_context,
                                 session->mail_from,
                                 session->local_recipient,
                                 raw, raw_size, received_at, message_id);
    }
    if (session->store != NULL) {
        lh_mail_receive_result result =
            lh_mail_receive(session->store, raw, raw_size,
                            received_at, message_id);
        return result == LH_MAIL_RECEIVE_OK ? 0 : -1;
    }
    errno = EINVAL;
    return -1;
}

int lh_smtp_open(lh_smtp_session **out,
                 const lh_smtp_options *options,
                 char *reply,
                 size_t reply_capacity)
{
    lh_smtp_session *session;
    size_t hostname_size;
    size_t recipient_size;
    int count;

    if (out == NULL || options == NULL ||
        options->hostname == NULL ||
        options->local_recipient == NULL ||
        (options->delivery == NULL && options->store == NULL) ||
        reply == NULL || reply_capacity == 0U) {
        errno = EINVAL;
        return -1;
    }
    *out = NULL;
    hostname_size = bounded_string_size(options->hostname,
                                        PROTOCOL_HOSTNAME_BYTES);
    recipient_size = bounded_string_size(options->local_recipient,
                                         SMTP_MAILBOX_BYTES);
    if (hostname_size == 0U ||
        hostname_size > PROTOCOL_HOSTNAME_BYTES ||
        recipient_size == 0U ||
        recipient_size > SMTP_MAILBOX_BYTES ||
        !safe_atom(options->hostname) ||
        !safe_atom(options->local_recipient) ||
        options->max_message_bytes > LH_MAIL_MAX_MESSAGE_BYTES ||
        options->max_recipients > LH_SMTP_MAX_RECIPIENTS) {
        errno = EINVAL;
        return -1;
    }
    session = calloc(1U, sizeof(*session));
    if (session == NULL) {
        return -1;
    }
    memcpy(session->hostname, options->hostname, hostname_size + 1U);
    memcpy(session->local_recipient, options->local_recipient,
           recipient_size + 1U);
    lowercase(session->local_recipient);
    session->store = options->store;
    session->delivery = options->delivery;
    session->delivery_context = options->delivery_context;
    session->max_message_bytes =
        options->max_message_bytes == 0U ?
        LH_MAIL_DEFAULT_MESSAGE_BYTES : options->max_message_bytes;
    session->max_recipients =
        options->max_recipients == 0U ?
        LH_SMTP_DEFAULT_RECIPIENTS : options->max_recipients;
    session->state = LH_SMTP_STATE_GREET;
    count = snprintf(reply, reply_capacity, "220 %s Lighthouse96 ready\r\n",
                     session->hostname);
    if (count < 0 || (size_t)count >= reply_capacity) {
        free(session);
        errno = EMSGSIZE;
        return -1;
    }
    *out = session;
    return 0;
}

void lh_smtp_close(lh_smtp_session *session)
{
    if (session == NULL) {
        return;
    }
    free(session->message);
    free(session);
}

static int smtp_feed_data(lh_smtp_session *session,
                          const unsigned char *line,
                          size_t line_size,
                          int64_t received_at,
                          char *reply,
                          size_t reply_capacity,
                          lh_smtp_action *action)
{
    int append_result;

    if (line_size > LH_SMTP_MAX_DATA_LINE_BYTES) {
        session->state = LH_SMTP_STATE_DISCARD_DATA;
        session->message_size = 0U;
        return set_reply(reply, reply_capacity, "");
    }
    if (line_size == 3U && line[0] == '.' &&
        line[1] == '\r' && line[2] == '\n') {
        if (session->state == LH_SMTP_STATE_DISCARD_DATA) {
            smtp_reset_envelope(session);
            return set_reply(reply, reply_capacity,
                             "552 message exceeds fixed limits\r\n");
        }
        if (smtp_bound_delivery(session, received_at,
                                &action->message_id) != 0) {
            smtp_reset_envelope(session);
            return set_reply(reply, reply_capacity,
                             "451 local delivery failed\r\n");
        }
        action->kind = LH_SMTP_ACTION_DELIVERED;
        smtp_reset_envelope(session);
        return set_reply(reply, reply_capacity,
                         "250 message accepted for local delivery\r\n");
    }
    if (session->state == LH_SMTP_STATE_DISCARD_DATA) {
        return set_reply(reply, reply_capacity, "");
    }
    if (line[0] == '.' && line_size >= 4U && line[1] == '.') {
        ++line;
        --line_size;
    }
    append_result = smtp_append_data(session, line, line_size);
    if (append_result == 1) {
        session->state = LH_SMTP_STATE_DISCARD_DATA;
        session->message_size = 0U;
    } else if (append_result < 0) {
        return -1;
    }
    return set_reply(reply, reply_capacity, "");
}

int lh_smtp_feed(lh_smtp_session *session,
                 const void *line,
                 size_t line_size,
                 int64_t received_at,
                 char *reply,
                 size_t reply_capacity,
                 lh_smtp_action *action)
{
    char command_line[LH_SMTP_MAX_COMMAND_LINE_BYTES + 1U];
    char *argument;
    char *command;
    int copy_result;

    if (session == NULL || action == NULL ||
        reply == NULL || reply_capacity == 0U ||
        !valid_crlf_line(line, line_size)) {
        errno = EINVAL;
        return -1;
    }
    action->kind = LH_SMTP_ACTION_NONE;
    action->message_id = 0U;
    if (session->state == LH_SMTP_STATE_CLOSED) {
        return set_reply(reply, reply_capacity,
                         "221 session already closed\r\n");
    }
    if (session->state == LH_SMTP_STATE_DATA ||
        session->state == LH_SMTP_STATE_DISCARD_DATA) {
        return smtp_feed_data(session, line, line_size, received_at,
                              reply, reply_capacity, action);
    }
    copy_result = command_copy(line, line_size,
                               LH_SMTP_MAX_COMMAND_LINE_BYTES,
                               command_line, sizeof(command_line));
    if (copy_result < 0) {
        return -1;
    }
    if (copy_result > 0) {
        return set_reply(reply, reply_capacity,
                         "500 command line too long\r\n");
    }
    command = split_command(command_line, &argument);

    if (ascii_equal_ci(command, "HELO") ||
        ascii_equal_ci(command, "EHLO")) {
        int count;
        if (!safe_atom(argument)) {
            return set_reply(reply, reply_capacity,
                             "501 HELO requires one valid domain\r\n");
        }
        session->state = LH_SMTP_STATE_READY;
        smtp_reset_envelope(session);
        if (ascii_equal_ci(command, "EHLO")) {
            count = snprintf(reply, reply_capacity,
                             "250-%s\r\n250 SIZE %zu\r\n",
                             session->hostname,
                             session->max_message_bytes);
        } else {
            count = snprintf(reply, reply_capacity, "250 %s\r\n",
                             session->hostname);
        }
        if (count < 0 || (size_t)count >= reply_capacity) {
            errno = EMSGSIZE;
            return -1;
        }
        return 0;
    }
    if (ascii_equal_ci(command, "QUIT")) {
        if (argument[0] != '\0') {
            return set_reply(reply, reply_capacity,
                             "501 QUIT takes no arguments\r\n");
        }
        session->state = LH_SMTP_STATE_CLOSED;
        action->kind = LH_SMTP_ACTION_QUIT;
        return set_reply(reply, reply_capacity, "221 closing connection\r\n");
    }
    if (ascii_equal_ci(command, "NOOP")) {
        if (argument[0] != '\0') {
            return set_reply(reply, reply_capacity,
                             "501 NOOP takes no arguments\r\n");
        }
        return set_reply(reply, reply_capacity, "250 OK\r\n");
    }
    if (ascii_equal_ci(command, "RSET")) {
        if (argument[0] != '\0') {
            return set_reply(reply, reply_capacity,
                             "501 RSET takes no arguments\r\n");
        }
        if (session->state == LH_SMTP_STATE_GREET) {
            return set_reply(reply, reply_capacity,
                             "503 send HELO first\r\n");
        }
        smtp_reset_envelope(session);
        return set_reply(reply, reply_capacity, "250 reset\r\n");
    }
    if (ascii_equal_ci(command, "MAIL")) {
        if (session->state == LH_SMTP_STATE_GREET) {
            return set_reply(reply, reply_capacity,
                             "503 send HELO first\r\n");
        }
        if (!copy_mailbox_path(argument, "FROM:", 1,
                               session->mail_from)) {
            return set_reply(reply, reply_capacity,
                             "501 malformed reverse path\r\n");
        }
        session->recipient_count = 0U;
        session->message_size = 0U;
        session->state = LH_SMTP_STATE_MAIL;
        return set_reply(reply, reply_capacity, "250 sender accepted\r\n");
    }
    if (ascii_equal_ci(command, "RCPT")) {
        char recipient[SMTP_MAILBOX_BYTES + 1U];
        if (session->state != LH_SMTP_STATE_MAIL &&
            session->state != LH_SMTP_STATE_RECIPIENT) {
            return set_reply(reply, reply_capacity,
                             "503 need MAIL before RCPT\r\n");
        }
        if (!copy_mailbox_path(argument, "TO:", 0, recipient)) {
            return set_reply(reply, reply_capacity,
                             "501 malformed recipient\r\n");
        }
        if (!ascii_equal_ci(recipient, session->local_recipient)) {
            return set_reply(reply, reply_capacity,
                             "550 relaying denied; recipient is not local\r\n");
        }
        if (session->recipient_count >= session->max_recipients) {
            return set_reply(reply, reply_capacity,
                             "452 too many recipients\r\n");
        }
        ++session->recipient_count;
        session->state = LH_SMTP_STATE_RECIPIENT;
        return set_reply(reply, reply_capacity, "250 recipient accepted\r\n");
    }
    if (ascii_equal_ci(command, "DATA")) {
        if (argument[0] != '\0') {
            return set_reply(reply, reply_capacity,
                             "501 DATA takes no arguments\r\n");
        }
        if (session->state != LH_SMTP_STATE_RECIPIENT ||
            session->recipient_count == 0U) {
            return set_reply(reply, reply_capacity,
                             "503 need RCPT before DATA\r\n");
        }
        session->message_size = 0U;
        session->state = LH_SMTP_STATE_DATA;
        return set_reply(reply, reply_capacity,
                         "354 end data with <CRLF>.<CRLF>\r\n");
    }
    return set_reply(reply, reply_capacity,
                     "500 command not recognized\r\n");
}

lh_smtp_state lh_smtp_get_state(const lh_smtp_session *session)
{
    return session == NULL ? LH_SMTP_STATE_CLOSED : session->state;
}

static void secure_clear(char *data, size_t size)
{
    volatile unsigned char *cursor = (volatile unsigned char *)data;

    while (size != 0U) {
        *cursor++ = 0U;
        --size;
    }
}

static void pop3_clear_maildrop(lh_pop3_session *session)
{
    free(session->items);
    session->items = NULL;
    session->item_count = 0U;
}

static void pop3_clear_pending(lh_pop3_session *session)
{
    if (session->pending == POP3_PENDING_RETRIEVE) {
        lh_mail_message_free(&session->retrieval);
    }
    session->pending = POP3_PENDING_NONE;
    session->list_cursor = 0U;
    session->retrieval_cursor = 0U;
    session->retrieval_at_line_start = 1;
    session->terminal_cursor = 0U;
}

static int pop3_prepare_maildrop(lh_pop3_session *session)
{
    size_t count = lh_mail_list(session->store, 0, NULL, 0U);
    lh_mail_summary *summaries = NULL;
    pop3_item *items = NULL;
    size_t i;

    if (count > SIZE_MAX / sizeof(*summaries) ||
        count > SIZE_MAX / sizeof(*items)) {
        errno = ENOMEM;
        return -1;
    }
    if (count != 0U) {
        summaries = malloc(count * sizeof(*summaries));
        items = calloc(count, sizeof(*items));
        if (summaries == NULL || items == NULL) {
            free(summaries);
            free(items);
            return -1;
        }
        if (lh_mail_list(session->store, 0, summaries, count) != count) {
            free(summaries);
            free(items);
            errno = EIO;
            return -1;
        }
    }
    for (i = 0U; i < count; ++i) {
        lh_mail_message message;
        int get_result =
            lh_mail_get(session->store, summaries[i].id, &message);
        if (get_result != 1) {
            free(summaries);
            free(items);
            return -1;
        }
        items[i].id = summaries[i].id;
        items[i].size = message.raw_size;
        lh_mail_message_free(&message);
    }
    free(summaries);
    pop3_clear_maildrop(session);
    session->items = items;
    session->item_count = count;
    return 0;
}

int lh_pop3_open(lh_pop3_session **out,
                 const lh_pop3_options *options,
                 char *reply,
                 size_t reply_capacity)
{
    lh_pop3_session *session;
    size_t hostname_size;
    int count;

    if (out == NULL || options == NULL ||
        options->hostname == NULL || options->store == NULL ||
        options->verify == NULL ||
        reply == NULL || reply_capacity == 0U) {
        errno = EINVAL;
        return -1;
    }
    *out = NULL;
    hostname_size = bounded_string_size(options->hostname,
                                        PROTOCOL_HOSTNAME_BYTES);
    if (hostname_size == 0U ||
        hostname_size > PROTOCOL_HOSTNAME_BYTES ||
        !safe_atom(options->hostname)) {
        errno = EINVAL;
        return -1;
    }
    session = calloc(1U, sizeof(*session));
    if (session == NULL) {
        return -1;
    }
    memcpy(session->hostname, options->hostname, hostname_size + 1U);
    session->store = options->store;
    session->verify = options->verify;
    session->verify_context = options->verify_context;
    session->state = LH_POP3_STATE_AUTHORIZATION;
    session->retrieval_at_line_start = 1;
    count = snprintf(reply, reply_capacity,
                     "+OK %s Lighthouse96 POP3 ready\r\n",
                     session->hostname);
    if (count < 0 || (size_t)count >= reply_capacity) {
        free(session);
        errno = EMSGSIZE;
        return -1;
    }
    *out = session;
    return 0;
}

void lh_pop3_close(lh_pop3_session *session)
{
    if (session == NULL) {
        return;
    }
    pop3_clear_pending(session);
    pop3_clear_maildrop(session);
    secure_clear(session->username, sizeof(session->username));
    free(session);
}

static int parse_message_number(const char *argument, size_t *index_out)
{
    char *end;
    unsigned long long value;

    if (argument[0] == '\0' || argument[0] == '-' ||
        argument[0] == '+') {
        return 0;
    }
    errno = 0;
    value = strtoull(argument, &end, 10);
    if (errno != 0 || *end != '\0' || value == 0U ||
        value - 1U > SIZE_MAX) {
        return 0;
    }
    *index_out = (size_t)(value - 1U);
    return 1;
}

static void pop3_statistics(const lh_pop3_session *session,
                            size_t *count_out,
                            uint64_t *octets_out)
{
    size_t count = 0U;
    uint64_t octets = 0U;
    size_t i;

    for (i = 0U; i < session->item_count; ++i) {
        if (!session->items[i].marked_deleted) {
            ++count;
            if (UINT64_MAX - octets < session->items[i].size) {
                octets = UINT64_MAX;
            } else {
                octets += (uint64_t)session->items[i].size;
            }
        }
    }
    *count_out = count;
    *octets_out = octets;
}

static int pop3_quit(lh_pop3_session *session,
                     char *reply,
                     size_t reply_capacity,
                     lh_pop3_action *action)
{
    size_t i;
    int failed = 0;

    if (session->state == LH_POP3_STATE_TRANSACTION) {
        for (i = 0U; i < session->item_count; ++i) {
            if (session->items[i].marked_deleted &&
                lh_mail_delete(session->store,
                               session->items[i].id) != 0) {
                failed = 1;
            }
        }
    }
    session->state = LH_POP3_STATE_CLOSED;
    action->kind = LH_POP3_ACTION_QUIT;
    pop3_clear_maildrop(session);
    return set_reply(reply, reply_capacity,
                     failed ?
                     "-ERR some deletions could not be committed\r\n" :
                     "+OK maildrop locked and session closed\r\n");
}

static int pop3_authorization(lh_pop3_session *session,
                              const char *command,
                              const char *argument,
                              char *reply,
                              size_t reply_capacity)
{
    if (ascii_equal_ci(command, "USER")) {
        size_t size =
            bounded_string_size(argument, LH_POP3_MAX_USER_BYTES);
        if (size == 0U || size > LH_POP3_MAX_USER_BYTES ||
            strchr(argument, ' ') != NULL ||
            strchr(argument, '\t') != NULL) {
            return set_reply(reply, reply_capacity,
                             "-ERR invalid username\r\n");
        }
        memcpy(session->username, argument, size + 1U);
        return set_reply(reply, reply_capacity,
                         "+OK send password\r\n");
    }
    if (ascii_equal_ci(command, "PASS")) {
        char password[LH_POP3_MAX_PASSWORD_BYTES + 1U];
        size_t size;
        int verified;

        if (session->username[0] == '\0') {
            return set_reply(reply, reply_capacity,
                             "-ERR send USER first\r\n");
        }
        size = bounded_string_size(argument,
                                   LH_POP3_MAX_PASSWORD_BYTES);
        if (size == 0U || size > LH_POP3_MAX_PASSWORD_BYTES) {
            return set_reply(reply, reply_capacity,
                             "-ERR invalid password\r\n");
        }
        memcpy(password, argument, size);
        password[size] = '\0';
        verified = session->verify(session->verify_context,
                                   session->username, password);
        secure_clear(password, sizeof(password));
        if (!verified) {
            return set_reply(reply, reply_capacity,
                             "-ERR authentication failed\r\n");
        }
        if (pop3_prepare_maildrop(session) != 0) {
            return set_reply(reply, reply_capacity,
                             "-ERR unable to open maildrop\r\n");
        }
        session->state = LH_POP3_STATE_TRANSACTION;
        secure_clear(session->username, sizeof(session->username));
        return set_reply(reply, reply_capacity,
                         "+OK maildrop ready\r\n");
    }
    return set_reply(reply, reply_capacity,
                     "-ERR authenticate with USER and PASS\r\n");
}

static int pop3_start_list(lh_pop3_session *session,
                           char *reply,
                           size_t reply_capacity,
                           lh_pop3_action *action)
{
    size_t count;
    uint64_t octets;

    pop3_statistics(session, &count, &octets);
    session->pending = POP3_PENDING_LIST;
    session->list_cursor = 0U;
    action->kind = LH_POP3_ACTION_MULTILINE;
    return format_reply(reply, reply_capacity,
                        "+OK %s %" PRIu64 " octets\r\n",
                        "scan listing follows", octets);
}

static int pop3_start_retrieval(lh_pop3_session *session,
                                size_t index,
                                char *reply,
                                size_t reply_capacity,
                                lh_pop3_action *action)
{
    int get_result =
        lh_mail_get(session->store, session->items[index].id,
                    &session->retrieval);

    if (get_result != 1) {
        return set_reply(reply, reply_capacity,
                         "-ERR message cannot be read\r\n");
    }
    session->pending = POP3_PENDING_RETRIEVE;
    session->retrieval_cursor = 0U;
    session->retrieval_at_line_start = 1;
    session->terminal_cursor = 0U;
    action->kind = LH_POP3_ACTION_MULTILINE;
    action->message_id = session->items[index].id;
    return format_reply(reply, reply_capacity,
                        "+OK %s %" PRIu64 " octets\r\n",
                        "message follows",
                        (uint64_t)session->items[index].size);
}

static int pop3_transaction(lh_pop3_session *session,
                            const char *command,
                            const char *argument,
                            char *reply,
                            size_t reply_capacity,
                            lh_pop3_action *action)
{
    size_t index;

    if (ascii_equal_ci(command, "STAT")) {
        size_t count;
        uint64_t octets;
        int written;
        if (argument[0] != '\0') {
            return set_reply(reply, reply_capacity,
                             "-ERR STAT takes no arguments\r\n");
        }
        pop3_statistics(session, &count, &octets);
        written = snprintf(reply, reply_capacity,
                           "+OK %zu %" PRIu64 "\r\n", count, octets);
        if (written < 0 || (size_t)written >= reply_capacity) {
            errno = EMSGSIZE;
            return -1;
        }
        return 0;
    }
    if (ascii_equal_ci(command, "LIST")) {
        if (argument[0] == '\0') {
            return pop3_start_list(session, reply, reply_capacity,
                                   action);
        }
        if (!parse_message_number(argument, &index) ||
            index >= session->item_count ||
            session->items[index].marked_deleted) {
            return set_reply(reply, reply_capacity,
                             "-ERR no such message\r\n");
        }
        {
            int written = snprintf(reply, reply_capacity,
                                   "+OK %zu %zu\r\n",
                                   index + 1U,
                                   session->items[index].size);
            if (written < 0 || (size_t)written >= reply_capacity) {
                errno = EMSGSIZE;
                return -1;
            }
            return 0;
        }
    }
    if (ascii_equal_ci(command, "RETR")) {
        if (!parse_message_number(argument, &index) ||
            index >= session->item_count ||
            session->items[index].marked_deleted) {
            return set_reply(reply, reply_capacity,
                             "-ERR no such message\r\n");
        }
        return pop3_start_retrieval(session, index, reply,
                                    reply_capacity, action);
    }
    if (ascii_equal_ci(command, "DELE")) {
        if (!parse_message_number(argument, &index) ||
            index >= session->item_count ||
            session->items[index].marked_deleted) {
            return set_reply(reply, reply_capacity,
                             "-ERR no such message\r\n");
        }
        session->items[index].marked_deleted = 1;
        return set_reply(reply, reply_capacity,
                         "+OK message marked for deletion\r\n");
    }
    if (ascii_equal_ci(command, "RSET")) {
        size_t i;
        if (argument[0] != '\0') {
            return set_reply(reply, reply_capacity,
                             "-ERR RSET takes no arguments\r\n");
        }
        for (i = 0U; i < session->item_count; ++i) {
            session->items[i].marked_deleted = 0;
        }
        return set_reply(reply, reply_capacity,
                         "+OK deletion marks cleared\r\n");
    }
    if (ascii_equal_ci(command, "NOOP")) {
        return set_reply(reply, reply_capacity, "+OK\r\n");
    }
    return set_reply(reply, reply_capacity,
                     "-ERR command not recognized\r\n");
}

int lh_pop3_feed(lh_pop3_session *session,
                 const void *line,
                 size_t line_size,
                 char *reply,
                 size_t reply_capacity,
                 lh_pop3_action *action)
{
    char command_line[LH_POP3_MAX_COMMAND_LINE_BYTES + 1U];
    char *argument;
    char *command;
    int copy_result;

    if (session == NULL || action == NULL ||
        reply == NULL || reply_capacity == 0U ||
        !valid_crlf_line(line, line_size)) {
        errno = EINVAL;
        return -1;
    }
    action->kind = LH_POP3_ACTION_NONE;
    action->message_id = 0U;
    if (session->pending != POP3_PENDING_NONE) {
        errno = EBUSY;
        return -1;
    }
    if (session->state == LH_POP3_STATE_CLOSED) {
        return set_reply(reply, reply_capacity,
                         "-ERR session is closed\r\n");
    }
    copy_result = command_copy(line, line_size,
                               LH_POP3_MAX_COMMAND_LINE_BYTES,
                               command_line, sizeof(command_line));
    if (copy_result < 0) {
        return -1;
    }
    if (copy_result > 0) {
        return set_reply(reply, reply_capacity,
                         "-ERR command line too long\r\n");
    }
    command = split_command(command_line, &argument);
    if (ascii_equal_ci(command, "QUIT")) {
        if (argument[0] != '\0') {
            return set_reply(reply, reply_capacity,
                             "-ERR QUIT takes no arguments\r\n");
        }
        return pop3_quit(session, reply, reply_capacity, action);
    }
    if (ascii_equal_ci(command, "NOOP")) {
        if (argument[0] != '\0') {
            return set_reply(reply, reply_capacity,
                             "-ERR NOOP takes no arguments\r\n");
        }
        return set_reply(reply, reply_capacity, "+OK\r\n");
    }
    if (session->state == LH_POP3_STATE_AUTHORIZATION) {
        return pop3_authorization(session, command, argument,
                                  reply, reply_capacity);
    }
    return pop3_transaction(session, command, argument,
                            reply, reply_capacity, action);
}

static int pop3_list_output(lh_pop3_session *session,
                            unsigned char *output,
                            size_t capacity,
                            size_t *size_out,
                            int *done)
{
    static const unsigned char terminal[] = ".\r\n";
    size_t used = 0U;

    while (session->list_cursor < session->item_count) {
        size_t index = session->list_cursor++;
        char line[80];
        int count;

        if (session->items[index].marked_deleted) {
            continue;
        }
        count = snprintf(line, sizeof(line), "%zu %zu\r\n",
                         index + 1U, session->items[index].size);
        if (count < 0 || (size_t)count >= sizeof(line)) {
            errno = EOVERFLOW;
            return -1;
        }
        if ((size_t)count > capacity - used) {
            --session->list_cursor;
            break;
        }
        memcpy(output + used, line, (size_t)count);
        used += (size_t)count;
    }
    if (session->list_cursor == session->item_count) {
        size_t remaining = sizeof(terminal) - 1U -
                           session->terminal_cursor;
        size_t amount = remaining < capacity - used ?
                        remaining : capacity - used;
        memcpy(output + used, terminal + session->terminal_cursor,
               amount);
        used += amount;
        session->terminal_cursor += amount;
        if (session->terminal_cursor == sizeof(terminal) - 1U) {
            pop3_clear_pending(session);
            *done = 1;
        }
    }
    if (used == 0U && !*done) {
        errno = EMSGSIZE;
        return -1;
    }
    *size_out = used;
    return 0;
}

static int pop3_retrieval_output(lh_pop3_session *session,
                                 unsigned char *output,
                                 size_t capacity,
                                 size_t *size_out,
                                 int *done)
{
    static const unsigned char terminal[] = ".\r\n";
    const unsigned char *raw = session->retrieval.raw;
    size_t raw_size = session->retrieval.raw_size;
    size_t used = 0U;

    while (session->retrieval_cursor < raw_size) {
        unsigned char value = raw[session->retrieval_cursor];

        if (value == '\r' || value == '\n') {
            size_t consumed = 1U;
            if (capacity - used < 2U) {
                break;
            }
            if (value == '\r' &&
                session->retrieval_cursor + 1U < raw_size &&
                raw[session->retrieval_cursor + 1U] == '\n') {
                consumed = 2U;
            }
            output[used++] = '\r';
            output[used++] = '\n';
            session->retrieval_cursor += consumed;
            session->retrieval_at_line_start = 1;
        } else if (value == '.' &&
                   session->retrieval_at_line_start) {
            if (capacity - used < 2U) {
                break;
            }
            output[used++] = '.';
            output[used++] = '.';
            ++session->retrieval_cursor;
            session->retrieval_at_line_start = 0;
        } else {
            if (capacity == used) {
                break;
            }
            output[used++] = value;
            ++session->retrieval_cursor;
            session->retrieval_at_line_start = 0;
        }
    }
    if (session->retrieval_cursor == raw_size) {
        if (!session->retrieval_at_line_start) {
            if (capacity - used >= 2U) {
                output[used++] = '\r';
                output[used++] = '\n';
                session->retrieval_at_line_start = 1;
            }
        }
        if (session->retrieval_at_line_start) {
            size_t remaining = sizeof(terminal) - 1U -
                               session->terminal_cursor;
            size_t amount = remaining < capacity - used ?
                            remaining : capacity - used;
            memcpy(output + used, terminal + session->terminal_cursor,
                   amount);
            used += amount;
            session->terminal_cursor += amount;
            if (session->terminal_cursor == sizeof(terminal) - 1U) {
                pop3_clear_pending(session);
                *done = 1;
            }
        }
    }
    if (used == 0U && !*done) {
        errno = EMSGSIZE;
        return -1;
    }
    *size_out = used;
    return 0;
}

int lh_pop3_output_next(lh_pop3_session *session,
                        void *output,
                        size_t output_capacity,
                        size_t *output_size,
                        int *done)
{
    if (session == NULL || output == NULL ||
        output_capacity == 0U || output_size == NULL || done == NULL) {
        errno = EINVAL;
        return -1;
    }
    *output_size = 0U;
    *done = 0;
    if (session->pending == POP3_PENDING_NONE) {
        errno = EINVAL;
        return -1;
    }
    if (session->pending == POP3_PENDING_LIST) {
        return pop3_list_output(session, output, output_capacity,
                                output_size, done);
    }
    return pop3_retrieval_output(session, output, output_capacity,
                                 output_size, done);
}

lh_pop3_state lh_pop3_get_state(const lh_pop3_session *session)
{
    return session == NULL ? LH_POP3_STATE_CLOSED : session->state;
}
