#ifndef LH_MAIL_PROTOCOL_H
#define LH_MAIL_PROTOCOL_H

#include "lh_mail.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define LH_SMTP_MAX_COMMAND_LINE_BYTES 512U
#define LH_SMTP_MAX_DATA_LINE_BYTES 1000U
#define LH_SMTP_MAX_RECIPIENTS 100U
#define LH_SMTP_DEFAULT_RECIPIENTS 32U
#define LH_POP3_MAX_COMMAND_LINE_BYTES 512U
#define LH_POP3_MAX_USER_BYTES 64U
#define LH_POP3_MAX_PASSWORD_BYTES 128U

typedef struct lh_smtp_session lh_smtp_session;
typedef struct lh_pop3_session lh_pop3_session;

typedef enum {
    LH_SMTP_STATE_GREET = 0,
    LH_SMTP_STATE_READY = 1,
    LH_SMTP_STATE_MAIL = 2,
    LH_SMTP_STATE_RECIPIENT = 3,
    LH_SMTP_STATE_DATA = 4,
    LH_SMTP_STATE_DISCARD_DATA = 5,
    LH_SMTP_STATE_CLOSED = 6
} lh_smtp_state;

typedef enum {
    LH_SMTP_ACTION_NONE = 0,
    LH_SMTP_ACTION_DELIVERED = 1,
    LH_SMTP_ACTION_QUIT = 2
} lh_smtp_action_kind;

typedef struct {
    lh_smtp_action_kind kind;
    uint64_t message_id;
} lh_smtp_action;

/*
 * The callback must durably accept the message before returning zero.
 * mail_from and recipient are normalized envelope mailbox strings.
 */
typedef int (*lh_smtp_delivery_fn)(void *context,
                                   const char *mail_from,
                                   const char *recipient,
                                   const unsigned char *raw,
                                   size_t raw_size,
                                   int64_t received_at,
                                   uint64_t *message_id_out);

typedef struct {
    const char *hostname;
    /*
     * Exact local envelope recipient.  RCPT TO any other mailbox is rejected,
     * which deliberately prevents this state machine from becoming an open
     * relay.
     */
    const char *local_recipient;
    size_t max_message_bytes;
    size_t max_recipients;
    /* Use either delivery or store.  delivery takes precedence when set. */
    lh_smtp_delivery_fn delivery;
    void *delivery_context;
    lh_mail_store *store;
} lh_smtp_options;

/*
 * open returns the initial 220 greeting in reply.  feed accepts exactly one
 * complete CRLF-terminated command or DATA line and writes one bounded reply.
 * Protocol errors are normal successful calls with a 4xx/5xx reply; -1 is a
 * caller/buffer/allocation failure.
 */
int lh_smtp_open(lh_smtp_session **out,
                 const lh_smtp_options *options,
                 char *reply,
                 size_t reply_capacity);
void lh_smtp_close(lh_smtp_session *session);
int lh_smtp_feed(lh_smtp_session *session,
                 const void *line,
                 size_t line_size,
                 int64_t received_at,
                 char *reply,
                 size_t reply_capacity,
                 lh_smtp_action *action);
lh_smtp_state lh_smtp_get_state(const lh_smtp_session *session);

typedef enum {
    LH_POP3_STATE_AUTHORIZATION = 0,
    LH_POP3_STATE_TRANSACTION = 1,
    LH_POP3_STATE_CLOSED = 2
} lh_pop3_state;

typedef enum {
    LH_POP3_ACTION_NONE = 0,
    LH_POP3_ACTION_MULTILINE = 1,
    LH_POP3_ACTION_QUIT = 2
} lh_pop3_action_kind;

typedef struct {
    lh_pop3_action_kind kind;
    uint64_t message_id;
} lh_pop3_action;

/*
 * The password is provided only for the duration of this callback.  Return
 * nonzero to accept it.  The protocol module clears its temporary password
 * buffer immediately afterward.
 */
typedef int (*lh_pop3_verify_fn)(void *context,
                                const char *username,
                                const char *password);

typedef struct {
    const char *hostname;
    lh_mail_store *store;
    lh_pop3_verify_fn verify;
    void *verify_context;
} lh_pop3_options;

int lh_pop3_open(lh_pop3_session **out,
                 const lh_pop3_options *options,
                 char *reply,
                 size_t reply_capacity);
void lh_pop3_close(lh_pop3_session *session);
int lh_pop3_feed(lh_pop3_session *session,
                 const void *line,
                 size_t line_size,
                 char *reply,
                 size_t reply_capacity,
                 lh_pop3_action *action);

/*
 * LIST-without-an-argument and RETR start a pending multiline response.
 * Repeatedly call output_next until done becomes nonzero.  RETR normalizes line
 * endings to CRLF and performs POP3 dot stuffing.  No command may be fed while
 * output is pending.
 */
int lh_pop3_output_next(lh_pop3_session *session,
                        void *output,
                        size_t output_capacity,
                        size_t *output_size,
                        int *done);
lh_pop3_state lh_pop3_get_state(const lh_pop3_session *session);

#ifdef __cplusplus
}
#endif

#endif
