#include "lh_ui.h"

#include <stddef.h>
#include <stdint.h>

typedef struct lh_ui_writer {
    char *output;
    size_t capacity;
    size_t required;
} lh_ui_writer;

static void writer_putc(lh_ui_writer *writer, char value)
{
    if (writer->capacity > 0U && writer->required < writer->capacity - 1U) {
        writer->output[writer->required] = value;
    }
    if (writer->required != (size_t)-1) {
        writer->required++;
    }
}

static void writer_text(lh_ui_writer *writer, const char *text)
{
    if (text == NULL) {
        return;
    }
    while (*text != '\0') {
        writer_putc(writer, *text);
        text++;
    }
}

static void writer_finish(lh_ui_writer *writer)
{
    size_t end;

    if (writer->capacity == 0U || writer->output == NULL) {
        return;
    }
    end = writer->required;
    if (end >= writer->capacity) {
        end = writer->capacity - 1U;
    }
    writer->output[end] = '\0';
}

static void writer_escaped(lh_ui_writer *writer, const char *text)
{
    if (text == NULL) {
        return;
    }

    while (*text != '\0') {
        switch (*text) {
        case '&':
            writer_text(writer, "&amp;");
            break;
        case '<':
            writer_text(writer, "&lt;");
            break;
        case '>':
            writer_text(writer, "&gt;");
            break;
        case '"':
            writer_text(writer, "&quot;");
            break;
        case '\'':
            writer_text(writer, "&#39;");
            break;
        default:
            writer_putc(writer, *text);
            break;
        }
        text++;
    }
}

static void writer_uint(lh_ui_writer *writer, uint64_t value, int group_digits)
{
    char reverse[32];
    size_t length = 0U;
    size_t position;

    do {
        reverse[length] = (char)('0' + (value % 10U));
        value /= 10U;
        length++;
    } while (value != 0U);

    position = length;
    while (position > 0U) {
        writer_putc(writer, reverse[position - 1U]);
        position--;
        if (group_digits && position > 0U && position % 3U == 0U) {
            writer_putc(writer, ',');
        }
    }
}

/*
 * Advance one decimal digit of remainder / denominator without overflowing a
 * 64-bit intermediate.  Ten modular additions are bounded and this runs only
 * three times per page.
 */
static unsigned int decimal_digit(uint64_t *remainder, uint64_t denominator)
{
    uint64_t accumulated = 0U;
    unsigned int digit = 0U;
    unsigned int index;

    for (index = 0U; index < 10U; index++) {
        if (accumulated >= denominator - *remainder) {
            accumulated -= denominator - *remainder;
            digit++;
        } else {
            accumulated += *remainder;
        }
    }
    *remainder = accumulated;
    return digit;
}

/* Return value/capacity as tenths of one percent, clamped to 100.0%. */
static unsigned int cache_percent_tenths(uint64_t value, uint64_t capacity)
{
    uint64_t remainder;
    unsigned int result = 0U;
    unsigned int index;

    if (capacity == 0U) {
        return 0U;
    }
    if (value >= capacity) {
        return 1000U;
    }

    remainder = value;
    for (index = 0U; index < 3U; index++) {
        result = result * 10U + decimal_digit(&remainder, capacity);
    }
    return result;
}

static void writer_metric(lh_ui_writer *writer, const char *label,
                          uint64_t value, const char *suffix)
{
    writer_text(writer, "<TR><TD><FONT COLOR=\"#202020\">");
    writer_text(writer, label);
    writer_text(writer, "</FONT></TD><TD ALIGN=\"RIGHT\"><B><FONT "
                        "COLOR=\"#001B44\">");
    writer_uint(writer, value, 1);
    writer_text(writer, suffix);
    writer_text(writer, "</FONT></B></TD></TR>\n");
}

static void writer_page_start(lh_ui_writer *writer, const char *title)
{
    writer_text(writer,
                "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n"
                "<HTML><HEAD><TITLE>");
    writer_escaped(writer, title);
    writer_text(writer,
                "</TITLE></HEAD>\n"
                "<BODY BGCOLOR=\"#001B44\" TEXT=\"#E6E6E6\" "
                "LINK=\"#FFC44D\" VLINK=\"#D79C2B\" ALINK=\"#FFFFFF\">\n");
}

static void writer_page_end(lh_ui_writer *writer, const char *version)
{
    writer_text(writer,
                "<P ALIGN=\"CENTER\"><FONT SIZE=\"-1\" COLOR=\"#B8C1CC\">"
                "Lighthouse 96 ");
    writer_escaped(writer, version);
    writer_text(writer,
                " &middot; Dial once, read all day.</FONT></P>\n"
                "</BODY></HTML>\n");
}

size_t lh_ui_render_home(char *output, size_t capacity,
                         const lh_ui_status *status)
{
    static const lh_ui_status empty_status = {
        0, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, NULL
    };
    lh_ui_writer writer = {output, capacity, 0U};
    const lh_ui_status *view = status != NULL ? status : &empty_status;
    const char *version = view->version != NULL ? view->version : "unknown";
    unsigned int percent =
        cache_percent_tenths(view->cache_used_bytes,
                             view->cache_capacity_bytes);

    writer_page_start(&writer, "Lighthouse 96");
    writer_text(&writer,
                "<CENTER>\n"
                "<TABLE WIDTH=\"760\" BORDER=\"0\" CELLSPACING=\"0\" "
                "CELLPADDING=\"7\" BGCOLOR=\"#D9D9D9\">\n"
                "<TR BGCOLOR=\"#082B5C\"><TD><FONT SIZE=\"+2\" "
                "COLOR=\"#FFC44D\"><B>LIGHTHOUSE 96</B></FONT><BR>"
                "<FONT SIZE=\"-1\" COLOR=\"#D9D9D9\">Let the Internet "
                "reach you first.</FONT></TD><TD ALIGN=\"RIGHT\">"
                "<FONT COLOR=\"");
    writer_text(&writer, view->connected ? "#9FE870\"><B>ONLINE" :
                                          "#FFC44D\"><B>OFFLINE");
    writer_text(&writer, "</B></FONT></TD></TR>\n");
    writer_text(&writer,
                "<TR><TD COLSPAN=\"2\" ALIGN=\"CENTER\">"
                "<FORM METHOD=\"GET\" ACTION=\"/search\">"
                "<B><FONT COLOR=\"#001B44\">Search pages, mail and "
                "newsgroups</FONT></B><BR>"
                "<INPUT TYPE=\"TEXT\" NAME=\"q\" SIZE=\"55\" "
                "MAXLENGTH=\"160\"> "
                "<INPUT TYPE=\"SUBMIT\" VALUE=\"Find\">"
                "</FORM></TD></TR>\n"
                "<TR><TD WIDTH=\"55%\" VALIGN=\"TOP\">"
                "<TABLE WIDTH=\"100%\" BORDER=\"0\" CELLSPACING=\"1\" "
                "CELLPADDING=\"4\">\n"
                "<TR BGCOLOR=\"#082B5C\"><TD COLSPAN=\"2\">"
                "<FONT COLOR=\"#FFC44D\"><B>Connection report</B></FONT>"
                "</TD></TR>\n");

    writer_metric(&writer, "Requests", view->request_count, "");
    writer_metric(&writer, "Cache hits", view->cache_hit_count, "");
    writer_metric(&writer, "Cache misses", view->cache_miss_count, "");
    writer_metric(&writer, "External requests",
                  view->external_request_count, "");
    writer_metric(&writer, "Transfer saved", view->saved_bytes, " bytes");
    writer_metric(&writer, "Cache used", view->cache_used_bytes, " bytes");
    writer_metric(&writer, "Cache capacity", view->cache_capacity_bytes,
                  " bytes");

    writer_text(&writer,
                "<TR><TD><FONT COLOR=\"#202020\">Cache usage</FONT></TD>"
                "<TD ALIGN=\"RIGHT\"><B><FONT COLOR=\"#001B44\">");
    writer_uint(&writer, (uint64_t)(percent / 10U), 0);
    writer_putc(&writer, '.');
    writer_uint(&writer, (uint64_t)(percent % 10U), 0);
    writer_text(&writer, "%</FONT></B></TD></TR>\n");
    writer_metric(&writer, "Started (Unix time)", view->startup_time, "");

    writer_text(&writer,
                "</TABLE></TD>\n"
                "<TD VALIGN=\"TOP\">"
                "<TABLE WIDTH=\"100%\" BORDER=\"0\" CELLSPACING=\"1\" "
                "CELLPADDING=\"6\">\n"
                "<TR BGCOLOR=\"#082B5C\"><TD><FONT COLOR=\"#FFC44D\">"
                "<B>Your Lighthouse</B></FONT></TD></TR>\n"
                "<TR><TD><A HREF=\"/subscriptions\">My subscriptions"
                "</A><BR><FONT SIZE=\"-1\" COLOR=\"#202020\">Read page "
                "changes without downloading everything again.</FONT>"
                "</TD></TR>\n"
                "<TR><TD><A HREF=\"/mail\">Mail</A> &middot; "
                "Newsgroups (NNTP)<BR>"
                "<FONT SIZE=\"-1\" COLOR=\"#202020\">Search conversations "
                "together with saved pages.</FONT></TD></TR>\n"
                "<TR><TD><A HREF=\"/packs\">Offline packs</A><BR>"
                "<FONT SIZE=\"-1\" COLOR=\"#202020\">Download while "
                "connected; keep reading after disconnecting.</FONT>"
                "</TD></TR>\n"
                "<TR><TD>Community picks &middot; Settings "
                "<FONT SIZE=\"-1\" COLOR=\"#202020\">(next build)</FONT>"
                "</TD></TR>\n"
                "</TABLE></TD></TR>\n"
                "<TR BGCOLOR=\"#C5C5C5\"><TD COLSPAN=\"2\" ALIGN=\"CENTER\">"
                "<FONT SIZE=\"-1\" COLOR=\"#202020\">Cached pages remain "
                "available when the external connection is down.</FONT>"
                "</TD></TR>\n"
                "</TABLE>\n"
                "</CENTER>\n");
    writer_page_end(&writer, version);
    writer_finish(&writer);
    return writer.required;
}

size_t lh_ui_render_error(char *output, size_t capacity,
                          unsigned int status_code, const char *title,
                          const char *message, const char *version)
{
    lh_ui_writer writer = {output, capacity, 0U};
    const char *safe_title = title != NULL ? title : "Request failed";
    const char *safe_message =
        message != NULL ? message : "The request could not be completed.";
    const char *safe_version = version != NULL ? version : "unknown";

    writer_page_start(&writer, safe_title);
    writer_text(&writer,
                "<CENTER><TABLE WIDTH=\"600\" BORDER=\"0\" "
                "CELLSPACING=\"0\" CELLPADDING=\"10\" "
                "BGCOLOR=\"#D9D9D9\">\n"
                "<TR BGCOLOR=\"#082B5C\"><TD><FONT COLOR=\"#FFC44D\" "
                "SIZE=\"+1\"><B>");
    writer_uint(&writer, (uint64_t)status_code, 0);
    writer_text(&writer, " &middot; ");
    writer_escaped(&writer, safe_title);
    writer_text(&writer,
                "</B></FONT></TD></TR>\n"
                "<TR><TD><FONT COLOR=\"#202020\">");
    writer_escaped(&writer, safe_message);
    writer_text(&writer,
                "</FONT></TD></TR>\n"
                "<TR BGCOLOR=\"#C5C5C5\"><TD ALIGN=\"CENTER\">"
                "<A HREF=\"/\">Return to Lighthouse</A></TD></TR>\n"
                "</TABLE></CENTER>\n");
    writer_page_end(&writer, safe_version);
    writer_finish(&writer);
    return writer.required;
}

static void writer_signed_milli(lh_ui_writer *writer, int32_t value)
{
    uint64_t magnitude;

    if (value < 0) {
        writer_putc(writer, '-');
        magnitude = (uint64_t)(-(int64_t)value);
    } else {
        magnitude = (uint64_t)value;
    }
    writer_uint(writer, magnitude / 1000u, 0);
    writer_putc(writer, '.');
    writer_uint(writer, (magnitude / 100u) % 10u, 0);
    writer_uint(writer, (magnitude / 10u) % 10u, 0);
    writer_uint(writer, magnitude % 10u, 0);
}

static void writer_nav(lh_ui_writer *writer)
{
    writer_text(writer,
                "<P ALIGN=\"CENTER\"><A HREF=\"/\">Home</A> &middot; "
                "<A HREF=\"/search\">Search</A> &middot; "
                "<A HREF=\"/subscriptions\">Subscriptions</A> &middot; "
                "<A HREF=\"/mail\">Mail</A> &middot; "
                "<A HREF=\"/packs\">Offline packs</A></P>\n");
}

static void writer_shell_start(lh_ui_writer *writer, const char *title,
                               const char *heading, const char *username)
{
    writer_page_start(writer, title);
    writer_text(writer,
                "<CENTER><TABLE WIDTH=\"760\" BORDER=\"0\" CELLSPACING=\"0\" "
                "CELLPADDING=\"7\" BGCOLOR=\"#D9D9D9\">\n"
                "<TR BGCOLOR=\"#082B5C\"><TD><FONT COLOR=\"#FFC44D\" "
                "SIZE=\"+1\"><B>");
    writer_escaped(writer, heading);
    writer_text(writer, "</B></FONT></TD><TD ALIGN=\"RIGHT\"><FONT "
                        "COLOR=\"#E6E6E6\">");
    writer_escaped(writer, username != NULL ? username : "public");
    writer_text(writer, "</FONT></TD></TR>\n");
}

static void writer_shell_end(lh_ui_writer *writer, const char *version)
{
    writer_text(writer, "</TABLE></CENTER>\n");
    writer_nav(writer);
    writer_page_end(writer, version != NULL ? version : "unknown");
    writer_finish(writer);
}

size_t lh_ui_render_search(char *output, size_t capacity, const char *query,
                           const lh_ui_search_item *items, size_t item_count,
                           size_t total_count, const char *username,
                           const char *version)
{
    lh_ui_writer writer = {output, capacity, 0U};
    size_t index;

    writer_shell_start(&writer, "Lighthouse Search", "Unified search",
                       username);
    writer_text(&writer,
                "<TR><TD COLSPAN=\"2\"><FORM METHOD=\"GET\" "
                "ACTION=\"/search\"><INPUT TYPE=\"TEXT\" NAME=\"q\" "
                "SIZE=\"60\" MAXLENGTH=\"160\" VALUE=\"");
    writer_escaped(&writer, query != NULL ? query : "");
    writer_text(&writer,
                "\"> <INPUT TYPE=\"SUBMIT\" VALUE=\"Find\"></FORM>");
    if (query != NULL && query[0] != '\0') {
        writer_text(&writer, "<P><B>");
        writer_uint(&writer, (uint64_t)total_count, 1);
        writer_text(&writer, " result(s) for &quot;");
        writer_escaped(&writer, query);
        writer_text(&writer, "&quot;</B></P>");
    }
    writer_text(&writer, "</TD></TR>\n");
    for (index = 0u; index < item_count; ++index) {
        const lh_ui_search_item *item = &items[index];

        writer_text(&writer,
                    "<TR><TD COLSPAN=\"2\"><B><A HREF=\"");
        writer_escaped(&writer, item->url);
        writer_text(&writer, "\">");
        writer_escaped(&writer,
                       item->title != NULL && item->title[0] != '\0' ?
                           item->title : item->url);
        writer_text(&writer, "</A></B> &nbsp; <FONT SIZE=\"-1\">");
        writer_escaped(&writer, item->source_type);
        writer_text(&writer, " &middot; score ");
        writer_signed_milli(&writer, item->score_milli);
        if (item->cached) {
            writer_text(&writer, " &middot; cached");
        }
        writer_text(&writer, "</FONT><BR><FONT COLOR=\"#202020\">");
        writer_escaped(&writer, item->explanation);
        writer_text(&writer, "</FONT><BR><FONT SIZE=\"-1\" "
                             "COLOR=\"#444444\">");
        writer_escaped(&writer, item->url);
        writer_text(&writer, "</FONT></TD></TR>\n");
    }
    if (query != NULL && query[0] != '\0' && item_count == 0u) {
        writer_text(&writer, "<TR><TD COLSPAN=\"2\">No matching readable "
                             "documents.</TD></TR>\n");
    }
    writer_shell_end(&writer, version);
    return writer.required;
}

size_t lh_ui_render_subscriptions(
    char *output, size_t capacity, const lh_ui_subscription_item *items,
    size_t item_count, const char *username, const char *notice,
    const char *version)
{
    lh_ui_writer writer = {output, capacity, 0U};
    size_t index;

    writer_shell_start(&writer, "Lighthouse Subscriptions",
                       "Web page subscriptions", username);
    writer_text(&writer,
                "<TR><TD COLSPAN=\"2\"><FORM METHOD=\"GET\" "
                "ACTION=\"/subscriptions/add\">URL: "
                "<INPUT TYPE=\"TEXT\" NAME=\"url\" SIZE=\"52\" "
                "MAXLENGTH=\"2048\"> Interval: <SELECT NAME=\"interval\">"
                "<OPTION VALUE=\"daily\">daily</OPTION>"
                "<OPTION VALUE=\"immediate\">immediate</OPTION>"
                "<OPTION VALUE=\"weekly\">weekly</OPTION></SELECT> "
                "<INPUT TYPE=\"SUBMIT\" VALUE=\"Subscribe\"></FORM>");
    if (notice != NULL && notice[0] != '\0') {
        writer_text(&writer, "<P><B>");
        writer_escaped(&writer, notice);
        writer_text(&writer, "</B></P>");
    }
    writer_text(&writer, "</TD></TR>\n");
    for (index = 0u; index < item_count; ++index) {
        const lh_ui_subscription_item *item = &items[index];

        writer_text(&writer, "<TR><TD><B>");
        writer_escaped(&writer,
                       item->last_title != NULL &&
                               item->last_title[0] != '\0' ?
                           item->last_title : item->url);
        writer_text(&writer, "</B><BR><FONT SIZE=\"-1\">");
        writer_escaped(&writer, item->url);
        writer_text(&writer, "<BR>");
        writer_escaped(&writer, item->interval);
        writer_text(&writer, " &middot; next ");
        writer_uint(&writer, (uint64_t)item->next_due, 1);
        writer_text(&writer, " &middot; checked ");
        writer_uint(&writer, (uint64_t)item->last_checked, 1);
        writer_text(&writer, "</FONT></TD><TD ALIGN=\"RIGHT\">"
                             "<A HREF=\"/subscriptions/remove?id=");
        writer_uint(&writer, item->id, 0);
        writer_text(&writer, "\">remove</A></TD></TR>\n");
    }
    if (item_count == 0u) {
        writer_text(&writer, "<TR><TD COLSPAN=\"2\">No subscriptions yet."
                             "</TD></TR>\n");
    }
    writer_shell_end(&writer, version);
    return writer.required;
}

size_t lh_ui_render_mailbox(char *output, size_t capacity,
                            const lh_ui_mail_item *items, size_t item_count,
                            size_t total_count, const char *username,
                            const char *query, const char *version)
{
    lh_ui_writer writer = {output, capacity, 0U};
    size_t index;

    writer_shell_start(&writer, "Lighthouse Mail", "Mail workbench", username);
    writer_text(&writer,
                "<TR><TD COLSPAN=\"2\"><FORM METHOD=\"GET\" ACTION=\"/mail\">"
                "<INPUT TYPE=\"TEXT\" NAME=\"q\" SIZE=\"52\" VALUE=\"");
    writer_escaped(&writer, query != NULL ? query : "");
    writer_text(&writer, "\"> <INPUT TYPE=\"SUBMIT\" VALUE=\"Search mail\">"
                         "</FORM><B>");
    writer_uint(&writer, (uint64_t)total_count, 1);
    writer_text(&writer, " message(s)</B></TD></TR>\n");
    for (index = 0u; index < item_count; ++index) {
        const lh_ui_mail_item *item = &items[index];

        writer_text(&writer, "<TR><TD><B><A HREF=\"/mail/view?id=");
        writer_uint(&writer, item->id, 0);
        writer_text(&writer, "\">");
        writer_escaped(&writer,
                       item->subject != NULL && item->subject[0] != '\0' ?
                           item->subject : "(no subject)");
        writer_text(&writer, "</A></B><BR><FONT SIZE=\"-1\">From: ");
        writer_escaped(&writer, item->from);
        writer_text(&writer, " &middot; thread ");
        writer_uint(&writer, item->thread_id, 0);
        writer_text(&writer, " &middot; received ");
        writer_uint(&writer, (uint64_t)item->received_at, 1);
        writer_text(&writer, "</FONT></TD><TD ALIGN=\"RIGHT\">");
        if (item->quarantined) {
            writer_text(&writer, "<FONT COLOR=\"#9A3500\"><B>QUARANTINE "
                                 "(");
            writer_uint(&writer, (uint64_t)(item->spam_score < 0 ?
                                                0 : item->spam_score), 0);
            writer_text(&writer, ")</B></FONT>");
        }
        writer_text(&writer, "</TD></TR>\n");
    }
    if (item_count == 0u) {
        writer_text(&writer,
                    "<TR><TD COLSPAN=\"2\">No matching messages.</TD></TR>\n");
    }
    writer_shell_end(&writer, version);
    return writer.required;
}

size_t lh_ui_render_message(char *output, size_t capacity, uint64_t id,
                            const char *from, const char *to,
                            const char *subject, const char *date,
                            const char *plain_body, int quarantined,
                            int spam_score, const char *spam_explanation,
                            const char *version)
{
    lh_ui_writer writer = {output, capacity, 0U};

    writer_shell_start(&writer, "Lighthouse Mail Message",
                       subject != NULL ? subject : "(no subject)", NULL);
    writer_text(&writer, "<TR><TD COLSPAN=\"2\"><B>From:</B> ");
    writer_escaped(&writer, from);
    writer_text(&writer, "<BR><B>To:</B> ");
    writer_escaped(&writer, to);
    writer_text(&writer, "<BR><B>Date:</B> ");
    writer_escaped(&writer, date);
    if (quarantined) {
        writer_text(&writer, "<P><FONT COLOR=\"#9A3500\"><B>Quarantined; "
                             "rule score ");
        writer_uint(&writer, (uint64_t)(spam_score < 0 ? 0 : spam_score), 0);
        writer_text(&writer, ":</B> ");
        writer_escaped(&writer, spam_explanation);
        writer_text(&writer, "</FONT></P>");
    }
    writer_text(&writer, "<HR><PRE>");
    writer_escaped(&writer, plain_body);
    writer_text(&writer, "</PRE><HR><A HREF=\"/mail/delete?id=");
    writer_uint(&writer, id, 0);
    writer_text(&writer, "\">Delete</A> &middot; "
                         "<A HREF=\"/mail/spam?id=");
    writer_uint(&writer, id, 0);
    writer_text(&writer, "\">Mark as spam</A> &middot; "
                         "<A HREF=\"/mail/not-spam?id=");
    writer_uint(&writer, id, 0);
    writer_text(&writer, "\">Not spam</A></TD></TR>\n");
    writer_shell_end(&writer, version);
    return writer.required;
}

size_t lh_ui_render_pack_report(char *output, size_t capacity,
                                const char *username, size_t documents,
                                size_t volumes, uint64_t bytes_written,
                                uint64_t logical_bytes,
                                const char *pack_path,
                                const char *version)
{
    lh_ui_writer writer = {output, capacity, 0U};

    writer_shell_start(&writer, "Lighthouse Offline Pack", "Offline pack",
                       username);
    writer_text(&writer,
                "<TR><TD COLSPAN=\"2\"><FORM METHOD=\"GET\" "
                "ACTION=\"/packs\">Topic: <INPUT TYPE=\"TEXT\" NAME=\"q\" "
                "SIZE=\"48\" MAXLENGTH=\"160\"> "
                "<INPUT TYPE=\"SUBMIT\" VALUE=\"Build pack\"></FORM>");
    if (documents == 0u && pack_path == NULL) {
        writer_text(&writer,
                    "<P>Enter a search topic to collect matching cached "
                    "documents into an incremental offline pack.</P>"
                    "</TD></TR>\n");
        writer_shell_end(&writer, version);
        return writer.required;
    }
    writer_text(&writer,
                "<P>The pack is ready.</P><UL><LI>");
    writer_uint(&writer, (uint64_t)documents, 1);
    writer_text(&writer, " documents</LI><LI>");
    writer_uint(&writer, (uint64_t)volumes, 1);
    writer_text(&writer, " volume(s)</LI><LI>");
    writer_uint(&writer, bytes_written, 1);
    writer_text(&writer, " new bytes written</LI><LI>");
    writer_uint(&writer, logical_bytes, 1);
    writer_text(&writer, " logical bytes</LI></UL><P>Open: <TT>");
    writer_escaped(&writer, pack_path != NULL ? pack_path : "");
    writer_text(&writer, "</TT></P></TD></TR>\n");
    writer_shell_end(&writer, version);
    return writer.required;
}

size_t lh_ui_render_admin(char *output, size_t capacity,
                          const lh_ui_status *status, size_t users,
                          size_t subscriptions, size_t indexed_documents,
                          size_t quarantined_messages,
                          const char *version)
{
    lh_ui_writer writer = {output, capacity, 0U};
    const lh_ui_status empty = {0};
    const lh_ui_status *view = status != NULL ? status : &empty;

    writer_shell_start(&writer, "Lighthouse Administration",
                       "Administration", "administrator");
    writer_metric(&writer, "Users", (uint64_t)users, "");
    writer_metric(&writer, "Subscriptions", (uint64_t)subscriptions, "");
    writer_metric(&writer, "Indexed documents",
                  (uint64_t)indexed_documents, "");
    writer_metric(&writer, "Quarantined messages",
                  (uint64_t)quarantined_messages, "");
    writer_metric(&writer, "Requests", view->request_count, "");
    writer_metric(&writer, "Cache hits", view->cache_hit_count, "");
    writer_metric(&writer, "External requests",
                  view->external_request_count, "");
    writer_metric(&writer, "Transfer saved", view->saved_bytes, " bytes");
    writer_metric(&writer, "Cache used", view->cache_used_bytes, " bytes");
    writer_shell_end(&writer, version);
    return writer.required;
}
