#include "lh_html.h"

#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    char *data;
    size_t capacity;
    size_t written;
    size_t required;
    int pending_space;
} text_writer;

static unsigned char ascii_lower(unsigned char value)
{
    if (value >= (unsigned char)'A' && value <= (unsigned char)'Z') {
        return (unsigned char)(value +
                               ((unsigned char)'a' - (unsigned char)'A'));
    }
    return value;
}

static int name_equal(const unsigned char *data, size_t size,
                      const char *expected)
{
    size_t expected_size = strlen(expected);
    size_t index;

    if (size != expected_size) {
        return 0;
    }
    for (index = 0u; index < size; ++index) {
        if (ascii_lower(data[index]) != (unsigned char)expected[index]) {
            return 0;
        }
    }
    return 1;
}

static int starts_with_nocase(const unsigned char *data, size_t size,
                              const char *expected)
{
    size_t expected_size = strlen(expected);
    size_t index;

    if (size < expected_size) {
        return 0;
    }
    for (index = 0u; index < expected_size; ++index) {
        if (ascii_lower(data[index]) !=
            ascii_lower((unsigned char)expected[index])) {
            return 0;
        }
    }
    return 1;
}

static void writer_raw(text_writer *writer, const unsigned char *data,
                       size_t size)
{
    size_t index;

    for (index = 0u; index < size; ++index) {
        if (writer->written + 1u < writer->capacity) {
            writer->data[writer->written] = (char)data[index];
            ++writer->written;
        }
        ++writer->required;
    }
}

static void writer_space(text_writer *writer)
{
    if (writer->required > 0u) {
        writer->pending_space = 1;
    }
}

static void writer_visible(text_writer *writer, const unsigned char *data,
                           size_t size)
{
    size_t index;

    for (index = 0u; index < size; ++index) {
        unsigned char value = data[index];

        if (value <= 32u || value == 127u) {
            writer_space(writer);
            continue;
        }
        if (writer->pending_space) {
            static const unsigned char space = (unsigned char)' ';

            writer->pending_space = 0;
            writer_raw(writer, &space, 1u);
        }
        writer_raw(writer, &value, 1u);
    }
}

static size_t entity_value(const unsigned char *data, size_t size,
                           unsigned char output[4])
{
    if (name_equal(data, size, "amp")) {
        output[0] = (unsigned char)'&';
        return 1u;
    }
    if (name_equal(data, size, "lt")) {
        output[0] = (unsigned char)'<';
        return 1u;
    }
    if (name_equal(data, size, "gt")) {
        output[0] = (unsigned char)'>';
        return 1u;
    }
    if (name_equal(data, size, "quot")) {
        output[0] = (unsigned char)'"';
        return 1u;
    }
    if (name_equal(data, size, "apos")) {
        output[0] = (unsigned char)'\'';
        return 1u;
    }
    if (name_equal(data, size, "nbsp")) {
        output[0] = (unsigned char)' ';
        return 1u;
    }
    return 0u;
}

static void decode_text(text_writer *writer, const unsigned char *data,
                        size_t size)
{
    size_t cursor = 0u;
    size_t plain_start = 0u;

    while (cursor < size) {
        size_t end;
        unsigned char decoded[4];
        size_t decoded_size;

        if (data[cursor] != (unsigned char)'&') {
            ++cursor;
            continue;
        }
        if (cursor > plain_start) {
            writer_visible(writer, data + plain_start, cursor - plain_start);
        }
        end = cursor + 1u;
        while (end < size && end - cursor <= 12u &&
               data[end] != (unsigned char)';' &&
               data[end] != (unsigned char)'<' &&
               data[end] != (unsigned char)'&') {
            ++end;
        }
        if (end < size && data[end] == (unsigned char)';') {
            decoded_size =
                entity_value(data + cursor + 1u, end - cursor - 1u, decoded);
        } else {
            decoded_size = 0u;
        }
        if (decoded_size > 0u) {
            writer_visible(writer, decoded, decoded_size);
            cursor = end + 1u;
        } else {
            writer_visible(writer, data + cursor, 1u);
            ++cursor;
        }
        plain_start = cursor;
    }
    if (plain_start < size) {
        writer_visible(writer, data + plain_start, size - plain_start);
    }
}

static size_t find_tag_end(const unsigned char *html, size_t size,
                           size_t start)
{
    size_t cursor = start;
    unsigned char quote = 0u;

    while (cursor < size) {
        unsigned char value = html[cursor];

        if (quote != 0u) {
            if (value == quote) {
                quote = 0u;
            }
        } else if (value == (unsigned char)'\'' ||
                   value == (unsigned char)'"') {
            quote = value;
        } else if (value == (unsigned char)'>') {
            return cursor;
        }
        ++cursor;
    }
    return SIZE_MAX;
}

static void tag_name(const unsigned char *html, size_t start, size_t end,
                     int *closing, size_t *name_start, size_t *name_size)
{
    size_t cursor = start;

    while (cursor < end && isspace(html[cursor])) {
        ++cursor;
    }
    *closing = cursor < end && html[cursor] == (unsigned char)'/';
    if (*closing) {
        ++cursor;
    }
    while (cursor < end && isspace(html[cursor])) {
        ++cursor;
    }
    *name_start = cursor;
    while (cursor < end &&
           (isalnum(html[cursor]) || html[cursor] == (unsigned char)'-')) {
        ++cursor;
    }
    *name_size = cursor - *name_start;
}

static int block_tag(const unsigned char *name, size_t size)
{
    static const char *const names[] = {
        "br", "p", "div", "li", "tr", "td", "th", "h1", "h2",
        "h3", "h4", "h5", "h6", "hr", "pre", "blockquote"
    };
    size_t index;

    for (index = 0u; index < sizeof(names) / sizeof(names[0]); ++index) {
        if (name_equal(name, size, names[index])) {
            return 1;
        }
    }
    return 0;
}

static int attribute_value(const unsigned char *tag, size_t size,
                           const char *attribute, const unsigned char **value,
                           size_t *value_size)
{
    size_t cursor = 0u;

    while (cursor < size &&
           (isalnum(tag[cursor]) || tag[cursor] == (unsigned char)'-' ||
            tag[cursor] == (unsigned char)'/')) {
        ++cursor;
    }
    while (cursor < size) {
        size_t name_start;
        size_t name_end;
        size_t start;
        size_t end;

        while (cursor < size && isspace(tag[cursor])) {
            ++cursor;
        }
        name_start = cursor;
        while (cursor < size &&
               (isalnum(tag[cursor]) || tag[cursor] == (unsigned char)'-' ||
                tag[cursor] == (unsigned char)'_')) {
            ++cursor;
        }
        name_end = cursor;
        if (name_end == name_start) {
            ++cursor;
            continue;
        }
        while (cursor < size && isspace(tag[cursor])) {
            ++cursor;
        }
        if (cursor >= size || tag[cursor] != (unsigned char)'=') {
            continue;
        }
        ++cursor;
        while (cursor < size && isspace(tag[cursor])) {
            ++cursor;
        }
        if (cursor >= size) {
            break;
        }
        if (tag[cursor] == (unsigned char)'\'' ||
            tag[cursor] == (unsigned char)'"') {
            unsigned char quote = tag[cursor++];

            start = cursor;
            while (cursor < size && tag[cursor] != quote) {
                ++cursor;
            }
            end = cursor;
            if (cursor < size) {
                ++cursor;
            }
        } else {
            start = cursor;
            while (cursor < size && !isspace(tag[cursor]) &&
                   tag[cursor] != (unsigned char)'>') {
                ++cursor;
            }
            end = cursor;
        }
        if (name_equal(tag + name_start, name_end - name_start, attribute)) {
            *value = tag + start;
            *value_size = end - start;
            return 1;
        }
    }
    return 0;
}

static void copy_bounded(char *destination, size_t capacity,
                         const unsigned char *source, size_t size)
{
    size_t copied = size < capacity - 1u ? size : capacity - 1u;

    (void)memcpy(destination, source, copied);
    destination[copied] = '\0';
}

int lh_html_extract(const unsigned char *html, size_t html_size,
                    char *text_output, size_t text_capacity,
                    lh_html_document *document)
{
    text_writer text;
    text_writer title;
    text_writer anchor;
    size_t cursor = 0u;
    int in_title = 0;
    int hidden = 0;
    int active_link = -1;

    if ((html == NULL && html_size != 0u) || text_output == NULL ||
        text_capacity == 0u || document == NULL) {
        return -1;
    }
    (void)memset(document, 0, sizeof(*document));
    text.data = text_output;
    text.capacity = text_capacity;
    text.written = 0u;
    text.required = 0u;
    text.pending_space = 0;
    title.data = document->title;
    title.capacity = sizeof(document->title);
    title.written = 0u;
    title.required = 0u;
    title.pending_space = 0;
    anchor.data = NULL;
    anchor.capacity = 0u;
    anchor.written = 0u;
    anchor.required = 0u;
    anchor.pending_space = 0;

    while (cursor < html_size) {
        size_t next = cursor;
        size_t end;
        size_t name_start;
        size_t name_size;
        int closing;

        while (next < html_size && html[next] != (unsigned char)'<') {
            ++next;
        }
        if (next > cursor && !hidden) {
            if (in_title) {
                decode_text(&title, html + cursor, next - cursor);
            } else {
                decode_text(&text, html + cursor, next - cursor);
            }
            if (active_link >= 0 && !in_title) {
                lh_html_link *link =
                    &document->links[(size_t)active_link];

                anchor.data = link->anchor;
                anchor.capacity = sizeof(link->anchor);
                anchor.written = strlen(link->anchor);
                anchor.required = anchor.written;
                anchor.pending_space = anchor.written > 0u;
                decode_text(&anchor, html + cursor, next - cursor);
                if (anchor.written < anchor.capacity) {
                    anchor.data[anchor.written] = '\0';
                } else {
                    anchor.data[anchor.capacity - 1u] = '\0';
                }
            }
        }
        if (next == html_size) {
            break;
        }
        if (next + 3u < html_size &&
            memcmp(html + next, "<!--", 4u) == 0) {
            size_t comment = next + 4u;

            while (comment + 2u < html_size &&
                   memcmp(html + comment, "-->", 3u) != 0) {
                ++comment;
            }
            cursor = comment + 2u < html_size ? comment + 3u : html_size;
            continue;
        }
        end = find_tag_end(html, html_size, next + 1u);
        if (end == SIZE_MAX) {
            if (!hidden) {
                writer_visible(&text, html + next, 1u);
            }
            cursor = next + 1u;
            continue;
        }
        tag_name(html, next + 1u, end, &closing, &name_start, &name_size);
        if (name_size == 0u) {
            cursor = end + 1u;
            continue;
        }
        if (name_equal(html + name_start, name_size, "script") ||
            name_equal(html + name_start, name_size, "style")) {
            hidden = closing ? 0 : 1;
        } else if (!hidden) {
            if (name_equal(html + name_start, name_size, "title")) {
                in_title = !closing;
            }
            if (block_tag(html + name_start, name_size)) {
                writer_space(&text);
            }
            if (name_equal(html + name_start, name_size, "a")) {
                writer_space(&text);
                if (closing) {
                    active_link = -1;
                } else if (document->link_count < LH_HTML_MAX_LINKS) {
                    const unsigned char *href;
                    size_t href_size;
                    const unsigned char *tag_start = html + name_start;
                    size_t tag_size = end - name_start;

                    if (attribute_value(tag_start, tag_size, "href", &href,
                                        &href_size) &&
                        href_size > 0u &&
                        !starts_with_nocase(href, href_size, "javascript:")) {
                        lh_html_link *link =
                            &document->links[document->link_count];

                        copy_bounded(link->url, sizeof(link->url), href,
                                     href_size);
                        link->anchor[0] = '\0';
                        active_link = (int)document->link_count;
                        ++document->link_count;
                    }
                }
            }
        }
        cursor = end + 1u;
    }

    if (text.written < text.capacity) {
        text.data[text.written] = '\0';
    } else {
        text.data[text.capacity - 1u] = '\0';
    }
    if (title.written < title.capacity) {
        title.data[title.written] = '\0';
    } else {
        title.data[title.capacity - 1u] = '\0';
    }
    document->text = text_output;
    document->text_size = text.written;
    document->text_required = text.required;
    document->truncated = text.required >= text.capacity ||
                          title.required >= title.capacity;
    return 0;
}
