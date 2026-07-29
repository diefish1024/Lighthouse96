#ifndef LH_HTML_H
#define LH_HTML_H

#include <stddef.h>

#define LH_HTML_MAX_TITLE_BYTES 256u
#define LH_HTML_MAX_LINKS 128u
#define LH_HTML_MAX_URL_BYTES 2048u
#define LH_HTML_MAX_ANCHOR_BYTES 256u

typedef struct {
    char url[LH_HTML_MAX_URL_BYTES + 1u];
    char anchor[LH_HTML_MAX_ANCHOR_BYTES + 1u];
} lh_html_link;

typedef struct {
    char title[LH_HTML_MAX_TITLE_BYTES + 1u];
    char *text;
    size_t text_size;
    size_t text_required;
    lh_html_link links[LH_HTML_MAX_LINKS];
    size_t link_count;
    int truncated;
} lh_html_document;

/*
 * Tolerantly extracts visible text, title, links and anchor text from an HTML
 * byte stream. UTF-8 bytes are preserved; ASCII whitespace is normalized.
 * The caller owns text_output. Malformed markup is treated as text or skipped,
 * never followed recursively.
 */
int lh_html_extract(const unsigned char *html, size_t html_size,
                    char *text_output, size_t text_capacity,
                    lh_html_document *document);

#endif

