#include "lh_html.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_extracts_visible_text_title_and_links(void)
{
    static const unsigned char html[] =
        "<html><head><title> Course &amp; News </title>"
        "<style>hidden style</style></head><body>"
        "<h1>Welcome</h1><!-- ignore me --><p>New&nbsp;paper</p>"
        "<a href=\"paper.html\">Read <b>the paper</b></a>"
        "<a href='javascript:bad()'>bad</a>"
        "<script>hidden script</script></body></html>";
    char text[1024];
    lh_html_document document;

    assert(lh_html_extract(html, sizeof(html) - 1u, text, sizeof(text),
                           &document) == 0);
    assert(strcmp(document.title, "Course & News") == 0);
    assert(strstr(text, "Welcome New paper Read the paper bad") != NULL);
    assert(strstr(text, "hidden") == NULL);
    assert(document.link_count == 1u);
    assert(strcmp(document.links[0].url, "paper.html") == 0);
    assert(strcmp(document.links[0].anchor, "Read the paper") == 0);
}

static void test_malformed_and_truncation_are_bounded(void)
{
    static const unsigned char html[] =
        "alpha <broken beta &unknown; gamma <p>delta";
    char guarded[12];
    lh_html_document document;

    (void)memset(guarded, 'X', sizeof(guarded));
    assert(lh_html_extract(html, sizeof(html) - 1u, guarded, 10u,
                           &document) == 0);
    assert(guarded[9] == '\0');
    assert(guarded[10] == 'X');
    assert(document.truncated);
    assert(document.text_required >= document.text_size);
}

int main(void)
{
    test_extracts_visible_text_title_and_links();
    test_malformed_and_truncation_are_bounded();
    puts("test_html: ok");
    return 0;
}
