#include "lh_ui.h"

#include <assert.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static void test_home_status_and_size(void)
{
    lh_ui_status status = {
        1,
        1234U,
        700U,
        534U,
        321U,
        18400000U,
        567U,
        1000U,
        1720000000U,
        "0.1<&\"'"
    };
    char page[LH_UI_HOME_MAX_BYTES + 1U];
    size_t length = lh_ui_render_home(page, sizeof(page), &status);
    size_t measured = lh_ui_render_home(NULL, 0U, &status);

    assert(length == strlen(page));
    assert(length == measured);
    assert(length < LH_UI_HOME_MAX_BYTES);
    assert(strstr(page, "HTML 3.2 Final") != NULL);
    assert(strstr(page, "ONLINE") != NULL);
    assert(strstr(page, "1,234") != NULL);
    assert(strstr(page, "700") != NULL);
    assert(strstr(page, "534") != NULL);
    assert(strstr(page, "321") != NULL);
    assert(strstr(page, "18,400,000 bytes") != NULL);
    assert(strstr(page, "567 bytes") != NULL);
    assert(strstr(page, "1,000 bytes") != NULL);
    assert(strstr(page, "56.7%") != NULL);
    assert(strstr(page, "1,720,000,000") != NULL);
    assert(strstr(page, "0.1&lt;&amp;&quot;&#39;") != NULL);
    assert(strstr(page, "<SCRIPT") == NULL);
    assert(strstr(page, "<STYLE") == NULL);
    assert(strstr(page, "javascript:") == NULL);
}

static void test_home_offline_and_empty_status(void)
{
    char page[4096];
    size_t length = lh_ui_render_home(page, sizeof(page), NULL);

    assert(length == strlen(page));
    assert(strstr(page, "OFFLINE") != NULL);
    assert(strstr(page, "unknown") != NULL);
    assert(strstr(page, "0.0%") != NULL);
}

static void test_truncation_is_terminated(void)
{
    lh_ui_status status = {0};
    char guarded[10];
    size_t length;

    memset(guarded, 'X', sizeof(guarded));
    length = lh_ui_render_home(guarded, 8U, &status);

    assert(length > 8U);
    assert(guarded[7] == '\0');
    assert(guarded[8] == 'X');
    assert(guarded[9] == 'X');
}

static void test_error_escapes_dynamic_text(void)
{
    char page[4096];
    const char *title = "Bad <request> & \"quote\" 'mark'";
    const char *message =
        "<script>alert(\"x\")</script> & broken='yes'";
    size_t length =
        lh_ui_render_error(page, sizeof(page), 400U, title, message,
                           "v<&\"'");

    assert(length == strlen(page));
    assert(strstr(page, "400 &middot; Bad &lt;request&gt; &amp; "
                        "&quot;quote&quot; &#39;mark&#39;") != NULL);
    assert(strstr(page, "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; "
                        "&amp; broken=&#39;yes&#39;") != NULL);
    assert(strstr(page, "v&lt;&amp;&quot;&#39;") != NULL);
    assert(strstr(page, "<script>") == NULL);
    assert(strstr(page, "Bad <request>") == NULL);
}

static void test_error_null_defaults(void)
{
    char page[2048];
    size_t length =
        lh_ui_render_error(page, sizeof(page), 500U, NULL, NULL, NULL);

    assert(length == strlen(page));
    assert(strstr(page, "Request failed") != NULL);
    assert(strstr(page, "The request could not be completed.") != NULL);
    assert(strstr(page, "unknown") != NULL);
}

static void test_feature_pages_escape_dynamic_values(void)
{
    char page[LH_UI_PAGE_MAX_BYTES + 1U];
    lh_ui_search_item search = {
        "<paper>", "http://example.test/?a=1&b=2", "web",
        "title & body", 1234, 1
    };
    lh_ui_subscription_item watch = {
        7U, "http://example.test/a&b", "daily", 200, 100, "<News>"
    };
    lh_ui_mail_item mail = {
        9U, 3U, 100, "Alice <alice@example.test>", "Status & notes",
        1, 75
    };
    size_t length;

    length = lh_ui_render_search(page, sizeof(page), "<query>", &search, 1u,
                                 1u, "alice", "v1");
    assert(length == strlen(page));
    assert(strstr(page, "&lt;query&gt;") != NULL);
    assert(strstr(page, "title &amp; body") != NULL);
    assert(strstr(page, "1.234") != NULL);

    length = lh_ui_render_subscriptions(page, sizeof(page), &watch, 1u,
                                        "alice", "added & ready", "v1");
    assert(length == strlen(page));
    assert(strstr(page, "&lt;News&gt;") != NULL);
    assert(strstr(page, "added &amp; ready") != NULL);

    length = lh_ui_render_mailbox(page, sizeof(page), &mail, 1u, 1u,
                                  "alice", "", "v1");
    assert(length == strlen(page));
    assert(strstr(page, "Status &amp; notes") != NULL);
    assert(strstr(page, "QUARANTINE") != NULL);
}

int main(void)
{
    test_home_status_and_size();
    test_home_offline_and_empty_status();
    test_truncation_is_terminated();
    test_error_escapes_dynamic_text();
    test_error_null_defaults();
    test_feature_pages_escape_dynamic_values();
    puts("test_ui: ok");
    return 0;
}
