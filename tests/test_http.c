#include "lh_http.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(condition_)                                                     \
    do {                                                                      \
        if (!(condition_)) {                                                  \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, \
                    #condition_);                                             \
            ++failures;                                                       \
        }                                                                     \
    } while (0)

static lh_http_error_t parse_text(const char *text, lh_http_request_t *request)
{
    return lh_http_parse_request(text, strlen(text), request);
}

static void expect_error(const char *text, lh_http_error_t expected)
{
    lh_http_request_t request;
    lh_http_error_t actual = parse_text(text, &request);

    if (actual != expected) {
        fprintf(stderr, "expected %s, received %s for: %s\n",
                lh_http_strerror(expected), lh_http_strerror(actual), text);
        ++failures;
    }
}

static void test_origin_form(void)
{
    static const char input[] =
        "GET /docs/index.html?q=cache HTTP/1.0\r\n"
        "Host: WWW.Example.COM:8080\r\n"
        "User-Agent: Navigator/3.0\r\n"
        "\r\n";
    lh_http_request_t request;
    lh_http_error_t error = parse_text(input, &request);

    CHECK(error == LH_HTTP_OK);
    CHECK(request.method == LH_HTTP_METHOD_GET);
    CHECK(strcmp(request.host, "www.example.com") == 0);
    CHECK(request.port == 8080u);
    CHECK(strcmp(request.path, "/docs/index.html?q=cache") == 0);
    CHECK(request.header_count == 2u);
    CHECK(request.header_bytes == strlen(input));
    CHECK(strcmp(lh_http_get_header(&request, "user-agent"),
                 "Navigator/3.0") == 0);
    CHECK(lh_http_get_header(&request, "missing") == NULL);
}

static void test_absolute_form(void)
{
    lh_http_request_t request;

    CHECK(parse_text("HEAD http://Example.COM?new=1 HTTP/1.1\r\n\r\n",
                     &request) == LH_HTTP_OK);
    CHECK(request.method == LH_HTTP_METHOD_HEAD);
    CHECK(strcmp(request.host, "example.com") == 0);
    CHECK(request.port == 80u);
    CHECK(strcmp(request.path, "/?new=1") == 0);

    CHECK(parse_text("GET HTTP://EXAMPLE.COM/ HTTP/1.0\r\n"
                     "Host: example.com:80\r\n\r\n", &request) == LH_HTTP_OK);
    CHECK(strcmp(request.host, "example.com") == 0);
}

static void test_upstream_request(void)
{
    static const char input[] =
        "GET http://Example.COM:8080/a?q=1 HTTP/1.1\r\n"
        "Host: example.com:8080\r\n"
        "Proxy-Connection: keep-alive\r\n"
        "Connection: keep-alive\r\n"
        "Accept: text/html\r\n"
        "\r\n";
    static const char expected[] =
        "GET /a?q=1 HTTP/1.0\r\n"
        "Host: example.com:8080\r\n"
        "Accept: text/html\r\n"
        "Connection: close\r\n"
        "\r\n";
    lh_http_request_t request;
    lh_http_error_t error;
    char output[512];
    size_t output_length = 99u;

    CHECK(parse_text(input, &request) == LH_HTTP_OK);
    error = lh_http_build_upstream(&request, output, sizeof(output),
                                   &output_length);
    CHECK(error == LH_HTTP_OK);
    CHECK(output_length == sizeof(expected) - 1u);
    CHECK(memcmp(output, expected, output_length) == 0);
    CHECK(output[output_length] == '\0');

    output[0] = 'x';
    output_length = 99u;
    error = lh_http_build_upstream(&request, output, 12u, &output_length);
    CHECK(error == LH_HTTP_OUTPUT_TOO_SMALL);
    CHECK(output_length == 0u);
    CHECK(output[0] == '\0');
}

static void test_rejected_methods_and_targets(void)
{
    expect_error("POST / HTTP/1.0\r\nHost: example.com\r\n\r\n",
                 LH_HTTP_METHOD_NOT_ALLOWED);
    expect_error("CONNECT example.com:443 HTTP/1.0\r\n\r\n",
                 LH_HTTP_METHOD_NOT_ALLOWED);
    expect_error("GET https://example.com/ HTTP/1.0\r\n\r\n",
                 LH_HTTP_BAD_TARGET);
    expect_error("GET http://user@example.com/ HTTP/1.0\r\n\r\n",
                 LH_HTTP_BAD_HOST);
    expect_error("GET relative/path HTTP/1.0\r\nHost: example.com\r\n\r\n",
                 LH_HTTP_BAD_TARGET);
    expect_error("GET http://example.com/a#fragment HTTP/1.0\r\n\r\n",
                 LH_HTTP_BAD_TARGET);
    expect_error("GET /bad\tpath HTTP/1.0\r\nHost: example.com\r\n\r\n",
                 LH_HTTP_BAD_REQUEST_LINE);
}

static void test_host_rules(void)
{
    static const char overlong_label[] =
        "GET / HTTP/1.0\r\n"
        "Host: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ".example\r\n\r\n";

    expect_error("GET / HTTP/1.0\r\n\r\n", LH_HTTP_MISSING_HOST);
    expect_error("GET / HTTP/1.0\r\nHost: one.example\r\n"
                 "Host: two.example\r\n\r\n", LH_HTTP_BAD_HEADER);
    expect_error("GET http://one.example/ HTTP/1.0\r\n"
                 "Host: two.example\r\n\r\n", LH_HTTP_BAD_HOST);
    expect_error("GET http://one.example:81/ HTTP/1.0\r\n"
                 "Host: one.example\r\n\r\n", LH_HTTP_BAD_HOST);
    expect_error("GET / HTTP/1.0\r\nHost: bad_name.example\r\n\r\n",
                 LH_HTTP_BAD_HOST);
    expect_error("GET / HTTP/1.0\r\nHost: -bad.example\r\n\r\n",
                 LH_HTTP_BAD_HOST);
    expect_error("GET / HTTP/1.0\r\nHost: bad-.example\r\n\r\n",
                 LH_HTTP_BAD_HOST);
    expect_error("GET / HTTP/1.0\r\nHost: bad..example\r\n\r\n",
                 LH_HTTP_BAD_HOST);
    expect_error("GET / HTTP/1.0\r\nHost: [::1]\r\n\r\n",
                 LH_HTTP_BAD_HOST);
    expect_error(overlong_label, LH_HTTP_BAD_HOST);
}

static void test_port_rules(void)
{
    expect_error("GET / HTTP/1.0\r\nHost: example.com:\r\n\r\n",
                 LH_HTTP_BAD_PORT);
    expect_error("GET / HTTP/1.0\r\nHost: example.com:abc\r\n\r\n",
                 LH_HTTP_BAD_PORT);
    expect_error("GET / HTTP/1.0\r\nHost: example.com:0\r\n\r\n",
                 LH_HTTP_BAD_PORT);
    expect_error("GET / HTTP/1.0\r\nHost: example.com:65536\r\n\r\n",
                 LH_HTTP_BAD_PORT);
    expect_error("GET / HTTP/1.0\r\nHost: example.com:80:90\r\n\r\n",
                 LH_HTTP_BAD_HOST);
}

static void test_header_syntax(void)
{
    expect_error("GET / HTTP/1.0\r\nHost: example.com\r\n"
                 " folded: no\r\n\r\n", LH_HTTP_BAD_HEADER);
    expect_error("GET / HTTP/1.0\r\nHost: example.com\r\n"
                 "\tFolded: no\r\n\r\n", LH_HTTP_BAD_HEADER);
    expect_error("GET / HTTP/1.0\r\nHost: example.com\r\n"
                 "Bad : value\r\n\r\n", LH_HTTP_BAD_HEADER);
    expect_error("GET / HTTP/1.0\r\nHost: example.com\r\n"
                 "X-Test: has\ttab\r\n\r\n", LH_HTTP_BAD_HEADER);
    expect_error("GET / HTTP/1.0\r\nHost: example.com\r\n"
                 "No-Colon\r\n\r\n", LH_HTTP_BAD_HEADER);
    expect_error("GET / HTTP/9.9\r\nHost: example.com\r\n\r\n",
                 LH_HTTP_BAD_VERSION);
    expect_error("GET / HTTP/1.0\nHost: example.com\n\n",
                 LH_HTTP_INCOMPLETE);
}

static void test_complete_buffer_requirement(void)
{
    static const char trailing[] =
        "GET / HTTP/1.0\r\nHost: example.com\r\n\r\nextra";
    lh_http_request_t request;
    char large[LH_HTTP_MAX_HEADER_BYTES + 1u];

    CHECK(lh_http_parse_request(trailing, sizeof(trailing) - 1u, &request) ==
          LH_HTTP_BAD_HEADER);
    memset(large, 'x', sizeof(large));
    CHECK(lh_http_parse_request(large, sizeof(large), &request) ==
          LH_HTTP_TOO_LARGE);
    CHECK(lh_http_parse_request(NULL, 0u, &request) ==
          LH_HTTP_INVALID_ARGUMENT);
    CHECK(lh_http_parse_request("", 0u, NULL) ==
          LH_HTTP_INVALID_ARGUMENT);
}

static void test_field_limits(void)
{
    lh_http_request_t request;
    char input[4096];
    char long_host[LH_HTTP_MAX_HOST + 2u];
    char long_path[LH_HTTP_MAX_PATH + 2u];
    char long_name[LH_HTTP_MAX_HEADER_NAME + 2u];
    char long_value[LH_HTTP_MAX_HEADER_VALUE + 2u];
    size_t used;
    unsigned int index;

    memset(long_host, 'a', sizeof(long_host) - 1u);
    long_host[sizeof(long_host) - 1u] = '\0';
    used = (size_t)snprintf(input, sizeof(input),
                            "GET / HTTP/1.0\r\nHost: %s\r\n\r\n", long_host);
    CHECK(used < sizeof(input));
    CHECK(lh_http_parse_request(input, used, &request) ==
          LH_HTTP_FIELD_TOO_LONG);

    long_path[0] = '/';
    memset(long_path + 1u, 'a', sizeof(long_path) - 2u);
    long_path[sizeof(long_path) - 1u] = '\0';
    used = (size_t)snprintf(input, sizeof(input),
                            "GET %s HTTP/1.0\r\nHost: example.com\r\n\r\n",
                            long_path);
    CHECK(used < sizeof(input));
    CHECK(lh_http_parse_request(input, used, &request) ==
          LH_HTTP_FIELD_TOO_LONG);

    memset(long_name, 'X', sizeof(long_name) - 1u);
    long_name[sizeof(long_name) - 1u] = '\0';
    used = (size_t)snprintf(input, sizeof(input),
                            "GET / HTTP/1.0\r\nHost: example.com\r\n"
                            "%s: value\r\n\r\n", long_name);
    CHECK(used < sizeof(input));
    CHECK(lh_http_parse_request(input, used, &request) ==
          LH_HTTP_FIELD_TOO_LONG);

    memset(long_value, 'v', sizeof(long_value) - 1u);
    long_value[sizeof(long_value) - 1u] = '\0';
    used = (size_t)snprintf(input, sizeof(input),
                            "GET / HTTP/1.0\r\nHost: example.com\r\n"
                            "X-Long: %s\r\n\r\n", long_value);
    CHECK(used < sizeof(input));
    CHECK(lh_http_parse_request(input, used, &request) ==
          LH_HTTP_FIELD_TOO_LONG);

    used = (size_t)snprintf(input, sizeof(input),
                            "GET / HTTP/1.0\r\nHost: example.com\r\n");
    for (index = 0u; index < LH_HTTP_MAX_HEADERS; ++index) {
        int written = snprintf(input + used, sizeof(input) - used,
                               "X-%u: yes\r\n", index);
        CHECK(written > 0);
        used += (size_t)written;
    }
    CHECK(used + 2u < sizeof(input));
    memcpy(input + used, "\r\n", 2u);
    used += 2u;
    CHECK(lh_http_parse_request(input, used, &request) ==
          LH_HTTP_TOO_MANY_HEADERS);
}

int main(void)
{
    test_origin_form();
    test_absolute_form();
    test_upstream_request();
    test_rejected_methods_and_targets();
    test_host_rules();
    test_port_rules();
    test_header_syntax();
    test_complete_buffer_requirement();
    test_field_limits();

    if (failures != 0) {
        fprintf(stderr, "%d HTTP test(s) failed\n", failures);
        return EXIT_FAILURE;
    }
    puts("HTTP parser tests passed");
    return EXIT_SUCCESS;
}
