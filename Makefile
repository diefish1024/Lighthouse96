CC ?= cc
CPPFLAGS ?= -Iinclude -D_POSIX_C_SOURCE=200809L
CFLAGS ?= -std=c11 -O2 -g
WARNINGS = -Wall -Wextra -Wpedantic -Werror -Wconversion -Wshadow \
	-Wstrict-prototypes -Wmissing-prototypes
LDFLAGS ?=
LDLIBS ?=
JPEG_CPPFLAGS ?=
JPEG_LDLIBS ?= -ljpeg

BUILD_DIR = build
BIN = $(BUILD_DIR)/lighthouse96
SERVER_SOURCES = src/main.c src/server.c src/http.c src/cache.c src/ui.c \
	src/html.c src/auth.c src/pack.c src/watch.c src/mail.c src/index.c \
	src/mail_protocol.c src/news.c
SERVER_OBJECTS = $(SERVER_SOURCES:src/%.c=$(BUILD_DIR)/%.o)
SERVER_DEPS = $(SERVER_OBJECTS:.o=.d)

TEST_BINS = \
	$(BUILD_DIR)/test_http \
	$(BUILD_DIR)/test_cache \
	$(BUILD_DIR)/test_ui \
	$(BUILD_DIR)/test_html \
	$(BUILD_DIR)/test_auth \
	$(BUILD_DIR)/test_pack \
	$(BUILD_DIR)/test_watch \
	$(BUILD_DIR)/test_mail \
	$(BUILD_DIR)/test_index \
	$(BUILD_DIR)/test_mail_protocol \
	$(BUILD_DIR)/test_news

.PHONY: all clean test integration check image test-image format asan

all: $(BIN)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: src/%.c | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) -MMD -MP -c $< -o $@

$(BIN): $(SERVER_OBJECTS)
	$(CC) $(LDFLAGS) $^ $(LDLIBS) -o $@

$(BUILD_DIR)/test_http: tests/test_http.c src/http.c include/lh_http.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) tests/test_http.c src/http.c -o $@

$(BUILD_DIR)/test_cache: tests/test_cache.c src/cache.c include/lh_cache.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) tests/test_cache.c src/cache.c -o $@

$(BUILD_DIR)/test_ui: tests/test_ui.c src/ui.c include/lh_ui.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) tests/test_ui.c src/ui.c -o $@

$(BUILD_DIR)/test_html: tests/test_html.c src/html.c include/lh_html.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) tests/test_html.c src/html.c -o $@

$(BUILD_DIR)/test_auth: tests/test_auth.c src/auth.c include/lh_auth.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) tests/test_auth.c src/auth.c -o $@

$(BUILD_DIR)/test_pack: tests/test_pack.c src/pack.c include/lh_pack.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) tests/test_pack.c src/pack.c -o $@

$(BUILD_DIR)/test_watch: tests/test_watch.c src/watch.c include/lh_watch.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) tests/test_watch.c src/watch.c -o $@

$(BUILD_DIR)/test_mail: tests/test_mail.c src/mail.c include/lh_mail.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) tests/test_mail.c src/mail.c -o $@

$(BUILD_DIR)/test_index: tests/test_index.c src/index.c include/lh_index.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) tests/test_index.c src/index.c -o $@

$(BUILD_DIR)/test_mail_protocol: tests/test_mail_protocol.c src/mail_protocol.c \
		src/mail.c include/lh_mail_protocol.h include/lh_mail.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) tests/test_mail_protocol.c \
		src/mail_protocol.c src/mail.c -o $@

$(BUILD_DIR)/test_news: tests/test_news.c src/news.c include/lh_news.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARNINGS) tests/test_news.c src/news.c -o $@

test: $(TEST_BINS)
	$(BUILD_DIR)/test_http
	$(BUILD_DIR)/test_cache
	$(BUILD_DIR)/test_ui
	$(BUILD_DIR)/test_html
	$(BUILD_DIR)/test_auth
	$(BUILD_DIR)/test_pack
	$(BUILD_DIR)/test_watch
	$(BUILD_DIR)/test_mail
	$(BUILD_DIR)/test_index
	$(BUILD_DIR)/test_mail_protocol
	$(BUILD_DIR)/test_news

integration: $(BIN)
	python3 tests/test_proxy.py $(BIN)

$(BUILD_DIR)/lighthouse-image-helper: src/image_helper.c src/image.c \
		include/lh_image.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(JPEG_CPPFLAGS) $(CFLAGS) $(WARNINGS) \
		src/image_helper.c src/image.c $(JPEG_LDLIBS) -o $@

$(BUILD_DIR)/test_image: tests/test_image.c src/image.c include/lh_image.h | $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(JPEG_CPPFLAGS) $(CFLAGS) $(WARNINGS) \
		tests/test_image.c src/image.c $(JPEG_LDLIBS) -o $@

image: $(BUILD_DIR)/lighthouse-image-helper

test-image: $(BUILD_DIR)/test_image
	$(BUILD_DIR)/test_image

check: test all

asan:
	$(MAKE) clean
	ASAN_OPTIONS=detect_leaks=0 $(MAKE) \
		CFLAGS="-std=c11 -O1 -g -fsanitize=address,undefined \
		-fno-omit-frame-pointer" LDFLAGS="-fsanitize=address,undefined" check
	$(MAKE) clean
	$(MAKE) check

clean:
	rm -f $(SERVER_OBJECTS) $(SERVER_DEPS) $(TEST_BINS) $(BIN) \
		$(BUILD_DIR)/lighthouse-image-helper $(BUILD_DIR)/test_image

-include $(SERVER_DEPS)
