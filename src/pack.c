#include "lh_pack.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define PACK_PATH_BYTES 1400u
#define PACK_COPY_BYTES 8192u

typedef struct {
    uint64_t hash;
    size_t volume;
    char relative_path[96];
} pack_item;

uint64_t lh_pack_content_hash(const void *data, size_t size)
{
    const unsigned char *bytes = data;
    uint64_t value = UINT64_C(14695981039346656037);
    size_t index;

    if (data == NULL && size != 0u) {
        return 0u;
    }
    for (index = 0u; index < size; ++index) {
        value ^= (uint64_t)bytes[index];
        value *= UINT64_C(1099511628211);
    }
    return value;
}

static int safe_component(const char *text, size_t maximum)
{
    size_t size;
    size_t index;

    if (text == NULL) {
        return 0;
    }
    size = strlen(text);
    if (size == 0u || size > maximum) {
        return 0;
    }
    for (index = 0u; index < size; ++index) {
        unsigned char value = (unsigned char)text[index];

        if (!isalnum(value) && value != (unsigned char)'-' &&
            value != (unsigned char)'_' && value != (unsigned char)'.') {
            return 0;
        }
    }
    return strcmp(text, ".") != 0 && strcmp(text, "..") != 0;
}

static int make_directory(const char *path)
{
    struct stat status;

    if (mkdir(path, 0700) == 0) {
        return 0;
    }
    if (errno == EEXIST && stat(path, &status) == 0 &&
        S_ISDIR(status.st_mode)) {
        return 0;
    }
    return -1;
}

static int make_tree(const char *path)
{
    char copy[PACK_PATH_BYTES];
    size_t size = strlen(path);
    size_t index;

    if (size == 0u || size >= sizeof(copy)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    (void)memcpy(copy, path, size + 1u);
    for (index = 1u; index < size; ++index) {
        if (copy[index] == '/') {
            copy[index] = '\0';
            if (copy[0] != '\0' && make_directory(copy) != 0) {
                return -1;
            }
            copy[index] = '/';
        }
    }
    return make_directory(copy);
}

static int write_all(int fd, const void *data, size_t size)
{
    const unsigned char *cursor = data;

    while (size > 0u) {
        ssize_t count = write(fd, cursor, size);

        if (count > 0) {
            cursor += (size_t)count;
            size -= (size_t)count;
        } else if (count == 0) {
            errno = EIO;
            return -1;
        } else if (errno != EINTR) {
            return -1;
        }
    }
    return 0;
}

static int file_matches(const char *path, const unsigned char *data,
                        size_t size)
{
    unsigned char buffer[PACK_COPY_BYTES];
    struct stat status;
    size_t offset = 0u;
    int fd = open(path, O_RDONLY);

    if (fd < 0) {
        return errno == ENOENT ? 0 : -1;
    }
    if (fstat(fd, &status) != 0 || status.st_size < 0 ||
        (uint64_t)status.st_size != (uint64_t)size) {
        (void)close(fd);
        return 0;
    }
    while (offset < size) {
        size_t wanted = size - offset < sizeof(buffer) ?
                            size - offset : sizeof(buffer);
        ssize_t count = read(fd, buffer, wanted);

        if (count > 0) {
            if (memcmp(buffer, data + offset, (size_t)count) != 0) {
                (void)close(fd);
                return 0;
            }
            offset += (size_t)count;
        } else if (count == 0) {
            (void)close(fd);
            return 0;
        } else if (errno != EINTR) {
            (void)close(fd);
            return -1;
        }
    }
    if (close(fd) != 0) {
        return -1;
    }
    return 1;
}

static int atomic_write(const char *path, const void *data, size_t size)
{
    char temporary[PACK_PATH_BYTES];
    int written = snprintf(temporary, sizeof(temporary), "%s.tmp-%ld", path,
                           (long)getpid());
    int fd;

    if (written < 0 || (size_t)written >= sizeof(temporary)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    fd = open(temporary, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        return -1;
    }
    if (write_all(fd, data, size) != 0 || fsync(fd) != 0 ||
        close(fd) != 0) {
        int saved = errno;
        (void)close(fd);
        (void)unlink(temporary);
        errno = saved;
        return -1;
    }
    if (rename(temporary, path) != 0) {
        int saved = errno;
        (void)unlink(temporary);
        errno = saved;
        return -1;
    }
    return 0;
}

static const char *extension_for(const char *content_type)
{
    if (strncmp(content_type, "text/html", 9u) == 0) {
        return "html";
    }
    if (strncmp(content_type, "text/plain", 10u) == 0) {
        return "txt";
    }
    if (strncmp(content_type, "image/jpeg", 10u) == 0) {
        return "jpg";
    }
    if (strncmp(content_type, "image/gif", 9u) == 0) {
        return "gif";
    }
    if (strncmp(content_type, "image/png", 9u) == 0) {
        return "png";
    }
    return "bin";
}

static size_t html_escape(char *output, size_t capacity, const char *text)
{
    size_t required = 0u;

    while (*text != '\0') {
        const char *replacement = NULL;
        size_t replacement_size;

        switch (*text) {
        case '&':
            replacement = "&amp;";
            break;
        case '<':
            replacement = "&lt;";
            break;
        case '>':
            replacement = "&gt;";
            break;
        case '"':
            replacement = "&quot;";
            break;
        case '\'':
            replacement = "&#39;";
            break;
        default:
            break;
        }
        if (replacement == NULL) {
            if (required + 1u < capacity) {
                output[required] = *text;
            }
            ++required;
        } else {
            replacement_size = strlen(replacement);
            if (required < capacity) {
                size_t available = capacity - required - 1u;
                size_t copied = replacement_size < available ?
                                    replacement_size : available;
                (void)memcpy(output + required, replacement, copied);
            }
            required += replacement_size;
        }
        ++text;
    }
    if (capacity > 0u) {
        output[required < capacity ? required : capacity - 1u] = '\0';
    }
    return required;
}

static lh_pack_result validate_documents(const lh_pack_document *documents,
                                         size_t count)
{
    size_t index;

    if ((documents == NULL && count != 0u) || count > LH_PACK_MAX_DOCUMENTS) {
        return LH_PACK_INVALID;
    }
    for (index = 0u; index < count; ++index) {
        const lh_pack_document *document = &documents[index];

        if (document->source_url == NULL || document->title == NULL ||
            document->content_type == NULL ||
            (document->data == NULL && document->size != 0u) ||
            strlen(document->source_url) == 0u ||
            strlen(document->source_url) > LH_PACK_MAX_URL_BYTES ||
            strlen(document->title) > LH_PACK_MAX_TITLE_BYTES ||
            strlen(document->content_type) == 0u ||
            strlen(document->content_type) >
                LH_PACK_MAX_CONTENT_TYPE_BYTES ||
            document->fetched_at < 0) {
            return LH_PACK_INVALID;
        }
    }
    return LH_PACK_OK;
}

static int append_index_row(char **buffer, size_t *used, size_t *capacity,
                            const lh_pack_document *document,
                            const pack_item *item)
{
    char escaped_title[(LH_PACK_MAX_TITLE_BYTES * 6u) + 1u];
    char escaped_url[(LH_PACK_MAX_URL_BYTES * 6u) + 1u];
    char row[16000];
    int count;

    (void)html_escape(escaped_title, sizeof(escaped_title), document->title);
    (void)html_escape(escaped_url, sizeof(escaped_url), document->source_url);
    count = snprintf(
        row, sizeof(row),
        "<TR><TD><A HREF=\"%s\">%s</A><BR><FONT SIZE=\"-1\">"
        "%s</FONT></TD><TD ALIGN=\"RIGHT\">%zu bytes</TD></TR>\n",
        item->relative_path, escaped_title[0] != '\0' ?
                                 escaped_title : "(untitled)",
        escaped_url, document->size);
    if (count < 0 || (size_t)count >= sizeof(row)) {
        return -1;
    }
    if (*used + (size_t)count + 1u > *capacity) {
        size_t next = *capacity == 0u ? 8192u : *capacity * 2u;
        char *replacement;

        while (next < *used + (size_t)count + 1u) {
            next *= 2u;
        }
        replacement = realloc(*buffer, next);
        if (replacement == NULL) {
            return -1;
        }
        *buffer = replacement;
        *capacity = next;
    }
    (void)memcpy(*buffer + *used, row, (size_t)count);
    *used += (size_t)count;
    (*buffer)[*used] = '\0';
    return 0;
}

lh_pack_result lh_pack_build(const lh_pack_options *options,
                             const lh_pack_document *documents,
                             size_t document_count,
                             lh_pack_stats *stats)
{
    static const char index_start[] =
        "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n"
        "<HTML><HEAD><TITLE>Lighthouse 96 Offline Pack</TITLE></HEAD>\n"
        "<BODY BGCOLOR=\"#001B44\" TEXT=\"#E6E6E6\" LINK=\"#FFC44D\">\n"
        "<H1>LIGHTHOUSE 96 Offline Pack</H1>\n"
        "<TABLE WIDTH=\"100%\" BORDER=\"1\" CELLPADDING=\"5\">\n";
    static const char index_end[] =
        "</TABLE><P>Dial once, read all day.</P></BODY></HTML>\n";
    char user_root[PACK_PATH_BYTES];
    char index_path[PACK_PATH_BYTES];
    char manifest_path[PACK_PATH_BYTES];
    pack_item *items = NULL;
    char *index_html = NULL;
    size_t index_used = 0u;
    size_t index_capacity = 0u;
    unsigned char *manifest = NULL;
    uint64_t volume_limit;
    uint64_t current_volume_size = 0u;
    size_t current_volume = 1u;
    size_t document_index;
    lh_pack_stats local_stats;
    lh_pack_result result;

    (void)memset(&local_stats, 0, sizeof(local_stats));
    if (options == NULL || options->root == NULL ||
        !safe_component(options->user_id, LH_PACK_MAX_USER_BYTES) ||
        strlen(options->root) == 0u ||
        strlen(options->root) > 1024u) {
        return LH_PACK_INVALID;
    }
    result = validate_documents(documents, document_count);
    if (result != LH_PACK_OK) {
        return result;
    }
    volume_limit = options->volume_bytes == 0u ?
                       LH_PACK_DEFAULT_VOLUME_BYTES :
                       options->volume_bytes;
    if (volume_limit == 0u) {
        return LH_PACK_INVALID;
    }
    if (snprintf(user_root, sizeof(user_root), "%s/%s", options->root,
                 options->user_id) < 0 ||
        make_tree(user_root) != 0) {
        return LH_PACK_IO_ERROR;
    }
    items = calloc(document_count == 0u ? 1u : document_count,
                   sizeof(*items));
    if (items == NULL) {
        return LH_PACK_IO_ERROR;
    }

    for (document_index = 0u; document_index < document_count;
         ++document_index) {
        const lh_pack_document *document = &documents[document_index];
        char volume_path[PACK_PATH_BYTES];
        char object_path[PACK_PATH_BYTES];
        const char *extension = extension_for(document->content_type);
        int match;
        int count;

        if (current_volume_size > 0u &&
            (uint64_t)document->size >
                volume_limit - current_volume_size) {
            ++current_volume;
            current_volume_size = 0u;
        }
        if ((uint64_t)document->size > volume_limit) {
            result = LH_PACK_TOO_LARGE;
            goto cleanup;
        }
        items[document_index].hash =
            lh_pack_content_hash(document->data, document->size);
        items[document_index].volume = current_volume;
        count = snprintf(items[document_index].relative_path,
                         sizeof(items[document_index].relative_path),
                         "volume-%03zu/%016" PRIx64 ".%s", current_volume,
                         items[document_index].hash, extension);
        if (count < 0 ||
            (size_t)count >= sizeof(items[document_index].relative_path)) {
            result = LH_PACK_IO_ERROR;
            goto cleanup;
        }
        count = snprintf(volume_path, sizeof(volume_path), "%s/volume-%03zu",
                         user_root, current_volume);
        if (count < 0 || (size_t)count >= sizeof(volume_path) ||
            make_directory(volume_path) != 0) {
            result = LH_PACK_IO_ERROR;
            goto cleanup;
        }
        count = snprintf(object_path, sizeof(object_path), "%s/%016" PRIx64
                         ".%s", volume_path, items[document_index].hash,
                         extension);
        if (count < 0 || (size_t)count >= sizeof(object_path)) {
            result = LH_PACK_IO_ERROR;
            goto cleanup;
        }
        match = file_matches(object_path, document->data, document->size);
        if (match < 0) {
            result = LH_PACK_IO_ERROR;
            goto cleanup;
        }
        if (match == 0) {
            struct stat existing;

            if (stat(object_path, &existing) == 0) {
                result = LH_PACK_COLLISION;
                goto cleanup;
            }
            if (atomic_write(object_path, document->data, document->size) !=
                0) {
                result = LH_PACK_IO_ERROR;
                goto cleanup;
            }
            ++local_stats.new_objects;
            local_stats.bytes_written += (uint64_t)document->size;
        } else {
            ++local_stats.reused_objects;
        }
        current_volume_size += (uint64_t)document->size;
        local_stats.logical_bytes += (uint64_t)document->size;
    }

    index_capacity = sizeof(index_start) + sizeof(index_end) + 1u;
    index_html = malloc(index_capacity);
    if (index_html == NULL) {
        result = LH_PACK_IO_ERROR;
        goto cleanup;
    }
    (void)memcpy(index_html, index_start, sizeof(index_start) - 1u);
    index_used = sizeof(index_start) - 1u;
    index_html[index_used] = '\0';
    for (document_index = 0u; document_index < document_count;
         ++document_index) {
        if (append_index_row(&index_html, &index_used, &index_capacity,
                             &documents[document_index],
                             &items[document_index]) != 0) {
            result = LH_PACK_IO_ERROR;
            goto cleanup;
        }
    }
    if (index_used + sizeof(index_end) > index_capacity) {
        char *replacement =
            realloc(index_html, index_used + sizeof(index_end));
        if (replacement == NULL) {
            result = LH_PACK_IO_ERROR;
            goto cleanup;
        }
        index_html = replacement;
        index_capacity = index_used + sizeof(index_end);
    }
    (void)memcpy(index_html + index_used, index_end, sizeof(index_end));
    index_used += sizeof(index_end) - 1u;

    manifest = calloc(document_count == 0u ? 1u : document_count, 32u);
    if (manifest == NULL) {
        result = LH_PACK_IO_ERROR;
        goto cleanup;
    }
    for (document_index = 0u; document_index < document_count;
         ++document_index) {
        unsigned char *record = manifest + (document_index * 32u);
        uint64_t size = (uint64_t)documents[document_index].size;

        record[0] = (unsigned char)(items[document_index].hash >> 56);
        record[1] = (unsigned char)(items[document_index].hash >> 48);
        record[2] = (unsigned char)(items[document_index].hash >> 40);
        record[3] = (unsigned char)(items[document_index].hash >> 32);
        record[4] = (unsigned char)(items[document_index].hash >> 24);
        record[5] = (unsigned char)(items[document_index].hash >> 16);
        record[6] = (unsigned char)(items[document_index].hash >> 8);
        record[7] = (unsigned char)items[document_index].hash;
        record[8] = (unsigned char)(size >> 56);
        record[9] = (unsigned char)(size >> 48);
        record[10] = (unsigned char)(size >> 40);
        record[11] = (unsigned char)(size >> 32);
        record[12] = (unsigned char)(size >> 24);
        record[13] = (unsigned char)(size >> 16);
        record[14] = (unsigned char)(size >> 8);
        record[15] = (unsigned char)size;
        record[16] = (unsigned char)(items[document_index].volume >> 24);
        record[17] = (unsigned char)(items[document_index].volume >> 16);
        record[18] = (unsigned char)(items[document_index].volume >> 8);
        record[19] = (unsigned char)items[document_index].volume;
    }
    if (snprintf(index_path, sizeof(index_path), "%s/index.html",
                 user_root) < 0 ||
        snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.lhm",
                 user_root) < 0 ||
        atomic_write(index_path, index_html, index_used) != 0 ||
        atomic_write(manifest_path, manifest, document_count * 32u) != 0) {
        result = LH_PACK_IO_ERROR;
        goto cleanup;
    }
    local_stats.documents = document_count;
    local_stats.volumes = document_count == 0u ? 0u : current_volume;
    if (stats != NULL) {
        *stats = local_stats;
    }
    result = LH_PACK_OK;

cleanup:
    free(manifest);
    free(index_html);
    free(items);
    return result;
}

const char *lh_pack_strerror(lh_pack_result result)
{
    switch (result) {
    case LH_PACK_OK:
        return "success";
    case LH_PACK_INVALID:
        return "invalid offline pack input";
    case LH_PACK_IO_ERROR:
        return "offline pack I/O error";
    case LH_PACK_TOO_LARGE:
        return "document exceeds volume size";
    case LH_PACK_COLLISION:
        return "content hash collision";
    default:
        return "unknown offline pack error";
    }
}

