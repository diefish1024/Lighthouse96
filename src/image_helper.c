#include "lh_image.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t read_u32(const unsigned char *data)
{
    return ((uint32_t)data[0] << 24u) |
           ((uint32_t)data[1] << 16u) |
           ((uint32_t)data[2] << 8u) |
           (uint32_t)data[3];
}

static void write_u32(unsigned char *data, uint32_t value)
{
    data[0] = (unsigned char)(value >> 24u);
    data[1] = (unsigned char)(value >> 16u);
    data[2] = (unsigned char)(value >> 8u);
    data[3] = (unsigned char)value;
}

static int write_all(FILE *stream, const unsigned char *data, size_t size)
{
    while (size > 0u) {
        size_t written = fwrite(data, 1u, size, stream);

        if (written == 0u) {
            return -1;
        }
        data += written;
        size -= written;
    }
    return 0;
}

static int read_all(FILE *stream, unsigned char *data, size_t size)
{
    while (size > 0u) {
        size_t received = fread(data, 1u, size, stream);

        if (received == 0u) {
            return -1;
        }
        data += received;
        size -= received;
    }
    return 0;
}

static int send_response(lh_image_status status, uint32_t width,
                         uint32_t height, const unsigned char *data,
                         size_t data_size)
{
    unsigned char header[4u + LH_IMAGE_HELPER_RESPONSE_HEADER_BYTES];
    uint32_t frame_size;

    if (data_size > UINT32_MAX -
                        LH_IMAGE_HELPER_RESPONSE_HEADER_BYTES) {
        return -1;
    }
    frame_size = (uint32_t)LH_IMAGE_HELPER_RESPONSE_HEADER_BYTES +
                 (uint32_t)data_size;
    write_u32(header, frame_size);
    header[4] = (unsigned char)LH_IMAGE_HELPER_VERSION;
    header[5] = (unsigned char)status;
    header[6] = 0u;
    header[7] = 0u;
    write_u32(header + 8u, width);
    write_u32(header + 12u, height);
    write_u32(header + 16u, (uint32_t)data_size);
    if (write_all(stdout, header, sizeof(header)) != 0 ||
        (data_size > 0u && write_all(stdout, data, data_size) != 0) ||
        fflush(stdout) != 0) {
        return -1;
    }
    return 0;
}

static int send_error(lh_image_status status)
{
    const char *message = lh_image_status_string(status);

    return send_response(status, 0u, 0u,
                         (const unsigned char *)message, strlen(message));
}

static int process_frame(const unsigned char *frame, size_t frame_size)
{
    lh_image_options options;
    lh_image_result result;
    lh_image_status status;
    unsigned char *encoded;
    uint32_t input_size;
    uint32_t output_capacity;
    uint32_t maximum_width;
    uint32_t maximum_height;
    unsigned int flags;
    unsigned int quality;

    if (frame_size < LH_IMAGE_HELPER_REQUEST_HEADER_BYTES) {
        return send_error(LH_IMAGE_ERR_PROTOCOL);
    }
    flags = frame[1];
    quality = frame[2];
    maximum_width = read_u32(frame + 4u);
    maximum_height = read_u32(frame + 8u);
    output_capacity = read_u32(frame + 12u);
    input_size = read_u32(frame + 16u);
    if (frame[0] != (unsigned char)LH_IMAGE_HELPER_VERSION ||
        (flags & ~LH_IMAGE_HELPER_FLAG_GRAYSCALE) != 0u ||
        frame[3] != 0u ||
        input_size != frame_size - LH_IMAGE_HELPER_REQUEST_HEADER_BYTES ||
        input_size == 0u ||
        input_size > LH_IMAGE_DEFAULT_MAX_INPUT_BYTES ||
        output_capacity == 0u ||
        output_capacity > LH_IMAGE_DEFAULT_MAX_OUTPUT_BYTES ||
        maximum_width == 0u ||
        maximum_width > LH_IMAGE_DEFAULT_MAX_DIMENSION ||
        maximum_height == 0u ||
        maximum_height > LH_IMAGE_DEFAULT_MAX_DIMENSION ||
        quality < 10u || quality > 95u) {
        return send_error(LH_IMAGE_ERR_PROTOCOL);
    }

    encoded = (unsigned char *)malloc((size_t)output_capacity);
    if (encoded == NULL) {
        return send_error(LH_IMAGE_ERR_NO_MEMORY);
    }
    lh_image_options_default(&options);
    options.max_width = maximum_width;
    options.max_height = maximum_height;
    options.max_output_bytes = output_capacity;
    options.quality = quality;
    options.grayscale =
        (flags & LH_IMAGE_HELPER_FLAG_GRAYSCALE) != 0u;
    status = lh_image_transform_jpeg(
        frame + LH_IMAGE_HELPER_REQUEST_HEADER_BYTES, (size_t)input_size,
        &options, encoded, (size_t)output_capacity, &result);
    if (status == LH_IMAGE_OK) {
        int send_status = send_response(status, result.width, result.height,
                                        encoded, result.output_size);

        free(encoded);
        return send_status;
    }
    free(encoded);
    return send_error(status);
}

int main(void)
{
    unsigned char size_bytes[4];

    for (;;) {
        uint32_t frame_size;
        unsigned char *frame;
        size_t received = fread(size_bytes, 1u, sizeof(size_bytes), stdin);

        if (received == 0u && feof(stdin)) {
            return 0;
        }
        if (received != sizeof(size_bytes)) {
            (void)send_error(LH_IMAGE_ERR_PROTOCOL);
            return 1;
        }
        frame_size = read_u32(size_bytes);
        if (frame_size == 0u ||
            frame_size > LH_IMAGE_HELPER_MAX_FRAME_BYTES) {
            (void)send_error(frame_size >
                                     LH_IMAGE_HELPER_MAX_FRAME_BYTES
                                 ? LH_IMAGE_ERR_INPUT_LIMIT
                                 : LH_IMAGE_ERR_PROTOCOL);
            return 1;
        }
        frame = (unsigned char *)malloc((size_t)frame_size);
        if (frame == NULL) {
            (void)send_error(LH_IMAGE_ERR_NO_MEMORY);
            return 1;
        }
        if (read_all(stdin, frame, (size_t)frame_size) != 0) {
            free(frame);
            (void)send_error(LH_IMAGE_ERR_PROTOCOL);
            return 1;
        }
        if (process_frame(frame, (size_t)frame_size) != 0) {
            free(frame);
            return 1;
        }
        free(frame);
    }
}
