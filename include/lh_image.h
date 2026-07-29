#ifndef LH_IMAGE_H
#define LH_IMAGE_H

#include <stddef.h>
#include <stdint.h>

/*
 * These are absolute library limits. Callers should normally use the smaller
 * defaults. The helper process always uses the defaults so one request cannot
 * consume the server's entire address space.
 */
#define LH_IMAGE_HARD_MAX_INPUT_BYTES (8u * 1024u * 1024u)
#define LH_IMAGE_HARD_MAX_OUTPUT_BYTES (8u * 1024u * 1024u)
#define LH_IMAGE_HARD_MAX_DIMENSION 8192u
#define LH_IMAGE_HARD_MAX_PIXELS (16u * 1024u * 1024u)

#define LH_IMAGE_DEFAULT_MAX_INPUT_BYTES (2u * 1024u * 1024u)
#define LH_IMAGE_DEFAULT_MAX_OUTPUT_BYTES (2u * 1024u * 1024u)
#define LH_IMAGE_DEFAULT_MAX_DIMENSION 4096u
#define LH_IMAGE_DEFAULT_MAX_PIXELS (4u * 1024u * 1024u)

#define LH_IMAGE_HELPER_VERSION 1u
#define LH_IMAGE_HELPER_FLAG_GRAYSCALE 0x01u
#define LH_IMAGE_HELPER_REQUEST_HEADER_BYTES 20u
#define LH_IMAGE_HELPER_RESPONSE_HEADER_BYTES 16u
#define LH_IMAGE_HELPER_MAX_FRAME_BYTES \
    (LH_IMAGE_HELPER_REQUEST_HEADER_BYTES + \
     LH_IMAGE_DEFAULT_MAX_INPUT_BYTES)

typedef enum {
    LH_IMAGE_OK = 0,
    LH_IMAGE_ERR_ARGUMENT = 1,
    LH_IMAGE_ERR_INPUT_LIMIT = 2,
    LH_IMAGE_ERR_DIMENSION_LIMIT = 3,
    LH_IMAGE_ERR_PIXEL_LIMIT = 4,
    LH_IMAGE_ERR_OUTPUT_LIMIT = 5,
    LH_IMAGE_ERR_DECODE = 6,
    LH_IMAGE_ERR_ENCODE = 7,
    LH_IMAGE_ERR_NO_MEMORY = 8,
    LH_IMAGE_ERR_PROTOCOL = 9
} lh_image_status;

typedef struct {
    size_t max_input_bytes;
    size_t max_output_bytes;
    uint32_t max_source_width;
    uint32_t max_source_height;
    uint64_t max_source_pixels;
    uint32_t max_width;
    uint32_t max_height;
    unsigned int quality;
    int grayscale;
} lh_image_options;

typedef struct {
    uint32_t source_width;
    uint32_t source_height;
    uint32_t width;
    uint32_t height;
    size_t output_size;
    int grayscale;
} lh_image_result;

void lh_image_options_default(lh_image_options *options);

/*
 * Decode, resize and encode one JPEG. The image is never enlarged and its
 * aspect ratio is preserved. output is owned by the caller and is never
 * written beyond min(output_capacity, options->max_output_bytes).
 */
lh_image_status lh_image_transform_jpeg(const unsigned char *input,
                                        size_t input_size,
                                        const lh_image_options *options,
                                        unsigned char *output,
                                        size_t output_capacity,
                                        lh_image_result *result);

const char *lh_image_status_string(lh_image_status status);

/*
 * Helper wire protocol (all integers are unsigned, big-endian):
 *
 * request:
 *   u32 frame_length
 *   u8 version, u8 flags, u8 quality, u8 reserved
 *   u32 max_width, u32 max_height, u32 max_output_bytes, u32 jpeg_bytes
 *   jpeg_bytes bytes
 *
 * response:
 *   u32 frame_length
 *   u8 version, u8 status, u16 reserved
 *   u32 width, u32 height, u32 data_bytes
 *   data_bytes bytes (JPEG on success, a short ASCII message on failure)
 */

#endif
