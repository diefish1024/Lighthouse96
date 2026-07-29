#include "lh_image.h"

#include <stdio.h>
#include <jpeglib.h>

#include <limits.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    struct jpeg_error_mgr base;
    jmp_buf *escape;
    int warning;
} lh_jpeg_error;

typedef struct {
    struct jpeg_destination_mgr base;
    unsigned char *data;
    size_t capacity;
    size_t size;
    int overflow;
} lh_jpeg_destination;

typedef enum {
    LH_JPEG_PHASE_DECODE = 0,
    LH_JPEG_PHASE_ENCODE = 1
} lh_jpeg_phase;

typedef struct {
    struct jpeg_decompress_struct decompress;
    struct jpeg_compress_struct compress;
    lh_jpeg_error decode_error;
    lh_jpeg_error encode_error;
    lh_jpeg_destination destination;
    jmp_buf escape;
    lh_image_options options;
    lh_image_result *result;
    const unsigned char *input;
    unsigned char *output;
    unsigned char *source_row;
    unsigned char *target_row;
    size_t input_size;
    size_t output_capacity;
    size_t source_stride;
    size_t target_stride;
    int decompress_created;
    int compress_created;
    lh_jpeg_phase phase;
    lh_image_status status;
} lh_image_operation;

static void jpeg_error_exit(j_common_ptr common)
{
    lh_jpeg_error *error = (lh_jpeg_error *)common->err;

    longjmp(*error->escape, 1);
}

static void jpeg_output_message(j_common_ptr common)
{
    (void)common;
}

static void jpeg_emit_message(j_common_ptr common, int level)
{
    lh_jpeg_error *error = (lh_jpeg_error *)common->err;

    if (level < 0) {
        error->warning = 1;
    }
}

static void destination_init(j_compress_ptr compress)
{
    lh_jpeg_destination *destination =
        (lh_jpeg_destination *)compress->dest;

    destination->base.next_output_byte = destination->data;
    destination->base.free_in_buffer = destination->capacity;
    destination->size = 0u;
    destination->overflow = 0;
}

static boolean destination_empty(j_compress_ptr compress)
{
    lh_jpeg_destination *destination =
        (lh_jpeg_destination *)compress->dest;

    destination->overflow = 1;
    (*compress->err->error_exit)((j_common_ptr)compress);
    return FALSE;
}

static void destination_finish(j_compress_ptr compress)
{
    lh_jpeg_destination *destination =
        (lh_jpeg_destination *)compress->dest;

    destination->size =
        destination->capacity - destination->base.free_in_buffer;
}

static void destination_set(j_compress_ptr compress,
                            lh_jpeg_destination *destination,
                            unsigned char *data, size_t capacity)
{
    (void)memset(destination, 0, sizeof(*destination));
    destination->data = data;
    destination->capacity = capacity;
    destination->base.init_destination = destination_init;
    destination->base.empty_output_buffer = destination_empty;
    destination->base.term_destination = destination_finish;
    compress->dest = &destination->base;
}

static int multiply_size(size_t left, size_t right, size_t *result)
{
    if (left != 0u && right > SIZE_MAX / left) {
        return -1;
    }
    *result = left * right;
    return 0;
}

static int options_valid(const lh_image_options *options)
{
    if (options->max_input_bytes == 0u ||
        options->max_input_bytes > LH_IMAGE_HARD_MAX_INPUT_BYTES ||
        options->max_output_bytes == 0u ||
        options->max_output_bytes > LH_IMAGE_HARD_MAX_OUTPUT_BYTES) {
        return 0;
    }
    if (options->max_source_width == 0u ||
        options->max_source_width > LH_IMAGE_HARD_MAX_DIMENSION ||
        options->max_source_height == 0u ||
        options->max_source_height > LH_IMAGE_HARD_MAX_DIMENSION ||
        options->max_width == 0u ||
        options->max_width > LH_IMAGE_HARD_MAX_DIMENSION ||
        options->max_height == 0u ||
        options->max_height > LH_IMAGE_HARD_MAX_DIMENSION) {
        return 0;
    }
    if (options->max_source_pixels == 0u ||
        options->max_source_pixels > LH_IMAGE_HARD_MAX_PIXELS ||
        options->quality < 10u || options->quality > 95u) {
        return 0;
    }
    return options->grayscale == 0 || options->grayscale == 1;
}

static void scaled_dimensions(uint32_t source_width,
                              uint32_t source_height,
                              uint32_t maximum_width,
                              uint32_t maximum_height,
                              uint32_t *width, uint32_t *height)
{
    uint64_t wide_test;
    uint64_t tall_test;

    if (source_width <= maximum_width &&
        source_height <= maximum_height) {
        *width = source_width;
        *height = source_height;
        return;
    }

    wide_test = (uint64_t)source_width * (uint64_t)maximum_height;
    tall_test = (uint64_t)source_height * (uint64_t)maximum_width;
    if (wide_test >= tall_test) {
        uint64_t scaled_height =
            ((uint64_t)source_height * (uint64_t)maximum_width) /
            (uint64_t)source_width;

        *width = maximum_width;
        *height = scaled_height == 0u ? 1u : (uint32_t)scaled_height;
    } else {
        uint64_t scaled_width =
            ((uint64_t)source_width * (uint64_t)maximum_height) /
            (uint64_t)source_height;

        *height = maximum_height;
        *width = scaled_width == 0u ? 1u : (uint32_t)scaled_width;
    }
}

void lh_image_options_default(lh_image_options *options)
{
    if (options == NULL) {
        return;
    }
    options->max_input_bytes = LH_IMAGE_DEFAULT_MAX_INPUT_BYTES;
    options->max_output_bytes = LH_IMAGE_DEFAULT_MAX_OUTPUT_BYTES;
    options->max_source_width = LH_IMAGE_DEFAULT_MAX_DIMENSION;
    options->max_source_height = LH_IMAGE_DEFAULT_MAX_DIMENSION;
    options->max_source_pixels = LH_IMAGE_DEFAULT_MAX_PIXELS;
    options->max_width = 1024u;
    options->max_height = 768u;
    options->quality = 70u;
    options->grayscale = 0;
}

lh_image_status lh_image_transform_jpeg(const unsigned char *input,
                                        size_t input_size,
                                        const lh_image_options *options_input,
                                        unsigned char *output,
                                        size_t output_capacity,
                                        lh_image_result *result)
{
    lh_image_options defaults;
    const lh_image_options *options = options_input;
    size_t bounded_output_capacity;
    lh_image_operation *operation;
    uint64_t source_pixels;
    uint32_t target_width;
    uint32_t target_height;
    lh_image_status final_status;

    if (options == NULL) {
        lh_image_options_default(&defaults);
        options = &defaults;
    }
    if (result != NULL) {
        (void)memset(result, 0, sizeof(*result));
    }
    if (input == NULL || output == NULL || result == NULL ||
        !options_valid(options)) {
        return LH_IMAGE_ERR_ARGUMENT;
    }
    if (input_size == 0u || input_size > options->max_input_bytes ||
        input_size > LH_IMAGE_HARD_MAX_INPUT_BYTES ||
        input_size > (size_t)ULONG_MAX) {
        return LH_IMAGE_ERR_INPUT_LIMIT;
    }
    bounded_output_capacity = output_capacity;
    if (bounded_output_capacity > options->max_output_bytes) {
        bounded_output_capacity = options->max_output_bytes;
    }
    if (bounded_output_capacity == 0u ||
        bounded_output_capacity > LH_IMAGE_HARD_MAX_OUTPUT_BYTES) {
        return LH_IMAGE_ERR_OUTPUT_LIMIT;
    }

    operation = (lh_image_operation *)calloc(1u, sizeof(*operation));
    if (operation == NULL) {
        return LH_IMAGE_ERR_NO_MEMORY;
    }
    operation->options = *options;
    operation->result = result;
    operation->input = input;
    operation->input_size = input_size;
    operation->output = output;
    operation->output_capacity = bounded_output_capacity;
    operation->phase = LH_JPEG_PHASE_DECODE;
    operation->status = LH_IMAGE_OK;
    operation->decompress.err =
        jpeg_std_error(&operation->decode_error.base);
    operation->decode_error.base.error_exit = jpeg_error_exit;
    operation->decode_error.base.output_message = jpeg_output_message;
    operation->decode_error.base.emit_message = jpeg_emit_message;
    operation->decode_error.escape = &operation->escape;
    operation->compress.err = jpeg_std_error(&operation->encode_error.base);
    operation->encode_error.base.error_exit = jpeg_error_exit;
    operation->encode_error.base.output_message = jpeg_output_message;
    operation->encode_error.base.emit_message = jpeg_emit_message;
    operation->encode_error.escape = &operation->escape;

    if (setjmp(operation->escape) != 0) {
        if (operation->destination.overflow) {
            operation->status = LH_IMAGE_ERR_OUTPUT_LIMIT;
        } else if (operation->phase == LH_JPEG_PHASE_DECODE) {
            operation->status = LH_IMAGE_ERR_DECODE;
        } else {
            operation->status = LH_IMAGE_ERR_ENCODE;
        }
        goto cleanup;
    }

    jpeg_create_decompress(&operation->decompress);
    operation->decompress_created = 1;
    jpeg_mem_src(&operation->decompress, operation->input,
                 (unsigned long)operation->input_size);
    if (jpeg_read_header(&operation->decompress, TRUE) != JPEG_HEADER_OK ||
        operation->decompress.image_width == 0u ||
        operation->decompress.image_height == 0u) {
        operation->status = LH_IMAGE_ERR_DECODE;
        goto cleanup;
    }
    if (operation->decompress.image_width >
            operation->options.max_source_width ||
        operation->decompress.image_height >
            operation->options.max_source_height ||
        operation->decompress.image_width > LH_IMAGE_HARD_MAX_DIMENSION ||
        operation->decompress.image_height > LH_IMAGE_HARD_MAX_DIMENSION) {
        operation->status = LH_IMAGE_ERR_DIMENSION_LIMIT;
        goto cleanup;
    }
    source_pixels = (uint64_t)operation->decompress.image_width *
                    (uint64_t)operation->decompress.image_height;
    if (source_pixels > operation->options.max_source_pixels ||
        source_pixels > LH_IMAGE_HARD_MAX_PIXELS) {
        operation->status = LH_IMAGE_ERR_PIXEL_LIMIT;
        goto cleanup;
    }

    operation->result->source_width =
        (uint32_t)operation->decompress.image_width;
    operation->result->source_height =
        (uint32_t)operation->decompress.image_height;
    scaled_dimensions(operation->result->source_width,
                      operation->result->source_height,
                      operation->options.max_width,
                      operation->options.max_height,
                      &target_width, &target_height);
    operation->result->width = target_width;
    operation->result->height = target_height;
    operation->result->grayscale = operation->options.grayscale;

    operation->decompress.out_color_space =
        operation->options.grayscale ? JCS_GRAYSCALE : JCS_RGB;
    operation->decompress.do_fancy_upsampling = FALSE;
    operation->decompress.dct_method = JDCT_ISLOW;
    if (!jpeg_start_decompress(&operation->decompress)) {
        operation->status = LH_IMAGE_ERR_DECODE;
        goto cleanup;
    }
    if (operation->decompress.output_width !=
            operation->decompress.image_width ||
        operation->decompress.output_height !=
            operation->decompress.image_height ||
        (operation->decompress.output_components != 1 &&
         operation->decompress.output_components != 3)) {
        operation->status = LH_IMAGE_ERR_DECODE;
        goto cleanup;
    }
    if (multiply_size((size_t)operation->decompress.output_width,
                      (size_t)operation->decompress.output_components,
                      &operation->source_stride) != 0 ||
        multiply_size((size_t)target_width,
                      (size_t)operation->decompress.output_components,
                      &operation->target_stride) != 0) {
        operation->status = LH_IMAGE_ERR_PIXEL_LIMIT;
        goto cleanup;
    }
    operation->source_row =
        (unsigned char *)malloc(operation->source_stride);
    operation->target_row =
        (unsigned char *)malloc(operation->target_stride);
    if (operation->source_row == NULL || operation->target_row == NULL) {
        operation->status = LH_IMAGE_ERR_NO_MEMORY;
        goto cleanup;
    }

    operation->phase = LH_JPEG_PHASE_ENCODE;
    jpeg_create_compress(&operation->compress);
    operation->compress_created = 1;
    destination_set(&operation->compress, &operation->destination,
                    operation->output, operation->output_capacity);
    operation->compress.image_width = (JDIMENSION)target_width;
    operation->compress.image_height = (JDIMENSION)target_height;
    operation->compress.input_components =
        operation->decompress.output_components;
    operation->compress.in_color_space =
        operation->options.grayscale ? JCS_GRAYSCALE : JCS_RGB;
    jpeg_set_defaults(&operation->compress);
    jpeg_set_quality(&operation->compress,
                     (int)operation->options.quality, TRUE);
    operation->compress.dct_method = JDCT_ISLOW;
    jpeg_start_compress(&operation->compress, TRUE);

    while (operation->compress.next_scanline <
           operation->compress.image_height) {
        uint32_t output_y =
            (uint32_t)operation->compress.next_scanline;
        JDIMENSION source_y =
            (JDIMENSION)(((uint64_t)output_y *
                          (uint64_t)operation->decompress.output_height) /
                         (uint64_t)target_height);
        JSAMPROW source_pointer = operation->source_row;
        JSAMPROW target_pointer = operation->target_row;
        uint32_t output_x;

        operation->phase = LH_JPEG_PHASE_DECODE;
        while (operation->decompress.output_scanline <= source_y) {
            if (jpeg_read_scanlines(&operation->decompress,
                                    &source_pointer, 1u) != 1u) {
                operation->status = LH_IMAGE_ERR_DECODE;
                goto cleanup;
            }
        }
        for (output_x = 0u; output_x < target_width; ++output_x) {
            uint32_t source_x =
                (uint32_t)(((uint64_t)output_x *
                            (uint64_t)operation->decompress.output_width) /
                           (uint64_t)target_width);
            size_t source_offset =
                (size_t)source_x *
                (size_t)operation->decompress.output_components;
            size_t target_offset =
                (size_t)output_x *
                (size_t)operation->decompress.output_components;
            int component;

            for (component = 0;
                 component < operation->decompress.output_components;
                 ++component) {
                operation->target_row[target_offset + (size_t)component] =
                    operation->source_row[source_offset +
                                          (size_t)component];
            }
        }
        operation->phase = LH_JPEG_PHASE_ENCODE;
        if (jpeg_write_scanlines(&operation->compress, &target_pointer,
                                 1u) != 1u) {
            operation->status = LH_IMAGE_ERR_ENCODE;
            goto cleanup;
        }
    }

    operation->phase = LH_JPEG_PHASE_DECODE;
    while (operation->decompress.output_scanline <
           operation->decompress.output_height) {
        JSAMPROW source_pointer = operation->source_row;

        if (jpeg_read_scanlines(&operation->decompress, &source_pointer,
                                1u) != 1u) {
            operation->status = LH_IMAGE_ERR_DECODE;
            goto cleanup;
        }
    }
    if (!jpeg_finish_decompress(&operation->decompress) ||
        operation->decode_error.warning) {
        operation->status = LH_IMAGE_ERR_DECODE;
        goto cleanup;
    }
    operation->phase = LH_JPEG_PHASE_ENCODE;
    jpeg_finish_compress(&operation->compress);
    if (operation->encode_error.warning) {
        operation->status = LH_IMAGE_ERR_ENCODE;
        goto cleanup;
    }
    operation->result->output_size = operation->destination.size;

cleanup:
    free(operation->target_row);
    free(operation->source_row);
    if (operation->compress_created) {
        jpeg_destroy_compress(&operation->compress);
    }
    if (operation->decompress_created) {
        jpeg_destroy_decompress(&operation->decompress);
    }
    if (operation->status != LH_IMAGE_OK) {
        operation->result->output_size = 0u;
    }
    final_status = operation->status;
    free(operation);
    return final_status;
}

const char *lh_image_status_string(lh_image_status status)
{
    switch (status) {
    case LH_IMAGE_OK:
        return "ok";
    case LH_IMAGE_ERR_ARGUMENT:
        return "invalid argument";
    case LH_IMAGE_ERR_INPUT_LIMIT:
        return "input limit exceeded";
    case LH_IMAGE_ERR_DIMENSION_LIMIT:
        return "dimension limit exceeded";
    case LH_IMAGE_ERR_PIXEL_LIMIT:
        return "pixel limit exceeded";
    case LH_IMAGE_ERR_OUTPUT_LIMIT:
        return "output limit exceeded";
    case LH_IMAGE_ERR_DECODE:
        return "jpeg decode failed";
    case LH_IMAGE_ERR_ENCODE:
        return "jpeg encode failed";
    case LH_IMAGE_ERR_NO_MEMORY:
        return "out of memory";
    case LH_IMAGE_ERR_PROTOCOL:
        return "malformed helper request";
    default:
        return "unknown image error";
    }
}
