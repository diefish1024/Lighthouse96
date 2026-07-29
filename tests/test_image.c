#include "lh_image.h"

#include <stdio.h>
#include <jpeglib.h>

#include <assert.h>
#include <setjmp.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    struct jpeg_error_mgr base;
    jmp_buf escape;
} test_jpeg_error;

static void test_error_exit(j_common_ptr common)
{
    test_jpeg_error *error = (test_jpeg_error *)common->err;

    longjmp(error->escape, 1);
}

static unsigned char *make_test_jpeg(size_t *output_size)
{
    struct jpeg_compress_struct compress;
    test_jpeg_error error;
    unsigned char *output = NULL;
    unsigned long encoded_size = 0ul;
    unsigned char pixels[8u * 4u * 3u];
    unsigned int y;

    (void)memset(&compress, 0, sizeof(compress));
    compress.err = jpeg_std_error(&error.base);
    error.base.error_exit = test_error_exit;
    if (setjmp(error.escape) != 0) {
        jpeg_destroy_compress(&compress);
        free(output);
        return NULL;
    }
    for (y = 0u; y < 4u; ++y) {
        unsigned int x;

        for (x = 0u; x < 8u; ++x) {
            size_t offset = ((size_t)y * 8u + (size_t)x) * 3u;

            pixels[offset] = (unsigned char)(x * 28u);
            pixels[offset + 1u] = (unsigned char)(y * 60u);
            pixels[offset + 2u] = (unsigned char)((x + y) * 18u);
        }
    }

    jpeg_create_compress(&compress);
    jpeg_mem_dest(&compress, &output, &encoded_size);
    compress.image_width = 8u;
    compress.image_height = 4u;
    compress.input_components = 3;
    compress.in_color_space = JCS_RGB;
    jpeg_set_defaults(&compress);
    jpeg_set_quality(&compress, 85, TRUE);
    jpeg_start_compress(&compress, TRUE);
    while (compress.next_scanline < compress.image_height) {
        JSAMPROW row =
            pixels + (size_t)compress.next_scanline * 8u * 3u;

        assert(jpeg_write_scanlines(&compress, &row, 1u) == 1u);
    }
    jpeg_finish_compress(&compress);
    jpeg_destroy_compress(&compress);
    *output_size = (size_t)encoded_size;
    return output;
}

static void inspect_jpeg(const unsigned char *data, size_t size,
                         unsigned int *width, unsigned int *height,
                         int *components)
{
    struct jpeg_decompress_struct decompress;
    test_jpeg_error error;

    (void)memset(&decompress, 0, sizeof(decompress));
    decompress.err = jpeg_std_error(&error.base);
    error.base.error_exit = test_error_exit;
    if (setjmp(error.escape) != 0) {
        assert(0);
    }
    jpeg_create_decompress(&decompress);
    jpeg_mem_src(&decompress, data, (unsigned long)size);
    assert(jpeg_read_header(&decompress, TRUE) == JPEG_HEADER_OK);
    *width = decompress.image_width;
    *height = decompress.image_height;
    *components = decompress.num_components;
    jpeg_destroy_decompress(&decompress);
}

static void test_resize_and_grayscale(const unsigned char *jpeg,
                                      size_t jpeg_size)
{
    unsigned char first_output[65536];
    unsigned char second_output[65536];
    lh_image_options options;
    lh_image_result first;
    lh_image_result second;
    unsigned int width;
    unsigned int height;
    int components;

    lh_image_options_default(&options);
    options.max_width = 4u;
    options.max_height = 4u;
    options.quality = 65u;
    options.grayscale = 1;
    assert(lh_image_transform_jpeg(
               jpeg, jpeg_size, &options, first_output,
               sizeof(first_output), &first) == LH_IMAGE_OK);
    assert(first.source_width == 8u);
    assert(first.source_height == 4u);
    assert(first.width == 4u);
    assert(first.height == 2u);
    assert(first.grayscale == 1);
    assert(first.output_size > 0u);
    inspect_jpeg(first_output, first.output_size, &width, &height,
                 &components);
    assert(width == 4u);
    assert(height == 2u);
    assert(components == 1);

    assert(lh_image_transform_jpeg(
               jpeg, jpeg_size, &options, second_output,
               sizeof(second_output), &second) == LH_IMAGE_OK);
    assert(first.output_size == second.output_size);
    assert(memcmp(first_output, second_output, first.output_size) == 0);
}

static void test_corrupt_input(void)
{
    static const unsigned char corrupt[] =
        {0xffu, 0xd8u, 0x00u, 0x13u, 0x37u};
    unsigned char output[4096];
    lh_image_result result;

    assert(lh_image_transform_jpeg(
               corrupt, sizeof(corrupt), NULL, output, sizeof(output),
               &result) == LH_IMAGE_ERR_DECODE);
    assert(result.output_size == 0u);
}

static void test_limits(const unsigned char *jpeg, size_t jpeg_size)
{
    unsigned char output[65536];
    lh_image_options options;
    lh_image_result result;

    lh_image_options_default(&options);
    options.max_source_width = 7u;
    assert(lh_image_transform_jpeg(
               jpeg, jpeg_size, &options, output, sizeof(output),
               &result) == LH_IMAGE_ERR_DIMENSION_LIMIT);

    lh_image_options_default(&options);
    options.max_source_pixels = 31u;
    assert(lh_image_transform_jpeg(
               jpeg, jpeg_size, &options, output, sizeof(output),
               &result) == LH_IMAGE_ERR_PIXEL_LIMIT);

    lh_image_options_default(&options);
    options.max_output_bytes = 32u;
    assert(lh_image_transform_jpeg(
               jpeg, jpeg_size, &options, output, sizeof(output),
               &result) == LH_IMAGE_ERR_OUTPUT_LIMIT);

    lh_image_options_default(&options);
    options.max_input_bytes = jpeg_size - 1u;
    assert(lh_image_transform_jpeg(
               jpeg, jpeg_size, &options, output, sizeof(output),
               &result) == LH_IMAGE_ERR_INPUT_LIMIT);
}

int main(void)
{
    unsigned char *jpeg;
    size_t jpeg_size = 0u;

    jpeg = make_test_jpeg(&jpeg_size);
    assert(jpeg != NULL);
    assert(jpeg_size > 0u);
    test_resize_and_grayscale(jpeg, jpeg_size);
    test_limits(jpeg, jpeg_size);
    test_corrupt_input();
    free(jpeg);
    puts("test_image: ok");
    return 0;
}
