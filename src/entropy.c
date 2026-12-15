#include "entropy.h"
#include "systrap.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

double entropy_calculate(const uint8_t *data, size_t len) {
    if (!data || len == 0) return 0.0;

    /* 4-way unrolled + AVX2 vpaddd SIMD histogram accumulation */
    uint32_t freq[256];
    avx2_byte_histogram(data, len, freq);

    double ent = 0.0;
    double dlen = (double)len;

    for (int i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = (double)freq[i] / dlen;
            ent -= p * (log(p) / log(2.0));
        }
    }

    return ent;
}

const char *entropy_classify(double entropy) {
    if (entropy < 3.5) return "PLAINTEXT";
    if (entropy < 6.5) return "STRUCTURED";
    if (entropy < 7.5) return "COMPRESSED";
    return "ENCRYPTED/PACKED";
}

void entropy_sliding_window(const uint8_t *data, size_t len,
                            size_t win_size, size_t step,
                            double *out_entropies, size_t max_entries,
                            size_t *out_count) {
    if (!data || len == 0 || !out_entropies || max_entries == 0) {
        if (out_count) *out_count = 0;
        return;
    }

    if (win_size == 0) win_size = 256;
    if (step == 0) step = 64;

    size_t count = 0;
    for (size_t offset = 0; offset + win_size <= len && count < max_entries; offset += step) {
        out_entropies[count++] = entropy_calculate(data + offset, win_size);
    }

    /* If data is smaller than window size, compute for entire buffer */
    if (count == 0 && count < max_entries) {
        out_entropies[count++] = entropy_calculate(data, len);
    }

    if (out_count) *out_count = count;
}

void entropy_render_heatmap_bar(const uint8_t *data, size_t len,
                                char *out_str, size_t max_out,
                                int bar_width) {
    if (!out_str || max_out == 0) return;
    if (!data || len == 0 || bar_width <= 0) {
        out_str[0] = '\0';
        return;
    }

    if (bar_width > 48) bar_width = 48;

    size_t chunk_size = len / (size_t)bar_width;
    if (chunk_size == 0) chunk_size = 1;

    size_t pos = 0;
    for (int i = 0; i < bar_width && pos + 32 < max_out; i++) {
        size_t offset = (size_t)i * chunk_size;
        size_t cur_len = chunk_size;
        if (offset + cur_len > len) cur_len = len - offset;
        if (cur_len == 0) break;

        double h = entropy_calculate(data + offset, cur_len);

        const char *color;
        const char *glyph;

        if (h < 3.5) {
            color = "\033[38;5;40m"; /* Green */
            glyph = "▂";
        } else if (h < 5.5) {
            color = "\033[38;5;45m"; /* Cyan */
            glyph = "▄";
        } else if (h < 7.2) {
            color = "\033[38;5;220m"; /* Yellow */
            glyph = "▆";
        } else {
            color = "\033[38;5;196m"; /* Red */
            glyph = "█";
        }

        int written = snprintf(out_str + pos, max_out - pos, "%s%s", color, glyph);
        if (written > 0) pos += (size_t)written;
    }

    if (pos + 5 < max_out) {
        strcpy(out_str + pos, "\033[0m");
    }
}
