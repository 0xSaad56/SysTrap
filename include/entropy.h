#ifndef SYSTRAP_ENTROPY_H
#define SYSTRAP_ENTROPY_H

#include <stdint.h>
#include <stddef.h>

/* Compute standard Shannon entropy (0.0 to 8.0) */
double entropy_calculate(const uint8_t *data, size_t len);

/* Classify entropy into human-readable representation */
const char *entropy_classify(double entropy);

/* Sliding-window entropy over a buffer */
void entropy_sliding_window(const uint8_t *data, size_t len,
                            size_t win_size, size_t step,
                            double *out_entropies, size_t max_entries,
                            size_t *out_count);

/* Render a visual ANSI Unicode heatmap bar (e.g.  ▂▃▄▅▆▇█) colorized by entropy */
void entropy_render_heatmap_bar(const uint8_t *data, size_t len,
                                char *out_str, size_t max_out,
                                int bar_width);

#endif /* SYSTRAP_ENTROPY_H */
