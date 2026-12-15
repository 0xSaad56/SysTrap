#ifndef RING_BUFFER_H
#define RING_BUFFER_H

#include "systrap.h"
#include <stdatomic.h>

#define RING_BUFFER_MASK (RING_BUFFER_SIZE - 1)

typedef struct {
    telemetry_event_t events[RING_BUFFER_SIZE];
    _Atomic size_t head; /* Producer writes to head */
    _Atomic size_t tail; /* Consumer reads from tail */
    _Atomic int shutdown;
    _Atomic size_t dropped;
} ring_buffer_t;

extern ring_buffer_t g_ring_buf;

void ring_buffer_init(void);
void ring_buffer_push(const telemetry_event_t *ev);
int ring_buffer_pop(telemetry_event_t *ev);
void ring_buffer_destroy(void);

#endif /* RING_BUFFER_H */
