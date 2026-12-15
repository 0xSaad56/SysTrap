#include "ringbuf.h"

ring_buffer_t g_ring_buf;

void ring_buffer_init(void) {
    memset(&g_ring_buf, 0, sizeof(g_ring_buf));
    atomic_init(&g_ring_buf.head, 0);
    atomic_init(&g_ring_buf.tail, 0);
    atomic_init(&g_ring_buf.shutdown, 0);
    atomic_init(&g_ring_buf.dropped, 0);
}

void ring_buffer_push(const telemetry_event_t *ev) {
    if (!ev) return;

    size_t current_head = atomic_load_explicit(&g_ring_buf.head, memory_order_relaxed);
    size_t next_head = (current_head + 1) & RING_BUFFER_MASK;
    size_t current_tail = atomic_load_explicit(&g_ring_buf.tail, memory_order_acquire);

    /* If the buffer is full, drop the INCOMING event. The producer must never
     * write `tail` — that index is owned solely by the consumer. Advancing it
     * here (the old "drop oldest" behaviour) made two threads write tail with
     * plain stores, letting it regress and the consumer read a half-written
     * event. Dropping the newest keeps the SPSC invariant intact. Scored threat
     * events are also persisted synchronously to JSON, so nothing forensic is
     * lost when a transient TUI frame drops an event. */
    if (next_head == current_tail) {
        atomic_fetch_add_explicit(&g_ring_buf.dropped, 1, memory_order_relaxed);
        return;
    }

    g_ring_buf.events[current_head] = *ev;
    atomic_store_explicit(&g_ring_buf.head, next_head, memory_order_release);
}

int ring_buffer_pop(telemetry_event_t *ev) {
    if (!ev) return 0;

    size_t current_tail = atomic_load_explicit(&g_ring_buf.tail, memory_order_relaxed);
    size_t current_head = atomic_load_explicit(&g_ring_buf.head, memory_order_acquire);

    if (current_tail == current_head) {
        return 0; /* Buffer is empty */
    }

    *ev = g_ring_buf.events[current_tail];
    atomic_store_explicit(&g_ring_buf.tail, (current_tail + 1) & RING_BUFFER_MASK, memory_order_release);
    return 1;
}

void ring_buffer_destroy(void) {
    atomic_store_explicit(&g_ring_buf.shutdown, 1, memory_order_release);
}
