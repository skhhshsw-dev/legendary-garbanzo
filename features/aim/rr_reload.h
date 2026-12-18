/* rr_reload.h - Duration scaling shared by fast-reload stages. */
#ifndef RR_RELOAD_H
#define RR_RELOAD_H
#include <stdint.h>

static inline int64_t rr_reload_duration(int64_t original, int enabled) {
    if (!enabled || original <= 0) return original;
    /* Split before multiplying so large durations cannot overflow. */
    const int64_t scaled = (original / 10) * 9 + ((original % 10) * 9) / 10;
    return scaled > 0 ? scaled : 1;
}
#endif