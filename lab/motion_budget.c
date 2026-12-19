/* Offline receiver experiment. No startup code, hardware addresses or device I/O.
 * A single writer reserves no space across interrupts. The simulation assumes
 * no competing producer between the occupancy snapshot and the original split.
 */
#include <stdint.h>

typedef void (*split_fn)(const uint8_t *xy, uint32_t count, uint32_t buttons);

struct input {
    const volatile uint32_t *produced;
    const volatile uint32_t *consumed;
    split_fn original;
    uint32_t capacity;
    uint32_t gentle;
    uint32_t rejected_groups;
};

static inline uint32_t magnitude(const uint8_t *p) {
    uint32_t v = (uint32_t)p[0] | ((uint32_t)p[1] << 8);
    return v >= 32768u ? 65536u - v : v;
}

/* Called solely from the simulated variable-count motion path (1..16).
 * Leave the signed division, remainder placement, buttons and order to the
 * original receiver. Never merge across groups or rewrite a pending record.
 */
void split_when_busy(const uint8_t *xy, uint32_t count, uint32_t buttons,
                     struct input *in) {
    uint32_t depth = *in->produced - *in->consumed;
    if (depth >= in->capacity) {
        ++in->rejected_groups;
        return;
    }

    /* Optional experimental recovery. Allow one pending item for phasing.
     * If already behind, shave only one subdivision per new group, except
     * when there is physically less room. Avoid unsigned wrap at rest.
     */
    if (in->gentle && depth > 1 && count > 1) {
        uint32_t x = magnitude(xy);
        uint32_t y = magnitude(xy + 2);
        uint32_t peak = x > y ? x : y;
        if (peak < count) count = peak;
        count = count > 1 ? count - 1 : 1;
    }
    uint32_t room = in->capacity - depth;
    in->original(xy, count < room ? count : room, buttons);
}
