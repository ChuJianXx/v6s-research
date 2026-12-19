/* Serialized offline test of an early read and a fixed submission deadline.
 * The owner passes the generation plus the time until submission. The first
 * callback is the existing collection path. No spinning, no new radio format.
 * The normal task still owns its other work. Never call from an interrupt.
 */
#include <stdint.h>
typedef uint32_t (*read_fn)(void);
typedef void (*submit_fn)(void);

struct slot {
    read_fn read;
    submit_fn submit;
    uint32_t sample;
    uint32_t valid;
    uint32_t activity;
    uint32_t taken;
    uint32_t sent;
    uint32_t stale;
};

/* action 1 prepares, 2 consumes on a normal wake after stock submission,
 * 3 consumes on a reserved wake when the normal task cannot run. The calling
 * scheduler owns the semaphore, guards, timestamps and exclusive access.
 */
uint32_t slot_read(struct slot *s, uint32_t generation, uint32_t action,
                   uint32_t time_left_us) {
    if (action == 1) {
        if (s->valid || time_left_us < 32 || time_left_us > 120)
            return 0;
        s->sample = generation;
        s->valid = 1;
        s->activity = s->read();
        ++s->taken;
        return 1;
    }
    if ((action != 2 && action != 3) || !s->valid)
        return 0;
    s->valid = 0;
    if (s->sample != generation) {
        ++s->stale;
        return 0;
    }
    if (action == 3) {
        s->submit();
        ++s->sent;
    }
    return 1;
}
