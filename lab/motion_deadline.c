/* Simulation only. No device addresses, vector table, flash or radio operations.
 * A serialized worker gets an opportunity after a missed soft deadline.
 * The owner lock and independent scheduling are assumptions of this harness:
 * this routine must never be called from a timer ISR or in parallel with
 * the normal motion handler. No replays of stale ticks or guessed motion.
 */
#include <stdint.h>
typedef void (*service_fn)(void);
typedef uint32_t (*motion_fn)(void);

struct task {
    volatile uint8_t *tick;
    service_fn submit_pending;
    motion_fn collect_one;
    uint32_t last_claim;
    uint32_t claims;
    uint32_t refusals;
    uint32_t motion_activity;
};

/* Use only a live pending tick. A blocked worker can't repair a past gap.
 * The caller masks out pairing, sleeping, busy sensor and other transitions.
 * A timestamp here is relative to this period, not a device timebase.
 */
uint32_t service_motion(struct task *s, uint32_t generation, uint32_t elapsed_us,
                        uint32_t period_us) {
    if ((period_us != 500 && period_us != 1000) ||
        elapsed_us < period_us / 4 || elapsed_us >= period_us ||
        s->last_claim == generation || *s->tick != 1) {
        ++s->refusals;
        return 0;
    }
    s->last_claim = generation;
    ++s->claims;
    *s->tick = 0;
    s->submit_pending();
    s->motion_activity |= s->collect_one();
    return 1;
}
