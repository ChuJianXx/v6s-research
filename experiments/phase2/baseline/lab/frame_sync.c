/* Offline oscillator model only. No SPI, sensor registers, waits or HID.
 * The caller passes one time-stamped MOTION edge per interval when available.
 * Units are ns. The output is a virtual period trim for FUTURE frames.
 * A single owner resets the state on a change of clock source or profile.
 */
#include <stdint.h>

struct loop {
    int32_t integral_q8;
    int32_t residue;
    int32_t last_error;
    uint32_t good;
    uint32_t suspect;
    uint32_t rejected;
    uint32_t invalid;
};

struct observation {
    int32_t edge_since_read;  /* first edge after the previous nominal read */
    int32_t age_at_read;     /* desired age at that same read, modulo a frame */
    int32_t frame;
    int32_t period;
    int32_t quantum;
    uint32_t valid;
};

static inline int32_t limit(int32_t x, int32_t bound) {
    return x > bound ? bound : x < -bound ? -bound : x;
}

/* The reference phase advances over a rational number of frames per read.
 * It can repeat after two or three reads. Never round the requested FPS.
 */
int32_t frame_step(struct loop *s, const struct observation *v) {
    int f = v->frame, n = v->period, q = v->quantum;
    if (!v->valid || (n != 500000 && n != 1000000) || f < 40000 || f > 100000 ||
        v->edge_since_read < -10000 || v->edge_since_read > n ||
        v->age_at_read < 0 || v->age_at_read >= f || q < 100 || q > 2000) {
        s->integral_q8 = s->residue = s->last_error = 0;
        s->good = s->suspect = 0;
        ++s->invalid;
        return 0;
    }
    /* An edge later than predicted means future frames need shortening. */
    int e = (v->edge_since_read + v->age_at_read + f + f/2) % f - f/2;
    int change = e - s->last_error;
    if (change > f/2) change -= f;
    if (change < -f/2) change += f;
    if (s->good >= 8 && !s->suspect && (change > 15000 || change < -15000)) {
        s->suspect = 1;
        ++s->rejected;
        return 0;
    }
    s->last_error = e;
    s->suspect = 0;
    int mag = e < 0 ? -e : e;
    s->good = mag <= 8000 ? (s->good < 8 ? s->good+1 : 8) : 0;
    /* PI in units of phase per read. Convert to period via frames/read.
     * Keep the fractional remainder of the discrete actuator bounded. */
    int track = s->good >= 8;
    if (mag < f/4)
        s->integral_q8 = limit(s->integral_q8 + (track ? 3 : 6)*e, n*2);
    int correction = (s->integral_q8 + (track ? 36 : 70)*e) / 256;
    int desired = -limit(correction, 15000) * f / n;
    int total = limit(desired, q) + s->residue;
    int trim = total > q/2 ? q : total < -q/2 ? -q : 0;
    s->residue = limit(total-trim, q/2);
    return trim;
}
