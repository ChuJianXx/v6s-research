/* Offline candidate functions. No device addresses, writes, waits or boot code.
 * All queue inputs are stable snapshots owned by one consumer. The routines
 * only prepare data. Commit a source prefix once the destination owns it.
 * A rejected plan must not advance the source. See check_integrity.py.
 */
#include <stdint.h>

#if defined(__riscv)
/* Additional test for the CH564 peek path, only when folding a second item.
 * A wheel event stays with its own X/Y. Do not combine across either edge of
 * it. Keep the original button boundary and separate distinct report IDs. */
uint32_t separate_report(const uint8_t *current, const uint8_t *next) {
    return current[0] != next[0] || current[1] != next[1] ||
           (current[6] | current[7] | next[6] | next[7]) != 0;
}
#else
struct view {
    const uint8_t *ring;       /* 11-byte records, in original storage order */
    uint32_t capacity;
    uint32_t cursor;           /* physical slot, not a byte offset */
    uint32_t available;
    uint32_t limit;            /* original high-pressure limit, 6/8/10/16 */
    uint32_t sequence;         /* existing low-nibble sequence */
    uint32_t triple;           /* original 8 kHz competitive branch */
};

struct packet {
    uint8_t length, taken, reason, reserved;
    uint8_t bytes[12];
};

enum { STOCK = 0, OVERFLOW = 1, INVALID = 255 };

static inline int32_t get16(const uint8_t *b) {
    uint32_t a = b[0] | ((uint32_t)b[1] << 8);
    return a >= 32768 ? (int32_t)a - 65536 : (int32_t)a;
}
static inline void put16(uint8_t *b, int32_t v) {
    b[0] = (uint8_t)v;
    b[1] = (uint8_t)((uint32_t)v >> 8);
}
static inline int fits(int32_t v) {
    return v >= -32768 && v <= 32767;
}
static inline uint32_t next_index(uint32_t i, uint32_t cap) {
    return i + 1 == cap ? 0 : i + 1;
}
static inline __attribute__((always_inline)) int known(const uint8_t *p) {
    return (p[0] == 0x20 || p[0] == 0x30 || p[0] == 0x40) &&
           (p[10] == 1 || (p[10] == 2 && p[0] == 0x20));
}

/* A scaled exceptional motion sample, computed before truncating either axis.
 * Preserve original per-axis 5/4 integer rounding. Wheel and pan records are
 * indivisible here and must be retained by the caller if scaling would overflow.
 * s[0..5] = tag, state/wheel, X(lo,hi), Y(lo,hi). flags bit 0/1 = X/Y. */
uint32_t scale_report(const uint8_t *s, uint32_t flags, uint32_t held, struct packet *out) {
    if (!s || !out || flags > 3 || (s[0] != 0x20 && s[0] != 0x30 && s[0] != 0x40))
        return INVALID;
    int32_t x = get16(s+2), y = get16(s+4);
    if (flags & 1) x = x * 5 / 4;
    if (flags & 2) y = y * 5 / 4;
    if (fits(x) && fits(y)) return STOCK;
    /* A wheel or pan event is indivisible. Do not invent a second event with
     * a different tag just to carry an axis residual. */
    if (s[0] != 0x20) return INVALID;
    uint8_t *p = out->bytes;
    p[0] = s[0];
    p[1] = s[1];
    put16(p+2,x/2);
    put16(p+4,y/2);
    put16(p+6,x-x/2);
    put16(p+8,y-y/2);
    out->length = 10;
    out->taken = 1;
    out->reason = OVERFLOW;
    return OVERFLOW;
}

/* Call before destructive dequeue. No lookahead on the normal one-record path.
 * Returns STOCK for the existing packer. INVALID asks the owner to retain the
 * source and inspect the mismatch. No storage beyond the original 16 records. */
uint32_t plan_prefix(const struct view *q, struct packet *out) {
    if (!q || !out || !q->ring || q->capacity != 700 || q->cursor >= q->capacity ||
        q->available > q->capacity || q->sequence > 15 || q->triple > 1 ||
        !(q->limit == 6 || q->limit == 8 || q->limit == 10 || q->limit == 16))
        return INVALID;
    const uint8_t *first = q->ring + 11*q->cursor;
    if (q->available && !known(first)) return INVALID;
    /* Low-load paired reports and special 8 kHz sends are delegated to the
     * original packer. This callback only handles the verified high-pressure
     * ordinary single-vector motion prefix. */
    if (q->available < 100 || q->triple || first[10] != 1 || first[0] != 0x20)
        return STOCK;
    int32_t x = 0, y = 0;
    uint32_t taken = 0, reason = STOCK, vectors = 0;
    uint32_t pos = q->cursor;
    {
        for (; taken < q->limit; ++taken) {
            const uint8_t *a = q->ring + 11*pos;
            if (!known(a) || a[0] != 0x20 || a[10] != 1 || a[1] != first[1])
                return STOCK;
            /* A two-vector record is atomic. Check both before accepting it. */
            int32_t sx = x, sy = y;
            for (uint32_t k=0; k < a[10]; ++k) {
                int32_t dx = get16(a+2+4*k), dy = get16(a+4+4*k);
                sx += dx;
                sy += dy;
                if (!fits(sx) || !fits(sy)) { reason = OVERFLOW; break; }
            }
            if (reason) break;
            x = sx;
            y = sy;
            vectors += a[10];
            pos = next_index(pos,q->capacity);
        }
        if (!reason) return STOCK;
    }
    if (reason == STOCK) return STOCK;
    uint8_t *p = out->bytes;
    if (taken == 0) return INVALID;
    if (taken > 1) {
        /* Use the existing seven-byte aggregate format. Never ask for more
         * subdivisions than source vectors in a short prefix. */
        p[0] = 0x20;
        p[1] = first[1];
        put16(p+2,x);
        put16(p+4,y);
        p[6] = (uint8_t)((vectors < 5 ? vectors : 5)-1);
        out->length = 7;
    } else {
        /* Never append a lookahead record here. The reason is a boundary on
         * the next item, so appending it would cross a button or wheel edge.
         * The optional paired-prefix experiment has a separate same-class
         * predicate and is not part of this conservative planner. */
        taken = 1;
        unsigned length = first[10] == 2 ? 10 : 6;
        for (unsigned i=0; i<length; ++i) p[i] = first[i];
        out->length = (uint8_t)length;
    }
    p[0] = (uint8_t)((p[0] & 0xF0u) | q->sequence);
    out->taken = (uint8_t)taken;
    out->reason = (uint8_t)reason;
    return reason;
}
#endif

#if !defined(__riscv)
/* Entry to the original receiver split, made nonblocking for the simulator.
 * All competing producers must use the same owner guard. The consumer can
 * only increase free space. A failed attempt keeps its source for retry.
 * No waiting or masking of unrelated interrupts. */
typedef void (*splitter)(const uint8_t *, uint32_t, uint32_t);
struct reservation {
    volatile uint32_t *produced;
    volatile uint32_t *consumed;
    splitter split;
    uint32_t owner;
    uint32_t capacity;
    uint32_t full;
};
uint32_t split_if_owned(const uint8_t *xy, uint32_t count, uint32_t buttons,
                        struct reservation *q) {
    if (!xy || !q || !q->produced || !q->consumed || !q->split ||
        count == 0 || count > 16 || q->capacity != 600 || buttons > 31)
        return 0;
    uint32_t free = 0;
    if (!__atomic_compare_exchange_n(&q->owner, &free, 1u, 1,
                                     __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        /* Do not modify a busy owner's state. Return to the caller directly. */
        return 0;
    }
    uint32_t before = *q->produced;
    uint32_t consumed = *q->consumed;
    /* Monotonic uint32 queue indices wrap naturally. Unsigned subtraction is
     * the occupancy calculation; an ordinary counter wrap is not corruption. */
    uint32_t depth=before-consumed;
    if (depth > q->capacity) {
        __atomic_store_n(&q->owner, 0u, __ATOMIC_RELEASE);
        return 0;
    }
    if (depth >= q->capacity) {
        q->full++;
        __atomic_store_n(&q->owner, 0u, __ATOMIC_RELEASE);
        return 0;
    }
    uint32_t room = q->capacity-depth;
    /* count is the requested subdivision count for one vector, not a count
     * of input vectors. Lowering it reduces smoothing, but the original
     * splitter still emits the complete signed X/Y total. Never discard or
     * defer this sole vector only to preserve the requested number of parts. */
    uint32_t parts = count < room ? count : room;
    q->split(xy, parts, buttons);
    uint32_t made = *q->produced - before;
    __atomic_store_n(&q->owner, 0u, __ATOMIC_RELEASE);
    return made;
}
#endif
