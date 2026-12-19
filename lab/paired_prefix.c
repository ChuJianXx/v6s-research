/* Standalone alternative for simulated pressure events only. May be tried
 * after a range or a direction boundary was detected in an 0x20 batch.
 * Emit at most two real adjacent subgroups in the existing 10-byte format.
 * No interpolation, rotation, clamping, residual, or extra TX opportunity.
 */
#include <stdint.h>
struct view {
    const uint8_t *ring;
    uint32_t capacity, cursor, available, limit, sequence, triple;
};
struct packet {
    uint8_t length, taken, reason, reserved;
    uint8_t bytes[12];
};
static inline int32_t read_axis(const uint8_t *p) {
    int v = p[0] | (p[1]<<8);
    return v >= 32768 ? v-65536 : v;
}
static inline void emit_axis(uint8_t *p,int v) {
    p[0]=(uint8_t)v;
    p[1]=(uint8_t)((uint32_t)v>>8);
}
static inline int reverses(int a,int b) {
    return (a<0 && b>0) || (a>0 && b<0);
}
static inline int in_range(int n) { return n>=-32768 && n<=32767; }
static inline int magnitude(int a) { return a<0 ? -a : a; }
static inline int max2(int a,int b) { return a>b ? a : b; }

/* A zero return leaves the first plan intact. The driver has already made
 * the same stable snapshot available to the basic prefix planner. */
uint32_t try_pair(const struct view *q,struct packet *out,uint32_t basic_taken) {
    if (!q->ring || q->capacity!=700 || q->cursor>=700 ||
        q->available<100 || q->available>700 || q->sequence>15 ||
        (q->limit!=6 && q->limit!=8 && q->limit!=10 && q->limit!=16)) return 0;
    uint32_t pos=q->cursor, used=0, cut=0;
    int x=0,y=0,px=0,py=0;
    int reversal=0;
    uint8_t button=q->ring[11*pos+1];
    for (; used<q->limit; ++used) {
        const uint8_t *p=q->ring + 11*pos;
        if (p[0]!=0x20 || p[1]!=button || p[10]!=1) break;
        int dx=read_axis(p+2), dy=read_axis(p+4);
        int turn=reverses(x,dx) || reverses(y,dy);
        if (turn || !in_range(x+dx) || !in_range(y+dy)) {
            /* A single source item is already an int16 report. If it cannot
             * join the first segment, leave the conservative planner in
             * charge. Never emit an overflowing pair. */
            if (!used || cut) break;
            cut=used; px=x; py=y; x=y=0; reversal=turn;
        }
        x+=dx; y+=dy;
        if (++pos==700) pos=0;
    }
    if (!cut || used<=basic_taken) return 0;
    /* Within a monotone run, minimize the largest axis of the two real
     * sums. A direction change remains at its original boundary. */
    if (!reversal && !reverses(px,x) && !reverses(py,y)) {
        int tx=x+px,ty=y+py,sx=0,sy=0;
        int best=max2(max2(magnitude(px),magnitude(py)),max2(magnitude(x),magnitude(y)));
        pos=q->cursor;
        for (uint32_t i=1; i<cut; ++i) {
            const uint8_t *p=q->ring+11*pos;
            sx+=read_axis(p+2); sy+=read_axis(p+4);
            if (++pos==700) pos=0;
            int rx=tx-sx,ry=ty-sy;
            int peak=max2(max2(magnitude(sx),magnitude(sy)),max2(magnitude(rx),magnitude(ry)));
            if (peak<best && in_range(rx) && in_range(ry)) {
                px=sx; py=sy; x=rx; y=ry; best=peak;
            }
        }
    }
    uint8_t *d=out->bytes;
    d[0]=(uint8_t)(0x20|q->sequence);
    d[1]=button;
    emit_axis(d+2,px); emit_axis(d+4,py);
    emit_axis(d+6,x); emit_axis(d+8,y);
    out->length=10; out->taken=(uint8_t)used; out->reason=6;
    return 6;
}
