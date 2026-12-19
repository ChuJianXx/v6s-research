/* Original offline decision module. No MMIO, SPI, HID, waits or motion reads.
 * A calibrated adapter supplies physical facts and executes explicit proposals.
 * BEGIN precedes a physical write. COMPLETE requires its matching readback.
 * Every real SPI producer must share the adapter's ownership discipline.
 */
#include <stdint.h>

enum { SYNC_ENABLE=1, SYNC_DISABLE=2, SYNC_TICK=3, SYNC_BEGIN=4,
       SYNC_COMPLETE=5, SYNC_MODE_CHANGE=6, SYNC_QUERY=7, SYNC_TIMEOUT=8 };
enum { S_OFF=0, S_OBSERVE=1, S_ACQUIRE=2, S_TRACK=3, S_HOLD=4,
       S_PAUSED=5, S_RESTORING=6, S_FAULT=7 };
enum { F_NONE=0, F_CAPABILITY=1, F_PARAMETERS=2, F_QUANTUM=3,
       F_NO_RESPONSE=4, F_READBACK=5, F_WRITE_REJECTED=6, F_UNKNOWN=7 };
enum { R_IDLE=0, R_PROPOSAL=1, R_STARTED=2, R_DONE=3,
       R_REFUSED=4, R_STALE=5, R_UNSUPPORTED=6 };
enum { CAP_EDGE=1, CAP_ACTUATOR=2, CAP_BASELINE=4, CAP_BUDGET=8,
       CAP_ALL=15 };
enum { I_LINK=1, I_SPI_FREE=2, I_SAFE_WRITE=4, I_FRESH_EDGE=8,
       I_NORMAL=7 };
enum { WRITE_NORMAL=1, WRITE_RESTORE=2 };
enum { COMPLETE_OK=0, COMPLETE_REJECTED=1, COMPLETE_UNKNOWN=2 };

struct sync_calibration {
    uint32_t capabilities, calibration_id, profile_id;
    uint32_t read_period_ns, frame_ns, quantum_ns;
    uint32_t baseline, minimum, maximum, target_age_ns;
    uint32_t holdover_reads, unresponsive_reads;
};
struct sync_input {
    uint32_t action, now_us, age_ns, observation;
    uint32_t epoch, token, value, completion, flags, profile_id;
};
struct sync_output {
    uint32_t result, epoch, token, value, kind;
    uint32_t state, requested, effective, restoring, fault;
};
struct sync_state {
    uint32_t initialized, state, requested, effective, fault;
    uint32_t epoch, next_token, profile_id, calibration_id;
    uint32_t read_period_ns, frame_ns, quantum_ns, frame_count, gain_ns;
    uint32_t baseline, minimum, maximum, target_age_ns;
    uint32_t holdover_limit, unresponsive_limit;
    uint32_t actual, actual_known, dirty;
    uint32_t proposal, proposal_epoch, proposal_token, proposal_value, proposal_kind;
    uint32_t inflight, inflight_epoch, inflight_token, inflight_value, inflight_kind;
    uint32_t previous_actual, previous_known;
    uint32_t observation, have_observation, missed, good, unresponsive, rejects;
    uint32_t quality_reads, quality_good;
    int32_t rate_q15, residue_q15, last_error;
    uint32_t decisions, proposals, starts, completions, stale, denied, restores;
};

static inline __attribute__((always_inline)) int32_t clip(int32_t v,int32_t n) {
    return v>n?n:v < -n ? -n:v;
}
static inline __attribute__((always_inline)) void clear_control(struct sync_state *s) {
    s->rate_q15=s->residue_q15=s->last_error=0;
    s->good=s->unresponsive=s->missed=s->have_observation=0;
    s->quality_reads=s->quality_good=0;
}
static inline __attribute__((always_inline)) void new_epoch(struct sync_state *s) {
    s->epoch++;
    if (!s->epoch) s->epoch=1;
    s->proposal=0;
}
static inline __attribute__((always_inline)) void stop(struct sync_state *s,uint32_t fault) {
    if (!s->effective && s->state==S_RESTORING) {
        if (fault) s->fault=fault;
        return;
    }
    new_epoch(s);
    s->effective=0;
    s->fault=fault;
    clear_control(s);
    s->state=(s->inflight || s->dirty || !s->actual_known) ? S_RESTORING :
             (fault?S_FAULT:S_OFF);
}
static inline __attribute__((always_inline)) void propose(struct sync_state *s,uint32_t value,uint32_t kind) {
    if (s->inflight || s->proposal || (s->actual_known && s->actual==value)) return;
    s->next_token++;
    if (!s->next_token) s->next_token=1;
    s->proposal=1; s->proposal_epoch=s->epoch; s->proposal_token=s->next_token;
    s->proposal_value=value; s->proposal_kind=kind; s->proposals++;
}

uint32_t optional_sync(struct sync_state *s,const struct sync_input *i,
                       struct sync_output *o,const struct sync_calibration *c) {
    uint32_t r=R_IDLE;
    if (!s || !i || !o) return R_REFUSED;
    if (!s->initialized) {
        /* Caller supplies zero-initialized state at boot. No inferred baseline. */
        s->initialized=1; s->epoch=1; s->state=S_OFF;
    }
    if (i->action==SYNC_ENABLE) {
        s->requested=1;
        if (s->effective) {
            if (c && c->calibration_id==s->calibration_id && c->profile_id==s->profile_id &&
                c->read_period_ns==s->read_period_ns && c->frame_ns==s->frame_ns &&
                c->quantum_ns==s->quantum_ns && c->baseline==s->baseline &&
                c->capabilities==CAP_ALL && c->minimum==s->minimum && c->maximum==s->maximum &&
                c->target_age_ns==s->target_age_ns && c->holdover_reads==s->holdover_limit &&
                c->unresponsive_reads==s->unresponsive_limit) r=R_DONE;
            else { s->requested=0; stop(s,F_NONE); r=R_REFUSED; s->denied++; }
        } else if (s->inflight || s->proposal || s->state==S_RESTORING || s->dirty) {
            r=R_REFUSED; s->denied++;
        } else if (!c || c->capabilities!=CAP_ALL || !c->calibration_id) {
            s->effective=0; s->fault=F_CAPABILITY; s->state=S_FAULT;
            r=R_UNSUPPORTED; s->denied++;
        } else if (!(c->read_period_ns==125000 || c->read_period_ns==250000 ||
                     c->read_period_ns==500000 || c->read_period_ns==1000000) ||
                   c->frame_ns<20000 || c->frame_ns>200000 ||
                   c->read_period_ns%c->frame_ns ||
                   c->read_period_ns/c->frame_ns>50 || !c->quantum_ns ||
                   c->quantum_ns>5000 || c->minimum>=c->baseline ||
                   c->maximum<=c->baseline || c->maximum>255 ||
                   c->target_age_ns<1000 || c->target_age_ns>=c->frame_ns/2 ||
                   c->holdover_reads<1 || c->holdover_reads>64 ||
                   c->unresponsive_reads<32 || c->unresponsive_reads>4096) {
            s->effective=0; s->fault=F_PARAMETERS; s->state=S_FAULT;
            r=R_UNSUPPORTED; s->denied++;
        } else if (c->quantum_ns*(c->read_period_ns/c->frame_ns)>c->frame_ns/4) {
            s->effective=0; s->fault=F_QUANTUM; s->state=S_FAULT;
            r=R_UNSUPPORTED; s->denied++;
        } else {
            new_epoch(s); clear_control(s);
            s->fault=0; s->state=S_OBSERVE; s->effective=1;
            s->profile_id=c->profile_id; s->calibration_id=c->calibration_id;
            s->read_period_ns=c->read_period_ns; s->frame_ns=c->frame_ns;
            s->quantum_ns=c->quantum_ns;
            s->frame_count=c->read_period_ns/c->frame_ns;
            s->gain_ns=s->frame_count*c->quantum_ns;
            s->baseline=c->baseline; s->minimum=c->minimum; s->maximum=c->maximum;
            s->target_age_ns=c->target_age_ns;
            s->holdover_limit=c->holdover_reads; s->unresponsive_limit=c->unresponsive_reads;
            s->actual=c->baseline; s->actual_known=1; s->dirty=0; s->rejects=0;
            r=R_DONE;
        }
    } else if (i->action==SYNC_DISABLE || i->action==SYNC_MODE_CHANGE) {
        s->requested=0;
        if (s->state==S_RESTORING) s->fault=0;
        if (!s->calibration_id && !s->inflight) {
            new_epoch(s); s->effective=0; s->fault=0; s->state=S_OFF;
        } else stop(s,F_NONE);
        r=R_DONE;
    } else if (i->action==SYNC_BEGIN) {
        if (!s->proposal || s->inflight || i->epoch!=s->proposal_epoch ||
            i->token!=s->proposal_token || i->epoch!=s->epoch ||
            i->value!=s->proposal_value) {
            s->stale++; r=R_STALE;
        } else if ((i->flags&(I_SPI_FREE|I_SAFE_WRITE))!=(I_SPI_FREE|I_SAFE_WRITE) ||
                   (s->proposal_kind==WRITE_NORMAL &&
                    (!s->effective || !(i->flags&I_LINK) || i->profile_id!=s->profile_id))) {
            r=R_REFUSED; s->denied++;
        } else {
            s->inflight=1; s->inflight_epoch=s->proposal_epoch;
            s->inflight_token=s->proposal_token; s->inflight_value=s->proposal_value;
            s->inflight_kind=s->proposal_kind; s->proposal=0;
            s->previous_actual=s->actual; s->previous_known=s->actual_known;
            s->actual_known=0; s->dirty=1; s->starts++; r=R_STARTED;
        }
    } else if (i->action==SYNC_TIMEOUT) {
        if (!s->inflight || i->epoch!=s->inflight_epoch || i->token!=s->inflight_token) {
            s->stale++; r=R_STALE;
        } else {
            /* The adapter has not established whether the bus can still finish
             * this write. Keep ownership, disable steering, wait for quiescence
             * and a matching completion before any restoring transaction. */
            stop(s,F_UNKNOWN); r=R_DONE;
        }
    } else if (i->action==SYNC_COMPLETE) {
        if (!s->inflight || i->epoch!=s->inflight_epoch || i->token!=s->inflight_token) {
            s->stale++; r=R_STALE;
        } else {
            uint32_t old_epoch=s->inflight_epoch, kind=s->inflight_kind;
            s->inflight=0; s->completions++;
            if (i->completion==COMPLETE_OK && i->value==s->inflight_value) {
                s->actual=i->value; s->actual_known=1;
                s->dirty=s->actual!=s->baseline; s->rejects=0;
                if (kind==WRITE_RESTORE) s->restores++;
            } else if (i->completion==COMPLETE_REJECTED) {
                s->actual=s->previous_actual; s->actual_known=s->previous_known;
                s->dirty=!s->actual_known || s->actual!=s->baseline;
                s->rejects++;
                if (s->effective && s->rejects>=3) stop(s,F_WRITE_REJECTED);
            } else {
                s->actual_known=0; s->dirty=1;
                stop(s,i->completion==COMPLETE_OK?F_READBACK:F_UNKNOWN);
            }
            if (old_epoch!=s->epoch) s->stale++;
            if (!s->effective) {
                if (!s->dirty && s->actual_known)
                    s->state=s->fault?S_FAULT:S_OFF;
                else s->state=S_RESTORING;
            }
            r=R_DONE;
        }
    } else if (i->action==SYNC_TICK) {
        s->decisions++;
        if (i->epoch!=s->epoch) { s->stale++; r=R_STALE; }
        else if (s->effective && i->profile_id!=s->profile_id) {
            s->requested=0; stop(s,F_NONE);
        } else if (s->effective && !(i->flags&I_LINK)) {
            stop(s,F_NONE);
        }
        if (s->effective && r!=R_STALE) {
            /* An unstarted plan belongs only to its decision. Re-evaluate
             * before another tick can publish it or declare a mode change. */
            if (!s->inflight) s->proposal=0;
            uint32_t fresh=(i->flags&I_FRESH_EDGE) &&
                           (!s->have_observation || (int32_t)(i->observation-s->observation)>0);
            int32_t proportional=0;
            if (fresh && i->age_ns<s->frame_ns) {
                s->have_observation=1; s->observation=i->observation; s->missed=0;
                int32_t e=(int32_t)i->age_ns-(int32_t)s->target_age_ns;
                if (e>(int32_t)s->frame_ns/2) e-=(int32_t)s->frame_ns;
                if (e<-(int32_t)s->frame_ns/2) e+=(int32_t)s->frame_ns;
                s->last_error=e;
                uint32_t a=(uint32_t)(e<0?-e:e);
                uint32_t threshold=s->gain_ns+1000;
                if (threshold> s->frame_ns/4) threshold=s->frame_ns/4;
                s->good=a<=threshold ? (s->good<16?s->good+1:16):0;
                s->state=s->good>=8?S_TRACK:S_ACQUIRE;
                int32_t ec=clip(e,(int32_t)s->frame_ns/4);
                /* Acquisition must be able to cross the quantizer's half-step
                 * threshold for errors near the allowed frame/4 clamp. */
                proportional=ec*(s->state==S_TRACK?2048:16384)/(int32_t)s->gain_ns;
                if (s->state==S_TRACK)
                    s->rate_q15=clip(s->rate_q15+ec*64/(int32_t)s->gain_ns,31129);
                s->unresponsive=a>s->frame_ns/4 ? s->unresponsive+1:0;
                s->quality_reads++;
                if (a<=threshold) s->quality_good++;
                if (s->quality_reads>=s->unresponsive_limit) {
                    if (s->quality_good*4<s->quality_reads*3) stop(s,F_NO_RESPONSE);
                    s->quality_reads=s->quality_good=0;
                }
                if (s->unresponsive>=s->unresponsive_limit) stop(s,F_NO_RESPONSE);
            } else {
                s->missed++;
                s->good=0;
                s->state=s->missed<=s->holdover_limit?S_HOLD:S_PAUSED;
            }
            if (s->effective && s->state!=S_PAUSED) {
                /* PI requests a smooth, bounded Q15 fractional trim. The
                 * sigma-delta quantizer tracks the request while preserving
                 * the fractional average and suppressing short-period chatter. */
                int32_t desired=clip(s->rate_q15+proportional,24576);
                int32_t accum=s->residue_q15+desired;
                int32_t step=accum>=16384?1:accum < -16384?-1:0;
                s->residue_q15=clip(accum-step*32768,32767);
                if (!s->inflight) {
                    s->proposal=0;
                    propose(s,(uint32_t)((int32_t)s->baseline+step),WRITE_NORMAL);
                }
            } else if (s->effective && s->state==S_PAUSED) {
                s->proposal=0;
            }
        }
    } else if (i->action!=SYNC_QUERY) r=R_REFUSED;

    if (s->state==S_RESTORING && !s->inflight) {
        if (s->actual_known && s->actual==s->baseline) {
            s->dirty=0; s->state=s->fault?S_FAULT:S_OFF;
        } else propose(s,s->baseline,WRITE_RESTORE);
    }
    if (s->proposal && r==R_IDLE) r=R_PROPOSAL;
    o->result=r; o->epoch=s->proposal?s->proposal_epoch:s->epoch;
    o->token=s->proposal?s->proposal_token:0;
    o->value=s->proposal?s->proposal_value:0;
    o->kind=s->proposal?s->proposal_kind:0;
    o->state=s->state; o->requested=s->requested; o->effective=s->effective;
    o->restoring=s->state==S_RESTORING; o->fault=s->fault;
    return r;
}
