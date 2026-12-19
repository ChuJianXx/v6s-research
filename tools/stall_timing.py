"""Audit long gaps in Scyrox motion exports. No online or hardware calls.

Select events without the successor's size. Test both the kinetic identity
and timing features. No permission or inference about an RF source follows.
"""
import argparse
from collections import Counter, defaultdict
import json
from math import comb, cos, fsum, hypot, remainder, sin, tau
from pathlib import Path
from statistics import linear_regression, median

from analyze_capture import read_capture, active_windows, ROOT, require
from compare_wireless_rates import ONE, DEFAULT, WIRED, PIN_ONE, PIN, WIRED_HASH

PRIMARY = 102.4
WIDTH = 3.0


def stats(vals):
    if not vals:
        return None
    return {k:round(f(vals),6) for k,f in (("min",min),("median",median),("max",max))}


def anchored(times,period,margin):
    offsets=[remainder(t-times[0],period) for t in times[1:]]
    return sum(abs(x)<=margin+1e-9 for x in offsets)


def phase_blocks(times,block_ms,period=PRIMARY):
    """Exact conditional tail for one exploratory period only.

    Fix the anchor's block, rotate the phase of each other block by a common
    4 ms multiple. For 102.4 ms the 128 offsets cover all 0.8 ms lattice values.
    This preserves every within-block spacing and the 4 ms phase. No correction
    for period/tolerance/partition choice. Intentionally not an RF diagnosis.
    """
    if len(times)<2:
        return None
    blocks=defaultdict(list)
    for t in times[1:]:
        blocks[int(t//block_ms)].append(t-times[0])
    histogram=Counter({0:1})
    for b,values in blocks.items():
        shifts=(0,) if b==int(times[0]//block_ms) else range(128)
        counts=Counter(sum(abs(remainder(v+4*j,period))<=WIDTH+1e-9 for v in values) for j in shifts)
        total=Counter()
        for a,n in histogram.items():
            for k,num in counts.items():
                total[a+k]+=n*num
        histogram=total
    observed=anchored(times,period,WIDTH)
    tail=sum(n for k,n in histogram.items() if k>=observed)/sum(histogram.values())
    return dict(block_ms=block_ms,other_nonempty_blocks=sum(i!=int(times[0]//block_ms) for i in blocks),
                conditional_tail=float(f"{tail:.6g}"))


def phase(times,total_ms):
    if len(times)<2:
        return None
    t0=times[0]
    def delta(t):
        return remainder(t-t0,PRIMARY)
    subset=[t for t in times[1:] if abs(delta(t))<=WIDTH]
    second=[t for t in times[1:] if t>=total_ms/2]
    x=[round((t-t0)/PRIMARY) for t in subset]
    slope=linear_regression(x,subset).slope if len(set(x))>=2 else None
    candidates=(50,51.2,76.8,100,102,102.4,103,125,153.6,200)
    hits={str(p):anchored(times,p,WIDTH) for p in candidates}
    # Exploratory grid scan, fixed absolute tolerance favors shorter periods.
    counts=[anchored(times,j/20,WIDTH) for j in range(1000,4001)]
    best=max(counts)
    peaks=[(1000+i)/20 for i,c in enumerate(counts) if c==best]
    p=2*WIDTH/PRIMARY
    n=len(times)-1
    tail=sum(comb(n,k)*p**k*(1-p)**(n-k) for k in range(len(subset),n+1)) if n<=250 else None
    concentration=hypot(fsum(cos(t*tau/PRIMARY) for t in times),
                        fsum(sin(t*tau/PRIMARY) for t in times))/len(times)
    return dict(anchor_ms=t0,after_anchor=n,matched=len(subset),in_second_half=len(second),
                matched_second_half=sum(abs(delta(t))<=WIDTH for t in second),
                by_period=hits,linear_period_ms=round(slope,7) if slope else None,
                circular_R=round(concentration,6),
                naive_fixed_period_binomial=float(f"{tail:.6g}") if tail is not None else None,
                conditioned_on_4ms=[phase_blocks(times,width) for width in (512,1024,2048)] if n<=250 else None,
                sweep_50_to_200_step_005=dict(best_count=best,tied_count=len(peaks),first_ties=peaks[:12]))


def event_rows(raw,hz,baseline=None):
    meta,t,dt,x,y=raw
    period=1000/hz
    local=dict(active_windows(list(map(hypot,x,y))))
    ids=[i for i in local if dt[i]>=5]
    base={x["gap_id"]:x for x in baseline["trials"]} if baseline else None
    if base is not None:
        require(ids==list(base),"event identity")
    rows=[]
    for i in ids:
        # Exclude both reports. The bracketing estimate includes future
        # timestamps and is a shape reconstruction, never a forecast.
        phase_at=lambda offsets:median(t[i+j]-j*period for j in offsets)
        n=1+round((phase_at(range(2,6))-phase_at(range(-4,0)))/period)
        before=list(range(i-12,i))
        after=list(range(i+2,i+14))
        def predict(edges,count):
            span=fsum(dt[j] for j in edges)
            if not span:
                return None
            return [round(count*(sum(a[j] for j in edges)*period/span)) for a in (x,y)]
        def error(expected):
            size=hypot(x[i+1],y[i+1])
            if not size or expected is None:
                return None
            return round(100*hypot(expected[0]-x[i+1],expected[1]-y[i+1])/size,4)
        analytic=predict(before+after,n)
        if base is not None:
            b=base[i]
            require(analytic==b["models"]["blocked"]["first_two_xy"][1]
                    ==b["downstream"]["busy"]["first_two_xy"][1],"algebraic control diverged")
        successor=hypot(x[i+1],y[i+1])/local[i]
        pair_residual=dt[i]+dt[i+1]-(n+1)*period
        third=abs(remainder(t[i+2]-t[i-1],period))*1000
        row=dict(index=i,end_ms=round(t[i],5),gap_ms=round(dt[i],6),next_ms=round(dt[i+1],6),
                 third_ms=round(dt[i+2],6),successor_ratio=round(successor,5),
                 spike=successor>=3,third_grid_error_us=round(third,4),n=n,
                 third_nearest_grid_tick=round((t[i+2]-t[i-1])/period),
                 bracketing_xy=analytic,actual_xy=[x[i+1],y[i+1]],error_pct=error(analytic),
                 split_model_error_us=round(abs(dt[i+1]-period)*1000,4),
                 pair_error_us=round(abs(pair_residual)*1000,4),
                 periodic_offset_ms=round(remainder(t[i]-t[ids[0]],PRIMARY),5),
                 before_4ms_error_us=round(remainder(t[i-1]-t[ids[0]-1],4)*1000,4),
                 other_gap_in_velocity_window=any(k!=i and abs(k-i)<=13 for k in ids))
        rows.append(row)
    return rows,ids,local


def prior_only(raw,hz,rows):
    # A control with no samples after the event in the motion predictor.
    # Infer a fixed period count using only events in the first half by time.
    _,t,dt,x,y=raw
    train=[r for r in rows if t[r["index"]+1]<t[-1]/2]
    test=[r for r in rows if t[r["index"]-12]>=t[-1]/2]
    if not train or not test:
        return None
    period=1000/hz
    n=round(median((dt[r["index"]]+dt[r["index"]+1])/period-1 for r in train))
    errors=[]
    trend={4:[],6:[],8:[],10:[],12:[]}
    for row in test:
        i=row["index"]
        points=range(i-12,i)
        duration=fsum(dt[j] for j in points)
        size=hypot(x[i+1],y[i+1])
        if duration<=0 or not size:
            continue
        a,b=[round(sum(axis[j] for j in points)*period*n/duration) for axis in (x,y)]
        errors.append(100*hypot(a-x[i+1],b-y[i+1])/size)
        # The hand was drawing circles. Use a linear trend of the two
        # preceding mean deltas as a second, time-causal shape control.
        # Under the model, one ordinary step precedes N accumulated ones.
        # Centers: -(w+1)/2 and -w-(w+1)/2; target steps are +1 through +N.
        for width,values in trend.items():
            if i<2*width or t[i-2*width]<t[-1]/2:
                continue
            def avg(end):
                return complex(sum(x[end-width:end]),sum(y[end-width:end]))/width
            recent,earlier=avg(i),avg(i-width)
            prediction=n*recent+(recent-earlier)*n*(n+width+2)/(2*width)
            values.append(100*abs(prediction-complex(x[i+1],y[i+1]))/size)
    return dict(train=len(train),fixed_n=n,test_with_nonzero_successor=len(errors),
                within_5pct=sum(v<=5 for v in errors),error_pct=stats(errors),
                linear_trend_by_block={str(w):dict(count=len(errs),within_5pct=sum(e<=5 for e in errs),
                                                    error_pct=stats(errs)) for w,errs in trend.items()})


def analyze(src,hz,baseline=None):
    raw=read_capture(src)
    meta,t,dt,x,y=raw
    require(hz in (1000,2000,4000,8000),"unsupported rate")
    rows,ids,local=event_rows(raw,hz,baseline)
    exposure=fsum(dt[i] for i in local)
    require(exposure>0,"no sustained-motion intervals")
    errors=[r["error_pct"] for r in rows if r["error_pct"] is not None]
    period=1000/hz
    ok=(meta["integrity"]=="Complete" and meta["overflow"]==0 and meta["disconnected"] is False
        and meta["sequence_discontinuities"]==0)
    return dict(source_sha256=meta["sha256"],usb_id=meta["vid_pid"],hz=hz,dpi=meta["dpi"],
                capture_ok=ok,reports=len(dt),active_ms=round(exposure,4),
                median_active_interval_ms=round(median(dt[i] for i in local),6),
                gaps=len(ids),spikes=sum(r["spike"] for r in rows),
                shorter_successors=sum(dt[i+1]<period for i in ids),
                gap_ms=stats([dt[i] for i in ids]),next_ms=stats([dt[i+1] for i in ids]),
                third_grid_error_us=stats([r["third_grid_error_us"] for r in rows]),
                pair_absolute_error_us=stats([r["pair_error_us"] for r in rows]),
                bracketing_matches_both_vm=len(rows) if baseline is not None else None,
                bracketing_within_5pct=sum(x<=5 for x in errors),
                prior_only_second_half=prior_only(raw,hz,rows),
                phase=phase([t[i] for i in ids],t[-1]),events=rows)


def evaluate():
    ref=json.loads((ROOT/"audit/wireless-loop.json").read_bytes())["recordings"]
    data=[]
    for (src,hz,pin),r in zip(((ONE,1000,PIN_ONE),(DEFAULT,2000,PIN),(WIRED,2000,WIRED_HASH)),ref):
        output=analyze(src,hz,r)
        require(output["source_sha256"]==pin==r["source_sha256"] and output["capture_ok"],"changed input")
        data.append(output)
    require([r["gaps"] for r in data]==[25,9,0] and
            sum(r["shorter_successors"] for r in data)==34,"time structure")
    require([r["bracketing_within_5pct"] for r in data]==[24,8,0],"kinematic baseline")
    require([r["phase"]["matched"] for r in data[:2]]==[20,4],"phase baseline")
    return dict(scope="3554 host observations only. Same-trace exploratory analysis. No air loss, RF source or firmware identity can be inferred.",
                definition="Local step median >=4 over 12 samples before and after, excluding gap and its successor. Gap >=5 ms. Spike >=3x, evaluated separately. Third metric uses nearest grid point from the last pre-gap report.",
                predictions="Bracketing uses data on both sides. Prior-only uses a first-half median period count and either a 12-sample constant velocity or two blocks of 4..12 deltas extrapolated linearly. Event selection still uses post-gap data. Targets were already inspected. Sensitivity analysis only.",
                period="First gap ends at phase zero. +/-3 ms around 102.4 ms multiples. 4 ms rotations preserve within-block spacing. All null probabilities are exploratory, conditional on the chosen model and period. No inference about actual router settings.",
                recordings=data)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture",nargs="?",type=Path)
    parser.add_argument("--hz",type=int,choices=(1000,2000,4000,8000))
    parser.add_argument("--check",action="store_true")
    args=parser.parse_args()
    if args.capture:
        if not args.hz or args.check:
            parser.error("for a new export supply --hz without --check")
        out=analyze(args.capture,args.hz)
    else:
        out=evaluate()
    if args.check:
        require(out==json.loads((ROOT/"audit/stall-timing.json").read_bytes()),"timing archive changed")
        print("Timing controls match.")
    else:
        print(json.dumps(out,indent=2))
