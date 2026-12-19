"""Offline 1 kHz / 2 kHz comparison of single-segment v8 mouse logs.
Uses relative times only. No hardware access, device instance paths or network.
"""
import argparse
from math import fsum, hypot
from pathlib import Path
from statistics import median

from analyze_capture import ROOT, DEFAULT, PIN, active_windows, read_capture, require, scan
from compare_captures import WIRED, WIRED_HASH, exposure, partition
import json

ONE = ROOT / "Scyrox Turbo 8k dongle_1khz.json"
PIN_ONE = "695424eb96db9a9b073615fce93066824bf991df8ebb945f0e2f422b70158e5c"


def summary(values):
    return dict(zip(("min", "median", "max"), [round(fn(values), 5)
                for fn in (min, median, max)])) if values else None


def phase_check(indices, samples, active, period, margin=3):
    if not indices:
        return None
    t0 = samples[indices[0]]
    def residual(t):
        return (t - t0 + period/2) % period - period/2
    # Anchor on the first long interval. Don't count this guaranteed hit in the verdict.
    delta = [residual(samples[i]) for i in indices[1:]]
    half = [i for i in indices[1:] if samples[i] >= samples[-1]/2]
    return dict(period_ms=period, tolerance_ms=margin, first_id=indices[0],
                following=len(delta), following_matches=sum(abs(v)<=margin for v in delta),
                second_half=len(half),
                second_half_matches=sum(abs(residual(samples[i]))<=margin for i in half),
                active_arrival_fraction=round(sum(abs(residual(samples[i])) <= margin
                                                   for i,_ in active)/len(active),5),
                residuals_after_anchor_ms=[round(v,4) for v in delta])


def study(path, rate, role):
    raw = read_capture(path)
    info, t, dt, x, y = raw
    require(info["vid_pid"] == role and info["dpi"] > 0, "wrong device or DPI")
    require(info["integrity"]=="Complete" and info["overflow"]==0 and
            info["disconnected"] is False and info["sequence_discontinuities"]==0,
            "capture integrity failed")
    s = scan(raw, rate)
    period = 1000/rate
    require(abs(s["percentiles_ms"]["50"]/period-1)<0.1, "unexpected polling rate")
    steps = list(map(hypot,x,y))
    active = list(active_windows(steps))
    ids = s["all_long_gap_ids"]
    events = {v["gap_id"] for v in s["events"]}
    reference = dict(active)
    speeds = [(i,m) for i,m in active if 0.6<=m*rate*0.0254/info["dpi"]<1.0]
    isolated, observations = [], []
    for i in ids:
        # Select on the leading gap alone, independently of the next displacement.
        w = 12
        neighbors = list(range(i-w,i)) + list(range(i+2,i+w+2))
        span = fsum(dt[k] for k in neighbors)
        vx,vy = [sum(axis[k] for k in neighbors)/span for axis in (x,y)]
        speed = hypot(vx,vy)
        target = steps[i+1]
        ratio = target/reference[i]
        # Quantized six-ms motion estimate using only the surrounding reports.
        predicted = [round(6*vx),round(6*vy)]
        error = hypot(predicted[0]-x[i+1],predicted[1]-y[i+1])
        other = any(dt[k]>=5 for k in neighbors)
        if not other and speed > 0:
            isolated.append(target/speed)
        observations.append(dict(gap_id=i, end_ms=t[i], gap_ms=dt[i], next_ms=dt[i+1],
                                 first_step_over_reference=round(steps[i]/reference[i],4),
                                 peak_over_reference=round(ratio,4), next_xy=[x[i+1],y[i+1]],
                                 six_ms_xy=predicted, six_ms_vector_error_pct=round(100*error/target,3)
                                 if target else None, another_gap_in_reference=other,
                                 equivalent_ms=round(target/speed,4) if speed else None))
    result = dict(capture=info, nominal_hz=rate, active=exposure(active,dt,events),
                  active_mean_hz=s["active_mean_rate_hz"], percentiles_ms=s["percentiles_ms"],
                  gap_count=len(ids), spike_count=len(s["all_large_step_ids"]),
                  matching_speed_0_6_to_1_m_s=exposure(speeds,dt,events),
                  gap_ms=summary([dt[i] for i in ids]),
                  gap_periods=summary([dt[i]/period for i in ids]),
                  next_dt_ms=summary([dt[i+1] for i in ids]),
                  paired_ms=summary([dt[i]+dt[i+1] for i in ids]),
                  peak_multiple=summary([steps[i+1]/reference[i] for i in ids]),
                  isolated_equivalent_ms=summary(isolated), isolated_count=len(isolated),
                  six_ms_vector_error_pct=summary([e["six_ms_vector_error_pct"] for e in observations
                                                   if e["six_ms_vector_error_pct"] is not None]),
                  timing=partition(active, dt, events, period, 8),
                  sensitivity=[dict(flank=k, min_count=f, gap_ms=m, threshold=mult,
                                    pairs=len(scan(raw,rate,k,f,m,mult)["events"]))
                               for k,f,m,mult in [(6,3,4,3),(24,5,5,5),(12,2,5.5,8)]],
                  exploratory_phase=[phase_check(ids,t,active,p) for p in (100,102.4,125)] if ids else [],
                  long_gap_observations=observations)
    if info["sha256"] in (PIN_ONE,PIN,WIRED_HASH):
        expected={PIN_ONE:25,PIN:9,WIRED_HASH:0}[info["sha256"]]
        require(len(ids)==len(events)==len(s["all_large_step_ids"])==expected,"event regression")
        require([i+1 for i in ids]==s["all_large_step_ids"], "mismatched successor")
    return result


def replay_1k(slow):
    # Test the previous 6 ms hypothesis. Neither hypothesis estimates a real RF packet.
    from check_pause_shapes import simulate
    from verify_v6s import local, read_part, sha
    _, images, _ = local()
    mouse,_ = read_part(images["mouse"], "mouse", 0)
    receiver,_ = read_part(images["receiver"], "receiver", 0)
    results=[]
    for e in slow["long_gap_observations"]:
        x,y=e["six_ms_xy"]
        path=[(round(x*(i+1)/6)-round(x*i/6),round(y*(i+1)/6)-round(y*i/6))
              for i in range(6)]
        normal,combined=[simulate(mouse,receiver,path,step,hz=1000) for step in (True,False)]
        require(normal["net_xy"]==combined["net_xy"]==(x,y), "displacement mismatch")
        require(normal["receiver_count"]==6 and combined["receiver_count"]==1, "shape mismatch")
        results.append(dict(peak=e["gap_id"]+1,observed_step=round(hypot(*e["next_xy"]),4),
                            delayed_drain_max_step=normal["largest_step"],
                            combined_step=combined["largest_step"]))
    return dict(mouse_sha256=sha(mouse),receiver_sha256=sha(receiver),
                scope="Synthetic 6 ms window at 1 kHz with empty queues. No simulation of real RF/USB or factory firmware.",
                results=results)


def compare(one=ONE,two=DEFAULT,wired=WIRED,replay=False):
    slow=study(one,1000,"3554:F517")
    fast=study(two,2000,"3554:F517")
    control=study(wired,2000,"3554:F515")
    require(len({s["capture"]["dpi"] for s in (slow,fast,control)})==1,"DPI mismatch")
    if slow["capture"]["sha256"]==PIN_ONE:
        require(slow["active"]["intervals"]==10192 and slow["timing"]["window_active_intervals"]==391,
                "overlap handling")
        require(slow["isolated_count"]==23 and slow["exploratory_phase"][1]["following_matches"]==20,
                "phase or neighborhood regression")
    result = dict(scope="Three individual host traces. A gap is not an RF packet count or a sensor FPS measurement.",
                definition="Active local median >=4 counts; gap >=5 ms; successor >=3x local median; 12 samples per side.",
                timing="Union of 16-report windows. Never count an overlapping interval twice.",
                phase="Exploratory gap-ending timestamps, relative to first gap per trace. No external timing source measured.",
                wireless_1000=slow,wireless_2000=fast,wired_2000=control)
    if replay:
        result["v21_offline_1khz"]=replay_1k(slow)
    return result


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--one",type=Path,default=ONE)
    cli.add_argument("--two",type=Path,default=DEFAULT)
    cli.add_argument("--wired",type=Path,default=WIRED)
    cli.add_argument("--replay",action="store_true",help="include V21.21 offline comparison using Unicorn")
    print(json.dumps(compare(**vars(cli.parse_args())),indent=2))
