"""Inspect v8 mouse report exports. No HID calls and no device paths in the output.

The first record establishes time zero. Row layout is verified against the
highlighted records in the supplied recording, not assumed for other formats.
"""
from argparse import ArgumentParser
from hashlib import sha256
from itertools import accumulate
import json
import math
from pathlib import Path
from statistics import median

ROOT = Path(__file__).resolve().parents[1]
DEFAULT = ROOT / "Scyrox Turbo 8k dongle_5CI4.json"
PIN = "c5944b8202cdb1b8def685b54243b636055d302d5e747288d43d94ae6b6d3cc2"
# The V21.21 wireless baseline saved as audit/v21.21-analysis.json. It is pinned
# separately so the documented "no long gap, no bunching" result cannot drift
# silently when the capture or the scanner changes.
V21 = "849cb25fa2087be475198c5338dce1b2c41eb38677c51805f56712a71ee0e077"


def require(value, detail):
    if not value:
        raise ValueError(detail)


def read_capture(path):
    raw = path.read_bytes()
    doc = json.loads(raw)
    require(doc.get("v") == 8 and len(doc["g"]) == 1, "expected a single v8 recording segment")
    rows = doc["g"][0]["r"]
    clock = doc["s"]["f"]
    require(clock > 0 and len(rows) >= 40, "timebase or trace length")
    require(all(len(r) == 11 and all(isinstance(r[i], int) for i in (0,1,6,10))
                and r[6] >= 0 for r in rows), "unexpected report format")
    ticks = [r[6] for r in rows]
    times = [(v-ticks[0])*1000/clock for v in accumulate(ticks)]
    ms = [v*1000/clock for v in ticks]
    ms[0] = 0
    x = [r[0] for r in rows]
    y = [r[1] for r in rows]
    seq_errors = sum(r[10] != p[10]+1 for p,r in zip(rows,rows[1:]))
    meta = doc["s"]["e"]
    recorded = dict(sha256=sha256(raw).hexdigest(), dpi=doc["s"]["c"],
                    vid_pid=f"{doc['m']['vi']:04X}:{doc['m']['pi']:04X}",
                    reports=len(rows), clock_hz=clock, span_ms=round(times[-1],4),
                    integrity=meta.get("integrity"), overflow=meta.get("overflow"),
                    disconnected=meta.get("disconnected"), sequence_discontinuities=seq_errors)
    if recorded["sha256"] == PIN:
        for k, t, dt, xy, pos in [(1312,841.9573,0.5122,(6,7),(13823,-1763)),
                                  (1314,848.9624,0.3382,(74,98),(13903,-1657))]:
            require((times[k], ms[k], (x[k],y[k]), (sum(x[:k+1]),sum(y[:k+1]))) ==
                    (t, dt, xy, pos), "screenshot cross-check failed")
    return recorded, times, ms, x, y


def active_windows(d, w=12, min_step=4):
    """Yield index and reference step without either candidate record in the reference."""
    for i in range(w+1, len(d)-w-1):
        ref = median(d[i-w:i] + d[i+2:i+w+2])
        if ref >= min_step:
            yield i, ref


def scan(raw, rate=2000, w=12, min_step=4, gap_ms=5, factor=3):
    info, t, ms, x, y = raw
    require(rate > 0 and w >= 2 and min_step > 0, "bad analysis parameters")
    d = list(map(math.hypot, x, y))
    normal = 1000/rate
    events, spikes, long_gaps, ordinary_late = [], [], [], []
    periods = []
    for i, ref in active_windows(d, w, min_step):
        periods.append(ms[i])
        if d[i+1] >= factor*ref:
            spikes.append(i+1)
        if ms[i] < gap_ms:
            if ms[i] > 3*normal and sum(ms[i:i+4]) <= 4.5*normal and max(d[i:i+4]) < 1.5*ref:
                ordinary_late.append(i)
            continue
        long_gaps.append(i)
        if d[i+1] < factor*ref:
            continue
        duration = ms[i]+ms[i+1]
        sx, sy = x[i]+x[i+1], y[i]+y[i+1]
        near = list(range(i-w,i)) + list(range(i+2,i+w+2))
        rx = sum(x[k] for k in near)/len(near)
        ry = sum(y[k] for k in near)/len(near)
        baseline = math.hypot(rx,ry)
        angle = math.degrees(math.atan2(abs(rx*y[i+1]-ry*x[i+1]),rx*x[i+1]+ry*y[i+1]))
        record = dict(gap_id=i, next_id=i+1, gap_end_ms=round(t[i],4), gap_ms=ms[i],
                      gap_xy=[x[i],y[i]], next_dt_ms=ms[i+1], next_xy=[x[i+1],y[i+1]],
                      next_step=round(d[i+1],4), local_median_step=round(ref,4),
                      next_over_median=round(d[i+1]/ref,4), pair_ms=round(duration,4),
                      pair_xy=[sx,sy], pair_periods=round(duration/normal,4),
                      pair_speed_over_local_pct=round(100*math.hypot(sx,sy)*normal/(duration*baseline),3)
                      if baseline > 0 else None,
                      next_direction_deviation_deg=round(angle,3) if baseline else None)
        events.append(record)
    require(periods and sum(periods)>0, "no active motion in the selected speed range")
    periods.sort()
    return dict(capture=info, parameters=dict(reference_rate_hz=rate, flank=w, local_min_count=min_step,
                                              long_ms=gap_ms, step_multiplier=factor),
                active_intervals=len(periods), percentiles_ms={
                    p: periods[math.ceil(float(p)*len(periods)/100)-1] for p in ("50","95","99","99.9","100")},
                active_mean_rate_hz=round(1000*len(periods)/sum(periods),2),
                all_long_gap_ids=long_gaps, all_large_step_ids=spikes,
                short_delay_followed_by_bunching_examples=ordinary_late[:5], events=events)


def contrast(events):
    """Alternative inputs to the V21.21 model, not reconstructions of air packets."""
    from compare_motion import MODES, Receiver, packaged_text
    from verify_v6s import local, read_part
    _, images, _ = local()
    fw, _ = read_part(images["receiver"], "receiver", 0)
    rs = {m:Receiver(fw, m, packaged_text()) for m in MODES}
    contrasts = []
    for e in events:
        x,y = e["next_xy"]
        n = min(16, max(1,round(e["pair_periods"])-1))
        example = dict(next_id=e["next_id"], input_xy=[x,y], hypothetical_parts=n)
        for direct, key in [(True,"single"), (False,"split")]:
            results = []
            for r in rs.values():
                r.setup()
                r.send(x,y,1 if direct else n,0,direct=direct)
                out = [r.pop() for _ in range(r.depth())]
                require((sum(v[1] for v in out),sum(v[2] for v in out)) == (x,y), "total XY")
                results.append(out)
            require(results[0] == results[1] == results[2], "unexpected difference at depth zero")
            example[key] = dict(items=len(out), maximum_step=round(max(math.hypot(v[1],v[2]) for v in out),3))
        contrasts.append(example)
    return contrasts


def analyze(path=DEFAULT, rate=2000, compare=False):
    raw = read_capture(path)
    report = scan(raw,rate)
    ids = [v["gap_id"] for v in report["events"]]
    robustness = {}
    for w, floor, threshold, factor in [(6,3,4,3),(24,5,5,5),(12,2,5.5,8)]:
        alt = scan(raw, rate, w, floor, threshold, factor)
        robustness[f"w{w}_min{floor}_gap{threshold}_factor{factor}"] = [e["gap_id"] for e in alt["events"]]
    report["sensitivity"] = robustness
    if raw[0]["sha256"] == PIN:
        require(ids == [1122,1313,1912,3135,3318,3501,5458,11148,12485], "event regression")
        require(report["all_large_step_ids"] == [i+1 for i in ids], "spike mapping")
        require(report["all_long_gap_ids"] == ids, "gap mapping")
        require(all(v == ids for v in robustness.values()), "sensitivity result changed")
    if raw[0]["sha256"] == V21:
        # Recorded baseline: no 5 ms long gap and no following spike under any
        # of the four parameter sets. Changing the capture or the scanner must
        # be re-reviewed instead of quietly reusing the published claim.
        require(report["capture"]["reports"] == 29019 and report["active_intervals"] == 28760,
                "V21.21 capture or activity count changed")
        require(report["percentiles_ms"] == {"50": 0.4987, "95": 0.5702, "99": 0.7986,
                                            "99.9": 1.0473, "100": 1.9102},
                "V21.21 interval percentiles changed")
        require(ids == [] and report["all_large_step_ids"] == [] and
                report["short_delay_followed_by_bunching_examples"] == [] and
                all(v == [] for v in robustness.values()), "V21.21 gap result changed")
    if compare:
        report["empty_queue_what_if"] = contrast(report["events"])
    return report


if __name__ == "__main__":
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("capture", type=Path, nargs="?", default=DEFAULT)
    cli.add_argument("--hz", type=int, default=2000, help="nominal USB polling frequency")
    cli.add_argument("--compare", action="store_true", help="also run V21.21 toy inputs (requires Unicorn)")
    opts = cli.parse_args()
    print(json.dumps(analyze(opts.capture, opts.hz, opts.compare), indent=2))
