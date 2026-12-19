"""Compare the V6S receiver and wired v8 exports using the original event definition.
Only reads two local files. No device access or full device identifiers in output.
"""
from argparse import ArgumentParser
import json
from math import fsum, hypot
from pathlib import Path
from statistics import median

from analyze_capture import ROOT, DEFAULT, PIN, active_windows, read_capture, require, scan

WIRED = ROOT / "Scyrox V6S_7GJQ.json"
WIRED_HASH = "90e349209c7d19098c2a2f6f94460c706aeb84cb286a597c8eee06d46021fe4f"


def partition(active, ms, event_ids, nominal, flank):
    """Account for time once, taking the union of overlapping windows if present."""
    covered = {k for i in event_ids for k in range(i-flank, i+flank)}
    focus = [ms[i] for i, _ in active if i in covered]
    other = [ms[i] for i, _ in active if i not in covered]
    excess = fsum(ms[i] - nominal for i, _ in active)
    local = fsum(dt - nominal for dt in focus)
    require(len(focus)+len(other) == len(active), "inconsistent partition")
    require(abs(excess - local - fsum(dt-nominal for dt in other)) < 1e-6, "time accounting")
    return dict(window_intervals=flank*2, window_active_intervals=len(focus),
                total_net_excess_ms=round(excess, 5), window_net_excess_ms=round(local, 5),
                remaining_intervals=len(other),
                remaining_hz=round(1000*len(other)/fsum(other), 3) if fsum(other) else None,
                remaining_max_ms=max(other) if other else None)


def exposure(items, ms, event_ids):
    indices = [i for i, ref in items]
    duration_ms = fsum(ms[i] for i in indices)
    gap_count = sum(i in event_ids for i in indices)
    return dict(intervals=len(indices), seconds=round(duration_ms / 1000, 7),
                events=gap_count, events_per_second=round(gap_count * 1000 / duration_ms, 4)
                if duration_ms else None)


def inspect(raw, rate):
    info, t, ms, x, y = raw
    result = scan(raw, rate)
    steps = list(map(hypot, x, y))
    active = list(active_windows(steps))
    event_ids = {e["gap_id"] for e in result["events"]}
    ex = exposure(active, ms, event_ids)
    require(ex["intervals"] == result["active_intervals"], "active window mismatch")
    require(ex["events"] == len(result["events"]), "event count mismatch")
    nominal = 1000 / rate
    # Sum eight intervals preceding i and eight beginning at i. This shows
    # whether a late report is followed by a cluster that restores cadence.
    def window_excess(i):
        elapsed = fsum(ms[i-8:i+8])
        require(abs(t[i+7] - t[i-9] - elapsed) < 1e-6, "window endpoints")
        return elapsed - 16 * nominal

    largest = max((i for i, ref in active), key=lambda i: ms[i])
    short = [i for i, ref in active if 1 <= ms[i] < 5 and max(ms[i-8:i+8]) < 5]
    short_excess = [window_excess(i) for i in short]
    excluded = [i for i in range(1, len(ms)) if ms[i] >= 5 and i not in result["all_long_gap_ids"]]
    require(abs(result["percentiles_ms"]["50"]/nominal-1) <= .10,
            "nominal reference does not agree with the observed median")
    ranges = [(4,9), (9,12), (12,15), (15,20), (20,None), (9,20)]
    groups = {}
    for lo, hi in ranges:
        subset = [(i,ref) for i,ref in active if ref >= lo and (hi is None or ref < hi)]
        groups[f"[{lo},{hi or 'inf'})"] = exposure(subset, ms, event_ids)
    neighbors = sorted(event_ids)
    extra = [round(window_excess(i),4) for i in neighbors]
    disjoint = all(j-i >= 16 for i,j in zip(neighbors,neighbors[1:]))
    return {
        "capture":info, "active":ex, "active_rate_hz":result["active_mean_rate_hz"],
        "interval_ms":result["percentiles_ms"], "max_active_gap_report":largest,
        "active_path_speed_m_s":round(25.4 * fsum(steps[i] for i,ref in active) /
                                     (info["dpi"] * fsum(ms[i] for i,ref in active)),4),
        "max_next_step_multiple":round(max(steps[i+1]/ref for i,ref in active),4),
        "active_gaps_ge_5ms":result["all_long_gap_ids"],
        "active_steps_ge_3x":result["all_large_step_ids"],
        "excluded_gaps_ge_5ms":excluded,
        "short_1_to_5ms_without_long_neighbor":{
            "count":len(short),
            "within_half_period_after_16_intervals":sum(abs(a)<=nominal/2 for a in short_excess),
            "median_excess_ms":round(median(short_excess),5) if short_excess else None},
        "long_event_window_excess_ms":dict(zip(map(str,neighbors),extra)),
        "long_event_window_excess_sum_ms":round(fsum(extra),4) if disjoint else None,
        "max_any_active_window_excess_ms":round(max(window_excess(i) for i,ref in active),4),
        "timing_partition":[partition(active, ms, event_ids, nominal, k) for k in (8,12,16,32)],
        "local_median_step_counts":groups,
        "sensitivity_event_counts":{
            key:len(scan(raw, rate, *params)["events"]) for key,params in
            [("w6_min3_gap4_factor3",(6,3,4,3)), ("w24_min5_gap5_factor5",(24,5,5,5)),
             ("w12_min2_gap5.5_factor8",(12,2,5.5,8))]},
    }


def compare(wireless=DEFAULT, wired=WIRED, rate=2000):
    require(rate > 0, "positive reference rate required")
    radio, cable = read_capture(wireless), read_capture(wired)
    require(radio[0]["dpi"] == cable[0]["dpi"] and radio[0]["dpi"] > 0, "inconsistent DPI")
    require((radio[0]["vid_pid"],cable[0]["vid_pid"]) ==
            ("3554:F517","3554:F515"), "expected F517 receiver then F515 wired")
    for raw in (radio,cable):
        inf = raw[0]
        require(inf["integrity"]=="Complete" and inf["overflow"]==0 and
                inf["disconnected"] is False and inf["sequence_discontinuities"]==0,
                "incomplete recording")
    a,b = inspect(radio,rate), inspect(cable,rate)
    if radio[0]["sha256"] == PIN and cable[0]["sha256"] == WIRED_HASH:
        require((a["active"]["events"],b["active"]["events"])==(9,0), "event regression")
        require((a["active"]["intervals"],b["active"]["intervals"])==(12467,33438), "active count regression")
        require((a["active"]["seconds"],b["active"]["seconds"])==(6.2904899,16.7304961), "duration regression")
        require(b["excluded_gaps_ge_5ms"]==[1,2], "startup distinction")
        require(b["max_active_gap_report"]==3088 and b["interval_ms"]["100"]==1.9093, "wired peak")
        require(a["timing_partition"][0]["window_active_intervals"] == 144, "event window coverage")
        require(a["timing_partition"][0]["remaining_hz"] == 1998.785, "timing regression")
    return {"method":{"reference_hz":rate, "event":"gap >= 5 ms then step >= 3x local median",
                      "reference":"12 records on each side excluding pair, median >= 4 counts",
                      "window":"8 intervals before gap plus 8 starting with gap",
                      "subsets":"[9,20) overlaps three narrower ranges, descriptive only",
                      "limits":"One run per mode. Host arrivals only. Neither RF loss nor sensor FPS."},
            "wireless":a,"wired":b}


if __name__ == "__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("--wireless",type=Path,default=DEFAULT)
    cli.add_argument("--wired",type=Path,default=WIRED)
    cli.add_argument("--hz",type=int,default=2000)
    opts=cli.parse_args()
    print(json.dumps(compare(opts.wireless,opts.wired,opts.hz),indent=2))
