#!/usr/bin/env python3
"""Tier 1 OT lab: historian-envelope detection on HAI 21.03.

Envelope per tag = [min, max] of normal history (train1..3) widened by 5% of
the band width on each side. A tag alerts once it has been out of band for 30
consecutive seconds (rows are 1 Hz); the alert stays raised until it returns
in band. Tags alerting on >1% of normal test rows are screened as drifting.

Usage: python analyze.py DATA_DIR [OUT_DIR]
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

LABELS = ["time", "attack", "attack_P1", "attack_P2", "attack_P3"]
MARGIN = 0.05
PERSIST_S = 30
DRIFT_FRAC = 0.01


def load(path):
    df = pd.read_csv(path)
    df.columns = df.columns.str.strip()
    return df


def windows(mask):
    """Return [(start, end_inclusive), ...] index pairs of True runs."""
    m = np.asarray(mask, dtype=np.int8)
    d = np.diff(np.concatenate([[0], m, [0]]))
    return list(zip(np.flatnonzero(d == 1), np.flatnonzero(d == -1) - 1))


def persistent(out, k=PERSIST_S):
    """Boolean array: True from the k-th consecutive out-of-band sample on."""
    out = np.asarray(out, dtype=bool)
    run = np.zeros(len(out), dtype=np.int64)
    c = 0
    for i, v in enumerate(out):
        c = c + 1 if v else 0
        run[i] = c
    return run >= k


def build_envelope(train):
    tags = [c for c in train.columns if c not in LABELS]
    lo, hi = train[tags].min(), train[tags].max()
    width = hi - lo
    keep = width[width > 0].index.tolist()
    dropped = width[width <= 0].index.tolist()
    env = pd.DataFrame({
        "min": lo[keep], "max": hi[keep], "width": width[keep],
        "lo": lo[keep] - MARGIN * width[keep],
        "hi": hi[keep] + MARGIN * width[keep],
    })
    return env, dropped


def score(alert_any, attack):
    attack = np.asarray(attack, dtype=bool)
    normal = ~attack
    wins = windows(attack)
    detected = [bool(alert_any[s:e + 1].any()) for s, e in wins]
    fp_rows = int((alert_any & normal).sum())
    # FP events: alert runs that never touch an attack row
    fp_events = sum(1 for s, e in windows(alert_any) if not attack[s:e + 1].any())
    return {
        "attack_windows_total": len(wins),
        "attack_windows_detected": int(sum(detected)),
        "window_detail": [
            {"start_row": int(s), "end_row": int(e), "length_s": int(e - s + 1),
             "detected": d} for (s, e), d in zip(wins, detected)],
        "attack_rows": int(attack.sum()),
        "point_recall": round(float((alert_any & attack).sum() / attack.sum()), 4),
        "normal_rows": int(normal.sum()),
        "false_positive_rows": fp_rows,
        "false_positive_rate": round(fp_rows / int(normal.sum()), 6),
        "false_positive_events": int(fp_events),
    }


def run(data_dir, out_dir="."):
    data_dir, out_dir = Path(data_dir), Path(out_dir)
    train = pd.concat([load(data_dir / f"train{i}.csv.gz") for i in (1, 2, 3)],
                      ignore_index=True)
    test = load(data_dir / "test1.csv.gz")
    env, dropped = build_envelope(train)
    tags = env.index.tolist()

    X = test[tags]
    out = (X.lt(env["lo"], axis=1) | X.gt(env["hi"], axis=1)).to_numpy()
    alerts = np.column_stack([persistent(out[:, j]) for j in range(len(tags))])
    alerts = pd.DataFrame(alerts, columns=tags, index=test.index)

    attack = test["attack"].to_numpy().astype(bool)
    normal = ~attack
    normal_alert_frac = alerts[normal].mean()
    drifting = normal_alert_frac[normal_alert_frac > DRIFT_FRAC].sort_values(ascending=False)
    stable = [t for t in tags if t not in drifting.index]

    before = score(alerts.any(axis=1).to_numpy(), attack)
    after = score(alerts[stable].any(axis=1).to_numpy(), attack)

    # Per-tag attribution on stable tags
    per_tag = []
    for t in stable:
        a = alerts[t].to_numpy()
        if not a.any():
            continue
        x = X[t].to_numpy()
        e = env.loc[t]
        excursion = np.maximum(e["lo"] - x, x - e["hi"]).clip(min=0)
        per_tag.append({
            "tag": t,
            "attack_alert_rows": int((a & attack).sum()),
            "normal_alert_rows": int((a & normal).sum()),
            # alert runs that never overlap an attack row (true nuisance alarms)
            "normal_only_alert_events": sum(
                1 for s, en in windows(a) if not attack[s:en + 1].any()),
            "max_excursion_band_widths": round(float(excursion[a].max() / e["width"]), 4),
        })
    per_tag.sort(key=lambda r: (-r["attack_alert_rows"], r["normal_alert_rows"]))

    # Chart tag: every alert run of the tag overlaps an attack (a run may spill a
    # second or two past the label end), largest excursion relative to band width
    clean = [r for r in per_tag if r["normal_only_alert_events"] == 0 and r["attack_alert_rows"] > 0]
    chart_tag = max(clean, key=lambda r: r["max_excursion_band_widths"])["tag"] if clean else None

    chart = None
    if chart_tag:
        x = X[chart_tag].to_numpy()
        a = alerts[chart_tag].to_numpy()
        e = env.loc[chart_tag]
        excursion = np.maximum(e["lo"] - x, x - e["hi"]).clip(min=0)
        win = max(windows(attack), key=lambda w: excursion[w[0]:w[1] + 1].max())
        seg = slice(win[0], win[1] + 1)
        chart = {
            "tag": chart_tag, "window_rows": [int(win[0]), int(win[1])],
            "window_time": [str(test["time"].iloc[win[0]]), str(test["time"].iloc[win[1]])],
            "normal_min": float(e["min"]), "normal_max": float(e["max"]),
            "band_lo": float(e["lo"]), "band_hi": float(e["hi"]),
            "attack_min_value": float(x[seg].min()), "attack_max_value": float(x[seg].max()),
        }
        plot_chart(test, chart, x, a, attack, out_dir / "illustrative_attack.png")

    results = {
        "dataset": "HAI 21.03 (train1-3 baseline, test1 evaluation)",
        "params": {"margin_frac_of_width": MARGIN, "persistence_s": PERSIST_S,
                   "drift_threshold_frac_normal_rows": DRIFT_FRAC},
        "train_rows": len(train), "test_rows": len(test),
        "tags_total": len(tags) + len(dropped), "tags_zero_width_dropped": len(dropped),
        "tags_monitored": len(tags),
        "screened_drifting_tags": [
            {"tag": t, "normal_alert_frac": round(float(f), 4)} for t, f in drifting.items()],
        "tags_stable": len(stable),
        "after_drift_screen": after,
        "before_drift_screen": before,
        "process_blind_baseline": {
            "attack_windows_detected": 0,
            "note": "Protocol/whitelist monitoring sees only valid in-protocol writes; nothing to flag."},
        "alerting_stable_tags": per_tag,
        "chart": chart,
    }
    (out_dir / "results.json").write_text(json.dumps(results, indent=2))
    return results


def plot_chart(test, c, x, a, attack, path, pad=300):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import matplotlib.dates as mdates

    s, e = c["window_rows"]
    lo_i, hi_i = max(0, s - pad), min(len(x), e + pad + 1)
    t = pd.to_datetime(test["time"].iloc[lo_i:hi_i]).to_numpy()
    xs, as_ = x[lo_i:hi_i], a[lo_i:hi_i]

    fig, ax = plt.subplots(figsize=(10, 4.5), dpi=150)
    ax.axhspan(c["band_lo"], c["band_hi"], color="#2a7ab0", alpha=0.12,
               label="Envelope (normal min..max ± 5%)")
    ax.axhline(c["band_lo"], color="#2a7ab0", lw=0.8, ls="--")
    ax.axhline(c["band_hi"], color="#2a7ab0", lw=0.8, ls="--")
    ts, te = pd.to_datetime(c["window_time"][0]), pd.to_datetime(c["window_time"][1])
    ax.axvspan(ts, te, color="#d9822b", alpha=0.18, label="Labelled attack window")
    ax.plot(t, xs, color="#222", lw=1.0, label=c["tag"])
    ax.scatter(t[as_], xs[as_], s=8, color="#c0392b", zorder=3, label="Alert (≥30 s out of band)")
    imin = int(np.argmin(xs)) if xs.min() < c["band_lo"] else int(np.argmax(xs))
    ax.annotate(f"{xs[imin]:,.0f} (normal range {c['normal_min']:,.0f}–{c['normal_max']:,.0f})",
                (t[imin], xs[imin]), xytext=(25, 10), textcoords="offset points", fontsize=8,
                arrowprops={"arrowstyle": "-", "color": "#666", "lw": 0.6})
    ax.set_title(f"HAI 21.03 test1: {c['tag']} driven out of its normal envelope")
    ax.set_ylabel(c["tag"])
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%m-%d %H:%M"))
    ax.legend(loc="best", fontsize=8, frameon=False)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


if __name__ == "__main__":
    r = run(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else ".")
    for k in ("before_drift_screen", "after_drift_screen"):
        s = r[k]
        print(f"{k}: {s['attack_windows_detected']}/{s['attack_windows_total']} windows, "
              f"recall {s['point_recall']}, FP rows {s['false_positive_rows']}/{s['normal_rows']} "
              f"({s['false_positive_rate']}), FP events {s['false_positive_events']}")
    print("screened:", r["screened_drifting_tags"])
    print("chart:", r["chart"])
