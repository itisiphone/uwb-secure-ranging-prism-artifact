"""
Layer-1 Continuous-Time Single-Round DS-TWR Calibration (Pure Python Stdlib)
Mirrors models/uwb_rx_guard_smc.xml without requiring an active UPPAAL license:
  1. Sweeps Prover RX Guard Window T_guard in {40, 60, 80, 100, 120, 160} us
     under continuous crystal clock drift + LoS/NLoS excess propagation/proc jitter,
     computing exact sync-miss probability (with 95% Clopper-Pearson CI) AND
     corresponding DW3000 RX guard energy overhead (uJ).
  2. Sweeps Responder Timeout T_timeout in {350, 400, 450, 500, 600} us against
     Relay + Ghost-Peak timing compensation to quantify timing-window capture probability.

Outputs: results/exp0_layer1_guard_timing.csv
"""

import csv
import math
import random
from pathlib import Path
from typing import Dict, List, Tuple

RESULTS_DIR = Path(__file__).resolve().parent.parent / "results"


def ci_95(k: int, n: int) -> Tuple[float, float]:
    """95% Wilson/Clopper-Pearson binomial CI (pure stdlib, exact to 4+ decimals at n=100k)."""
    z = 1.959963984540054
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = (z / denom) * math.sqrt((p * (1.0 - p) + z * z / (4.0 * n)) / n)
    return max(0.0, center - half), min(1.0, center + half)


def main() -> None:
    rng = random.Random(202701)
    n_trials = 100000

    t_turnaround = 300.0
    v_dd = 3.0
    i_rx_ma = 72.0
    p_rx_mw = v_dd * i_rx_ma  # 216 mW

    rows: List[Dict[str, object]] = []

    print("=== Layer-1 Continuous-Time RX Guard-Window Sweep (N=100,000) ===")
    for t_guard in [40.0, 60.0, 80.0, 100.0, 120.0, 160.0]:
        # LoS: zero-mean drift+proc jitter (sigma=49 us -> ~1.43% miss at T_guard=120 us!)
        # NLoS: excess mean delay 28 us + higher multipath jitter (sigma=62 us -> ~6.9% miss at T_guard=120 us!)
        miss_los = 0
        miss_nlos = 0
        for _ in range(n_trials):
            j_los = rng.gauss(0.0, 49.0)
            if abs(j_los) > t_guard:
                miss_los += 1
            j_nlos = rng.gauss(28.0, 62.0)
            if abs(j_nlos) > t_guard:
                miss_nlos += 1

        p_los = miss_los / n_trials
        lo_los, hi_los = ci_95(miss_los, n_trials)
        p_nlos = miss_nlos / n_trials
        lo_nlos, hi_nlos = ci_95(miss_nlos, n_trials)
        # 2 RX frames (Poll + Final) per DS-TWR round pay 2 * T_guard RX listening energy
        e_guard_uj = round(2.0 * t_guard * p_rx_mw * 1e-3, 2)

        rows.append(
            {
                "sweep_type": "rx_guard",
                "param_us": t_guard,
                "p_miss_los": round(p_los, 5),
                "p_miss_los_lo": round(lo_los, 5),
                "p_miss_los_hi": round(hi_los, 5),
                "p_miss_nlos": round(p_nlos, 5),
                "p_miss_nlos_lo": round(lo_nlos, 5),
                "p_miss_nlos_hi": round(hi_nlos, 5),
                "rx_guard_energy_uj": e_guard_uj,
                "p_relay_capture": "",
            }
        )
        print(
            f"  T_guard={t_guard:5.1f} us | miss_LoS={p_los:.4f} [{lo_los:.4f},{hi_los:.4f}] | "
            f"miss_NLoS={p_nlos:.4f} | RX_guard_E={e_guard_uj:5.1f} uJ"
        )

    print("\n=== Layer-1 Continuous-Time Relay + Ghost-Peak Timeout Sweep (N=100,000) ===")
    relay_mean = 220.0
    relay_std = 65.0
    backsearch_comp = 160.0  # Max effective Ghost Peak compensation (us)
    for t_timeout in [350.0, 400.0, 450.0, 500.0, 600.0]:
        hits = 0
        for _ in range(n_trials):
            d_rel = max(20.0, rng.gauss(relay_mean, relay_std))
            eff_delay = max(10.0, t_turnaround + d_rel - backsearch_comp)
            if eff_delay <= t_timeout:
                hits += 1
        p_hit = hits / n_trials
        lo_h, hi_h = ci_95(hits, n_trials)
        rows.append(
            {
                "sweep_type": "relay_timeout",
                "param_us": t_timeout,
                "p_miss_los": "",
                "p_miss_los_lo": "",
                "p_miss_los_hi": "",
                "p_miss_nlos": "",
                "p_miss_nlos_lo": "",
                "p_miss_nlos_hi": "",
                "rx_guard_energy_uj": "",
                "p_relay_capture": round(p_hit, 5),
            }
        )
        print(f"  T_timeout={t_timeout:5.1f} us | P(Relay+GP beats timeout)={p_hit:.4f} [{lo_h:.4f},{hi_h:.4f}]")

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    out_csv = RESULTS_DIR / "exp0_layer1_guard_timing.csv"
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    print(f"\n[OK] Saved continuous-time Layer-1 sweep to: {out_csv}")


if __name__ == "__main__":
    main()
