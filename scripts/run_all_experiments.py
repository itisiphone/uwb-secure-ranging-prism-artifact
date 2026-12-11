"""
v3 Paper-Grade PRISM 4.10.1 Experiment Suite (RQ1 - RQ4) for IEEE SECON 2027.
Addresses all methodological & fairness requirements:
  - Fair CIR noise-floor alarm abort on ALL Strict policies (Static_Strict, EarlyAbort, HASP)
  - Fair Static_Strict_EarlyAbort baselines (POLICY_ID=4, F_max=2)
  - 3-tier power-adaptive adversary (stealth / mid / boost) + jam + silent
  - Dual DoS reporting: Distant-Key Probing DoS (KEY_NEARBY=false) & Nearby/Relayed-Key DoS (KEY_NEARBY=true)
  - True pedestrian slow-fading channel (P_LN=0.03, P_NL=0.05) + fast vs. i.i.d. ablation
  - Targeted-lag consistency sensitivity (P_CONSIST_OVRD in {0.1875, 0.50, 1.00})
  - Exact asymmetric 95% Clopper-Pearson intervals in native PRISM 4.10.1 IMDP/IDTMC
"""

import argparse
import csv
import os
import re
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Tuple

PROJECT_DIR = Path(__file__).resolve().parent.parent
MODELS_DIR = PROJECT_DIR / "models"
RESULTS_DIR = PROJECT_DIR / "results"

_DEFAULT_PRISM = os.environ.get(
    "PRISM_BIN",
    shutil.which("prism") or shutil.which("prism.bat") or "prism",
)
PRISM_BIN = Path(_DEFAULT_PRISM)

# DW3000 fail-round energies (uJ)
E_PRE_FAIL = 140.40
E_FAST_FAIL = 274.32
E_S128_FAIL = 310.03
E_S256_FAIL = 381.46

# True pedestrian body-shadowing slow-fading channel (stationary pi_NLoS = 0.03/(0.03+0.05) = 0.375)
SLOW_P_LN = 0.03
SLOW_P_NL = 0.05


def compute_oor_energy(policy_id: int, stage1_sts: int, k_max: int, max_pre_fails: int) -> float:
    """
    Exact BLE-triggered out-of-UWB-range polling session energy (uJ):
    Prover is within BLE discovery range (10-30 m) but outside UWB unlock/link range.
    """
    e_str_fail = E_S128_FAIL if stage1_sts == 128 else E_S256_FAIL
    if policy_id == 0:
        return round(k_max * E_FAST_FAIL, 2)
    elif policy_id == 1:
        return round(k_max * e_str_fail, 2)
    elif policy_id == 2:
        return round(E_FAST_FAIL + max(0, k_max - 1) * e_str_fail, 2)
    elif policy_id == 3:
        return round(min(k_max, max_pre_fails) * E_PRE_FAIL, 2)
    else:  # POLICY_ID=4: Fair Static_Strict_EarlyAbort aborts after max_pre_fails initial fails!
        return round(min(k_max, max_pre_fails) * e_str_fail, 2)


def run_prism(model_path: Path, prop_path: Path, consts: str) -> Dict[str, Any]:
    cmd = [str(PRISM_BIN), str(model_path), str(prop_path), "-const", consts]
    cwd = str(PRISM_BIN.parent) if PRISM_BIN.parent.exists() and str(PRISM_BIN.parent) != "." else None
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0 or "Error:" in proc.stdout:
        raise RuntimeError(
            f"PRISM error on {model_path.name} ({consts}):\n{proc.stdout}\n{proc.stderr}"
        )

    values: List[float] = []
    states = 0
    m_st = re.search(r"States:\s+(\d+)", proc.stdout)
    if m_st:
        states = int(m_st.group(1))
    for line in proc.stdout.splitlines():
        m = re.match(r"Result:\s+([0-9eE.+\-]+)", line.strip())
        if m:
            values.append(float(m.group(1)))
    return {"values": values, "states": states}


def save_csv(path: Path, rows: List[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def run_exp1_rq1(pool: ThreadPoolExecutor) -> List[Dict[str, Any]]:
    """
    RQ1: Multi-round amplification, Slow vs Fast vs IID fading correlation,
         rule ablation, AND targeted-lag p_consist sensitivity!
    """
    print("[Exp 1 / RQ1] Running amplification, fading-speed correlation, rule & lag-targeting ablation...")
    atk_m = MODELS_DIR / "uwb_paper_atk.pm"
    atk_p = MODELS_DIR / "uwb_dstwr_v2_atk.pctl"
    ben_m = MODELS_DIR / "uwb_paper_benign.pm"
    ben_p = MODELS_DIR / "uwb_dstwr_v2_benign.pctl"

    # All 3 channels share IDENTICAL stationary NLoS occupancy = 0.375!
    channels = [
        ("GE_Slow", 0.375, 0.03, 0.05),
        ("GE_Fast", 0.375, 0.15, 0.25),
        ("IID_Memoryless", 0.375, 0.375, 0.625),
    ]
    k_vals = [2, 4, 6, 8, 10]
    tasks = []

    # Part A: Channel correlation & Rule ablation across K=2..10
    for ch_name, p0, pln, pnl in channels:
        for pid, pname, sts in [(0, "Static_Fast_STS64", 128), (1, "Static_Strict_STS128", 128)]:
            for rmode, rname in [(0, "M_of_K"), (1, "Consec_M"), (2, "Consec_M_Consist")]:
                if ch_name == "GE_Fast" and rmode != 1:
                    continue
                for k in k_vals:
                    consts_atk = (
                        f"POLICY_ID={pid},RULE_MODE={rmode},STAGE1_STS={sts},"
                        f"K_MAX={k},M_REQ=2,MAX_HIGH_ROUNDS={k},MAX_PRE_FAILS=2,"
                        f"KEY_NEARBY=false,P_CONSIST_OVRD=0.1875,"
                        f"P_INIT_NLOS={p0},P_LN={pln},P_NL={pnl}"
                    )
                    consts_ben = (
                        f"POLICY_ID={pid},RULE_MODE={rmode},STAGE1_STS={sts},"
                        f"K_MAX={k},M_REQ=2,MAX_HIGH_ROUNDS={k},MAX_PRE_FAILS=2,"
                        f"P_INIT_NLOS={p0},P_LN={pln},P_NL={pnl}"
                    )
                    meta = {
                        "channel_model": ch_name,
                        "policy": pname,
                        "rule_mode": rname,
                        "p_consist": 0.1875 if rmode == 2 else 1.0,
                        "k_max": k,
                        "m_req": 2,
                    }
                    tasks.append((meta, consts_atk, consts_ben))

    # Part B: Targeted-lag sensitivity (p_consist in {0.1875, 0.50, 1.00}) at K=7, GE_Slow
    for pid, pname, sts, mhigh in [
        (1, "Static_Strict_STS128", 128, 7),
        (1, "Static_Strict_STS256", 256, 7),
        (3, "HASP_STS128", 128, 5),
        (3, "HASP_STS256", 256, 5),
    ]:
        for pc in [0.1875, 0.50, 1.00]:
            consts_atk = (
                f"POLICY_ID={pid},RULE_MODE=2,STAGE1_STS={sts},"
                f"K_MAX=7,M_REQ=2,MAX_HIGH_ROUNDS={mhigh},MAX_PRE_FAILS=2,"
                f"KEY_NEARBY=false,P_CONSIST_OVRD={pc},"
                f"P_INIT_NLOS=0.30,P_LN={SLOW_P_LN},P_NL={SLOW_P_NL}"
            )
            consts_ben = (
                f"POLICY_ID={pid},RULE_MODE=2,STAGE1_STS={sts},"
                f"K_MAX=7,M_REQ=2,MAX_HIGH_ROUNDS={mhigh},MAX_PRE_FAILS=2,"
                f"P_INIT_NLOS=0.30,P_LN={SLOW_P_LN},P_NL={SLOW_P_NL}"
            )
            meta = {
                "channel_model": "GE_Slow_LagSweep",
                "policy": pname,
                "rule_mode": f"Consist_{pc}",
                "p_consist": pc,
                "k_max": 7,
                "m_req": 2,
            }
            tasks.append((meta, consts_atk, consts_ben))

    def worker(item: Tuple[Dict[str, Any], str, str]) -> Dict[str, Any]:
        meta, ca, cb = item
        a = run_prism(atk_m, atk_p, ca)
        b = run_prism(ben_m, ben_p, cb)
        return {
            **meta,
            "p_atk_max": a["values"][0],
            "p_avail": b["values"][0],
            "e_legit_uj": round(b["values"][1], 2),
            "e_dos_distant_uj": round(a["values"][1], 2),
            "lat_legit_ms": round(b["values"][2] / 1000.0, 3),
            "states": a["states"],
        }

    rows = list(pool.map(worker, tasks))
    save_csv(RESULTS_DIR / "exp1_rq1_multirun_ablation.csv", rows)
    print(f"  -> Saved {len(rows)} rows to exp1_rq1_multirun_ablation.csv")
    return rows


def run_exp2_rq2(pool: ThreadPoolExecutor) -> List[Dict[str, Any]]:
    """
    RQ2: Fair comparison of ALL 8 blind policies (including Static_Strict_EarlyAbort_128/256!)
         under TRUE slow fading, reporting BOTH Distant-Key DoS and Nearby/Relayed-Key DoS!
    """
    print("[Exp 2 / RQ2] Running fair 8-policy NLoS sweep with dual DoS & BLE-triggered lifecycle energy...")
    atk_m = MODELS_DIR / "uwb_paper_atk.pm"
    atk_p = MODELS_DIR / "uwb_dstwr_v2_atk.pctl"
    ben_m = MODELS_DIR / "uwb_paper_benign.pm"
    ben_p = MODELS_DIR / "uwb_dstwr_v2_benign.pctl"

    # (name, pid, rmode, sts, k_max, mhigh, mpre)
    configs = [
        ("Static_Fast_STS64",     0, 0, 128, 7, 7, 2),
        ("Static_Strict_STS128",  1, 2, 128, 7, 7, 2),
        ("Static_Strict_STS256",  1, 2, 256, 7, 7, 2),
        ("Static_EA_STS128",      4, 2, 128, 7, 7, 2),
        ("Static_EA_STS256",      4, 2, 256, 7, 7, 2),
        ("Naive_Adaptive_STS256", 2, 2, 256, 7, 7, 2),
        ("HASP_STS128",           3, 2, 128, 7, 5, 2),
        ("HASP_STS256",           3, 2, 256, 7, 5, 2),
    ]
    nlos_vals = [0.0, 0.15, 0.30, 0.50, 0.70, 0.90]
    tasks = []

    for p0 in nlos_vals:
        for name, pid, rmode, sts, kmax, mhigh, mpre in configs:
            base = (
                f"POLICY_ID={pid},RULE_MODE={rmode},STAGE1_STS={sts},"
                f"K_MAX={kmax},M_REQ=2,MAX_HIGH_ROUNDS={mhigh},MAX_PRE_FAILS={mpre},"
                f"P_INIT_NLOS={p0},P_LN={SLOW_P_LN},P_NL={SLOW_P_NL}"
            )
            ca_dist = f"{base},KEY_NEARBY=false,P_CONSIST_OVRD=0.1875"
            ca_near = f"{base},KEY_NEARBY=true,P_CONSIST_OVRD=0.1875"
            meta = {
                "p_init_nlos": p0,
                "policy": name,
                "policy_id": pid,
                "stage1_sts": sts,
                "k_max": kmax,
                "max_high_rounds": mhigh,
                "max_pre_fails": mpre,
            }
            tasks.append((meta, ca_dist, ca_near, base))

    def worker(item: Tuple[Dict[str, Any], str, str, str]) -> Dict[str, Any]:
        meta, ca_dist, ca_near, cb = item
        ad = run_prism(atk_m, atk_p, ca_dist)
        an = run_prism(atk_m, atk_p, ca_near)
        b = run_prism(ben_m, ben_p, cb)
        e_legit = b["values"][1]
        e_oor = compute_oor_energy(meta["policy_id"], meta["stage1_sts"], meta["k_max"], meta["max_pre_fails"])
        return {
            **meta,
            "p_atk_distant": ad["values"][0],
            "p_atk_nearby": an["values"][0],
            "p_avail": round(b["values"][0], 5),
            "e_legit_uj": round(e_legit, 2),
            "e_oor_uj": e_oor,
            "e_dos_distant_uj": round(ad["values"][1], 2),
            "e_dos_nearby_uj": round(an["values"][1], 2),
            "e_life_rho10_uj": round(0.10 * e_legit + 0.90 * e_oor, 2),
            "e_life_rho25_uj": round(0.25 * e_legit + 0.75 * e_oor, 2),
            "lat_legit_ms": round(b["values"][2] / 1000.0, 3),
            "states": ad["states"],
        }

    rows = list(pool.map(worker, tasks))
    save_csv(RESULTS_DIR / "exp2_rq2_nlos_energy_lifecycle.csv", rows)
    print(f"  -> Saved {len(rows)} rows to exp2_rq2_nlos_energy_lifecycle.csv")
    return rows


def run_exp3_rq3(pool: ThreadPoolExecutor) -> List[Dict[str, Any]]:
    """RQ3: Fair 3D Pareto sweep including Static_EA and HASP with F_max in {2, 3}."""
    print("[Exp 3 / RQ3] Running 3D Pareto design-space sweep (with Static_EA & F_max=2,3)...")
    atk_m = MODELS_DIR / "uwb_paper_atk.pm"
    atk_p = MODELS_DIR / "uwb_dstwr_v2_atk.pctl"
    ben_m = MODELS_DIR / "uwb_paper_benign.pm"
    ben_p = MODELS_DIR / "uwb_dstwr_v2_benign.pctl"

    tasks = []
    # Baselines across K in [3..8], M in [1,2,3]
    for pid, pname, rmode, sts in [
        (0, "Static_Fast_STS64", 0, 128),
        (1, "Static_Strict_STS128", 2, 128),
        (1, "Static_Strict_STS256", 2, 256),
        (4, "Static_EA_STS128", 2, 128),
        (4, "Static_EA_STS256", 2, 256),
        (2, "Naive_Adaptive_STS256", 2, 256),
    ]:
        for m_req in [1, 2, 3]:
            for k_max in [3, 4, 5, 6, 7, 8]:
                if k_max < m_req:
                    continue
                mpre = 2
                base = (
                    f"POLICY_ID={pid},RULE_MODE={rmode},STAGE1_STS={sts},"
                    f"K_MAX={k_max},M_REQ={m_req},MAX_HIGH_ROUNDS={k_max},MAX_PRE_FAILS={mpre},"
                    f"P_INIT_NLOS=0.30,P_LN={SLOW_P_LN},P_NL={SLOW_P_NL}"
                )
                ca = f"{base},KEY_NEARBY=false,P_CONSIST_OVRD=0.1875"
                meta = {
                    "family": pname,
                    "policy_id": pid,
                    "stage1_sts": sts,
                    "k_max": k_max,
                    "m_req": m_req,
                    "max_high_rounds": k_max,
                    "max_pre_fails": mpre,
                }
                tasks.append((meta, ca, base))

    # HASP sweep across STS in {128, 256}, M in {1,2,3}, K in {4,6,7,8}, U_max in {2..6}, F_max in {2,3}
    for sts in [128, 256]:
        for m_req in [1, 2, 3]:
            for k_max in [4, 6, 7, 8]:
                for mhigh in [2, 3, 4, 5, 6]:
                    if mhigh < m_req or mhigh > k_max - 1:
                        continue
                    for mpre in [2, 3]:
                        base = (
                            f"POLICY_ID=3,RULE_MODE=2,STAGE1_STS={sts},"
                            f"K_MAX={k_max},M_REQ={m_req},MAX_HIGH_ROUNDS={mhigh},MAX_PRE_FAILS={mpre},"
                            f"P_INIT_NLOS=0.30,P_LN={SLOW_P_LN},P_NL={SLOW_P_NL}"
                        )
                        ca = f"{base},KEY_NEARBY=false,P_CONSIST_OVRD=0.1875"
                        meta = {
                            "family": f"HASP_STS{sts}",
                            "policy_id": 3,
                            "stage1_sts": sts,
                            "k_max": k_max,
                            "m_req": m_req,
                            "max_high_rounds": mhigh,
                            "max_pre_fails": mpre,
                        }
                        tasks.append((meta, ca, base))

    def worker(item: Tuple[Dict[str, Any], str, str]) -> Dict[str, Any]:
        meta, ca, cb = item
        a = run_prism(atk_m, atk_p, ca)
        b = run_prism(ben_m, ben_p, cb)
        e_legit = b["values"][1]
        e_oor = compute_oor_energy(
            meta["policy_id"], meta["stage1_sts"], meta["k_max"], meta["max_pre_fails"]
        )
        return {
            **meta,
            "p_atk_distant": a["values"][0],
            "p_avail": round(b["values"][0], 5),
            "e_legit_uj": round(e_legit, 2),
            "e_oor_uj": e_oor,
            "e_dos_distant_uj": round(a["values"][1], 2),
            "e_life_rho10_uj": round(0.10 * e_legit + 0.90 * e_oor, 2),
            "lat_legit_ms": round(b["values"][2] / 1000.0, 3),
        }

    rows = list(pool.map(worker, tasks))
    save_csv(RESULTS_DIR / "exp3_rq3_pareto_sweep.csv", rows)
    print(f"  -> Saved {len(rows)} rows to exp3_rq3_pareto_sweep.csv")
    return rows


def run_exp4_rq4(pool: ThreadPoolExecutor) -> List[Dict[str, Any]]:
    """RQ4: PRISM 4.10.1 Native IMDP/IDTMC with exact asymmetric 95% CP intervals."""
    print("[Exp 4 / RQ4] Running PRISM 4.10.1 native asymmetric IMDP/IDTMC sensitivity bounds...")
    imdp_m = MODELS_DIR / "uwb_paper_atk_imdp.pm"
    imdp_p = MODELS_DIR / "uwb_paper_imdp.pctl"
    idtmc_m = MODELS_DIR / "uwb_paper_benign_idtmc.pm"
    idtmc_p = MODELS_DIR / "uwb_paper_idtmc.pctl"

    configs = [
        ("Static_Fast_STS64",     0, 0, 128, 7, 2),
        ("Static_Strict_STS128",  1, 2, 128, 7, 2),
        ("Static_Strict_STS256",  1, 2, 256, 7, 2),
        ("Static_EA_STS128",      4, 2, 128, 7, 2),
        ("Static_EA_STS256",      4, 2, 256, 7, 2),
        ("Naive_Adaptive_STS256", 2, 2, 256, 7, 2),
        ("HASP_STS128",           3, 2, 128, 5, 2),
        ("HASP_STS256",           3, 2, 256, 5, 2),
    ]
    ci_scales = [1.0, 2.0, 3.0, 5.0]
    tasks = []

    for scale in ci_scales:
        for name, pid, rmode, sts, mhigh, mpre in configs:
            ca = (
                f"POLICY_ID={pid},RULE_MODE={rmode},STAGE1_STS={sts},"
                f"K_MAX=7,M_REQ=2,MAX_HIGH_ROUNDS={mhigh},MAX_PRE_FAILS={mpre},"
                f"P_CONSIST_OVRD=0.1875,P_INIT_NLOS=0.30,P_LN={SLOW_P_LN},P_NL={SLOW_P_NL},CI_SCALE={scale}"
            )
            cb = (
                f"POLICY_ID={pid},RULE_MODE={rmode},STAGE1_STS={sts},"
                f"K_MAX=7,M_REQ=2,MAX_HIGH_ROUNDS={mhigh},MAX_PRE_FAILS={mpre},"
                f"P_INIT_NLOS=0.30,P_LN={SLOW_P_LN},P_NL={SLOW_P_NL},CI_SCALE={scale}"
            )
            tasks.append(({"ci_scale": scale, "policy": name}, ca, cb))

    def worker(item: Tuple[Dict[str, Any], str, str]) -> Dict[str, Any]:
        meta, ca, cb = item
        a = run_prism(imdp_m, imdp_p, ca)
        b = run_prism(idtmc_m, idtmc_p, cb)
        return {
            **meta,
            "p_atk_maxmin": a["values"][0],
            "p_atk_maxmax": a["values"][1],
            "e_dos_maxmin_uj": round(a["values"][2], 2),
            "e_dos_maxmax_uj": round(a["values"][3], 2),
            "avail_min": round(b["values"][0], 5),
            "avail_max": round(b["values"][1], 5),
            "e_legit_min_uj": round(b["values"][2], 2),
            "e_legit_max_uj": round(b["values"][3], 2),
            "imdp_states": a["states"],
        }

    rows = list(pool.map(worker, tasks))
    save_csv(RESULTS_DIR / "exp4_rq4_imdp_robustness.csv", rows)
    print(f"  -> Saved {len(rows)} rows to exp4_rq4_imdp_robustness.csv")
    return rows


def main() -> None:
    global PRISM_BIN
    parser = argparse.ArgumentParser(description="Run v3 RQ1-RQ4 PRISM 4.10.1 verification suite.")
    parser.add_argument("--prism-bin", type=str, default=None, help="Path to prism or prism.bat binary")
    parser.add_argument("--only-exp2", action="store_true", help="Re-run only Exp 2")
    args = parser.parse_args()
    if args.prism_bin:
        PRISM_BIN = Path(args.prism_bin)
    if not PRISM_BIN.exists() and shutil.which(str(PRISM_BIN)) is None:
        raise FileNotFoundError(f"PRISM binary not found: {PRISM_BIN}. Pass --prism-bin /path/to/prism")

    t0 = time.time()
    with ThreadPoolExecutor(max_workers=4) as pool:
        if args.only_exp2:
            r2 = run_exp2_rq2(pool)
            r1, r3, r4 = [], [], []
        else:
            r1 = run_exp1_rq1(pool)
            r2 = run_exp2_rq2(pool)
            r3 = run_exp3_rq3(pool)
            r4 = run_exp4_rq4(pool)

    print(f"\n[DONE] All 4 v3 experiment suites finished in {time.time() - t0:.1f}s!")

    print("\n=== v3 Highlights: Exp 2 (NLoS=0.30, GE_Slow 0.03/0.05, K=7, M=2) ===")
    for row in r2:
        if row["p_init_nlos"] == 0.30:
            print(
                f"  {row['policy']:21s} | P_dist={row['p_atk_distant']:.2e} | P_near={row['p_atk_nearby']:.2e} | "
                f"Avail={row['p_avail']:.4f} | E_leg={row['e_legit_uj']:5.1f} | E_oor={row['e_oor_uj']:6.1f} | "
                f"E_life10={row['e_life_rho10_uj']:6.1f} | DoS_d={row['e_dos_distant_uj']:6.1f} | DoS_n={row['e_dos_nearby_uj']:6.1f}"
            )

    print("\n=== v3 Highlights: Exp 1 Targeted-Lag Sensitivity (K=7, NLoS=0.30) ===")
    for row in r1:
        if row["channel_model"] == "GE_Slow_LagSweep":
            print(f"  {row['policy']:21s} | p_consist={row['p_consist']:.4f} | P_atk={row['p_atk_max']:.2e}")

    print("\n=== v3 Highlights: Exp 4 IMDP Asymmetric CP (scale=1x & 5x) ===")
    for row in r4:
        if row["ci_scale"] in (1.0, 5.0) and row["policy"] in (
            "Static_Strict_STS128",
            "Static_EA_STS128",
            "Static_EA_STS256",
            "HASP_STS128",
            "HASP_STS256",
        ):
            print(
                f"  {row['ci_scale']:.0f}x | {row['policy']:20s} | "
                f"P_atk=[{row['p_atk_maxmin']:.2e}, {row['p_atk_maxmax']:.2e}] | "
                f"Avail=[{row['avail_min']:.4f}, {row['avail_max']:.4f}]"
            )


if __name__ == "__main__":
    main()
