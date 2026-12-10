"""
Full Paper-Grade PRISM 4.10.1 Experiment Suite (RQ1 - RQ4) for IEEE SECON 2027.
Runs MDP/DTMC and native IMDP/IDTMC verification in parallel and exports 4 CSVs:
  1. results/exp1_rq1_multirun_ablation.csv
  2. results/exp2_rq2_nlos_energy_lifecycle.csv
  3. results/exp3_rq3_pareto_sweep.csv
  4. results/exp4_rq4_imdp_robustness.csv
"""

import argparse
import csv
import os
import re
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Tuple

PRISM_BIN = Path(os.environ.get("PRISM_BIN", shutil.which("prism") or shutil.which("prism.bat") or "prism"))
PROJECT_DIR = Path(__file__).resolve().parent.parent
MODELS_DIR = PROJECT_DIR / "models"
RESULTS_DIR = PROJECT_DIR / "results"

# Calibrated DW3000 fail-round energies (from calibrated_params.json) for exact Out-of-Range polling energy
E_PRE_FAIL = 140.40
E_FAST_FAIL = 274.32
E_S128_FAIL = 310.03
E_S256_FAIL = 381.46


def compute_oor_energy(policy_id: int, stage1_sts: int, k_max: int, max_pre_fails: int) -> float:
    """
    Exact Out-of-Range (owner absent) polling session energy (uJ):
    Every frame times out without a valid Prover response until budget/abort.
    """
    e_str_fail = E_S128_FAIL if stage1_sts == 128 else E_S256_FAIL
    if policy_id == 0:  # Static Fast: runs K_MAX fast fail rounds
        return round(k_max * E_FAST_FAIL, 2)
    elif policy_id == 1:  # Static Strict: runs K_MAX strict fail rounds
        return round(k_max * e_str_fail, 2)
    elif policy_id == 2:  # Naive Adaptive: 1 fast fail -> escalates to K_MAX-1 strict fails!
        return round(E_FAST_FAIL + max(0, k_max - 1) * e_str_fail, 2)
    else:  # HASP: aborts early in low-power Pre-screen after MAX_PRE_FAILS fails!
        return round(min(k_max, max_pre_fails) * E_PRE_FAIL, 2)


def run_prism(model_path: Path, prop_path: Path, consts: str) -> Dict[str, Any]:
    cmd = [str(PRISM_BIN), str(model_path), str(prop_path), "-const", consts]
    proc = subprocess.run(
        cmd,
        cwd=str(PRISM_BIN.parent) if PRISM_BIN.parent.exists() and str(PRISM_BIN.parent) != "." else None,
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
    """RQ1: Multi-round amplification, i.i.d. vs Gilbert-Elliott, and Rule Ablation."""
    print("[Exp 1 / RQ1] Running multi-round amplification, correlation & rule ablation...")
    atk_m = MODELS_DIR / "uwb_paper_atk.pm"
    atk_p = MODELS_DIR / "uwb_dstwr_v2_atk.pctl"
    ben_m = MODELS_DIR / "uwb_paper_benign.pm"
    ben_p = MODELS_DIR / "uwb_dstwr_v2_benign.pctl"

    # Stationary NLoS = 0.375 for both:
    #   GE:  P_LN=0.15, P_NL=0.25 -> pi_NLoS = 0.15/(0.15+0.25) = 0.375
    #   IID: P_LN=0.375, P_NL=0.625 -> exact memoryless channel with pi_NLoS = 0.375
    channels = [
        ("Gilbert_Elliott", 0.375, 0.15, 0.25),
        ("IID_Memoryless", 0.375, 0.375, 0.625),
    ]
    rules = [(0, "M_of_K"), (1, "Consec_M"), (2, "Consec_M_Consist")]
    policies = [(0, "Static_Fast_STS64", 128), (1, "Static_Strict_STS128", 128)]
    k_vals = [2, 4, 6, 8, 10]

    tasks = []
    for ch_name, p0, pln, pnl in channels:
        for pid, pname, sts in policies:
            for rmode, rname in rules:
                for k in k_vals:
                    consts = (
                        f"POLICY_ID={pid},RULE_MODE={rmode},STAGE1_STS={sts},"
                        f"K_MAX={k},M_REQ=2,MAX_HIGH_ROUNDS={k},MAX_PRE_FAILS=2,"
                        f"P_INIT_NLOS={p0},P_LN={pln},P_NL={pnl}"
                    )
                    meta = {
                        "channel_model": ch_name,
                        "policy": pname,
                        "rule_mode": rname,
                        "k_max": k,
                        "m_req": 2,
                    }
                    tasks.append((meta, consts))

    def worker(item: Tuple[Dict[str, Any], str]) -> Dict[str, Any]:
        meta, consts = item
        a = run_prism(atk_m, atk_p, consts)
        b = run_prism(ben_m, ben_p, consts)
        return {
            **meta,
            "p_atk_max": a["values"][0],
            "p_avail": b["values"][0],
            "e_legit_uj": b["values"][1],
            "e_dos_max_uj": a["values"][1],
            "lat_legit_ms": b["values"][2] / 1000.0,
            "states": a["states"],
        }

    rows = list(pool.map(worker, tasks))
    save_csv(RESULTS_DIR / "exp1_rq1_multirun_ablation.csv", rows)
    print(f"  -> Saved {len(rows)} rows to exp1_rq1_multirun_ablation.csv")
    return rows


def run_exp2_rq2(pool: ThreadPoolExecutor) -> List[Dict[str, Any]]:
    """RQ2: NLoS sweep, DW3000 Energy Collapse, DoS Energy, and PKES Lifecycle Energy."""
    print("[Exp 2 / RQ2] Running NLoS sweep, DoS & PKES lifecycle energy analysis...")
    atk_m = MODELS_DIR / "uwb_paper_atk.pm"
    atk_p = MODELS_DIR / "uwb_dstwr_v2_atk.pctl"
    ben_m = MODELS_DIR / "uwb_paper_benign.pm"
    ben_p = MODELS_DIR / "uwb_dstwr_v2_benign.pctl"

    # 6 clean strategies compared at K_MAX=7, M_REQ=2 (HASP: MAX_HIGH=5, MAX_PRE_FAILS=2)
    configs = [
        ("Static_Fast_STS64", 0, 0, 128, 7, 2),
        ("Static_Strict_STS128", 1, 2, 128, 7, 2),
        ("Static_Strict_STS256", 1, 2, 256, 7, 2),
        ("Naive_Adaptive_STS256", 2, 2, 256, 7, 2),
        ("HASP_STS128", 3, 2, 128, 5, 2),
        ("HASP_STS256", 3, 2, 256, 5, 2),
    ]
    nlos_vals = [0.0, 0.15, 0.30, 0.50, 0.70, 0.90]

    tasks = []
    for p0 in nlos_vals:
        for name, pid, rmode, sts, mhigh, mpre in configs:
            consts = (
                f"POLICY_ID={pid},RULE_MODE={rmode},STAGE1_STS={sts},"
                f"K_MAX=7,M_REQ=2,MAX_HIGH_ROUNDS={mhigh},MAX_PRE_FAILS={mpre},"
                f"P_INIT_NLOS={p0},P_LN=0.15,P_NL=0.25"
            )
            meta = {
                "p_init_nlos": p0,
                "policy": name,
                "policy_id": pid,
                "stage1_sts": sts,
                "max_high_rounds": mhigh,
                "max_pre_fails": mpre,
            }
            tasks.append((meta, consts))

    def worker(item: Tuple[Dict[str, Any], str]) -> Dict[str, Any]:
        meta, consts = item
        a = run_prism(atk_m, atk_p, consts)
        b = run_prism(ben_m, ben_p, consts)
        e_legit = b["values"][1]
        e_oor = compute_oor_energy(meta["policy_id"], meta["stage1_sts"], 7, meta["max_pre_fails"])
        return {
            **meta,
            "p_atk_max": a["values"][0],
            "p_avail": b["values"][0],
            "e_legit_uj": round(e_legit, 2),
            "e_oor_uj": e_oor,
            "e_dos_max_uj": round(a["values"][1], 2),
            # PKES Lifecycle Energy = rho * E_legit + (1 - rho) * E_oor
            "e_life_rho05_uj": round(0.05 * e_legit + 0.95 * e_oor, 2),
            "e_life_rho10_uj": round(0.10 * e_legit + 0.90 * e_oor, 2),
            "e_life_rho25_uj": round(0.25 * e_legit + 0.75 * e_oor, 2),
            "lat_legit_ms": round(b["values"][2] / 1000.0, 3),
            "states": a["states"],
        }

    rows = list(pool.map(worker, tasks))
    save_csv(RESULTS_DIR / "exp2_rq2_nlos_energy_lifecycle.csv", rows)
    print(f"  -> Saved {len(rows)} rows to exp2_rq2_nlos_energy_lifecycle.csv")
    return rows


def run_exp3_rq3(pool: ThreadPoolExecutor) -> List[Dict[str, Any]]:
    """RQ3: Full 3D Security-Availability-Energy Pareto Sweep across design space."""
    print("[Exp 3 / RQ3] Running 3D Pareto design-space sweep...")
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
        (2, "Naive_Adaptive_STS128", 2, 128),
        (2, "Naive_Adaptive_STS256", 2, 256),
    ]:
        for m_req in [1, 2, 3]:
            for k_max in [3, 4, 5, 6, 7, 8]:
                if k_max < m_req:
                    continue
                consts = (
                    f"POLICY_ID={pid},RULE_MODE={rmode},STAGE1_STS={sts},"
                    f"K_MAX={k_max},M_REQ={m_req},MAX_HIGH_ROUNDS={k_max},MAX_PRE_FAILS=2,"
                    f"P_INIT_NLOS=0.30,P_LN=0.15,P_NL=0.25"
                )
                meta = {
                    "family": pname,
                    "policy_id": pid,
                    "stage1_sts": sts,
                    "k_max": k_max,
                    "m_req": m_req,
                    "max_high_rounds": k_max,
                    "max_pre_fails": 2,
                }
                tasks.append((meta, consts))

    # HASP sweep across STS in {128, 256}, M in {1, 2, 3}, K in {4..8}, MAX_HIGH in {2..6}, MAX_PRE in {1, 2}
    for sts in [128, 256]:
        for m_req in [1, 2, 3]:
            for k_max in [4, 6, 8]:
                for mhigh in [2, 3, 4, 5, 6]:
                    if mhigh < m_req or mhigh > k_max - 1:
                        continue
                    for mpre in [1, 2]:
                        consts = (
                            f"POLICY_ID=3,RULE_MODE=2,STAGE1_STS={sts},"
                            f"K_MAX={k_max},M_REQ={m_req},MAX_HIGH_ROUNDS={mhigh},MAX_PRE_FAILS={mpre},"
                            f"P_INIT_NLOS=0.30,P_LN=0.15,P_NL=0.25"
                        )
                        meta = {
                            "family": f"HASP_STS{sts}",
                            "policy_id": 3,
                            "stage1_sts": sts,
                            "k_max": k_max,
                            "m_req": m_req,
                            "max_high_rounds": mhigh,
                            "max_pre_fails": mpre,
                        }
                        tasks.append((meta, consts))

    def worker(item: Tuple[Dict[str, Any], str]) -> Dict[str, Any]:
        meta, consts = item
        a = run_prism(atk_m, atk_p, consts)
        b = run_prism(ben_m, ben_p, consts)
        e_legit = b["values"][1]
        e_oor = compute_oor_energy(
            meta["policy_id"], meta["stage1_sts"], meta["k_max"], meta["max_pre_fails"]
        )
        return {
            **meta,
            "p_atk_max": a["values"][0],
            "p_avail": b["values"][0],
            "e_legit_uj": round(e_legit, 2),
            "e_oor_uj": e_oor,
            "e_dos_max_uj": round(a["values"][1], 2),
            "e_life_rho10_uj": round(0.10 * e_legit + 0.90 * e_oor, 2),
            "lat_legit_ms": round(b["values"][2] / 1000.0, 3),
        }

    rows = list(pool.map(worker, tasks))
    save_csv(RESULTS_DIR / "exp3_rq3_pareto_sweep.csv", rows)
    print(f"  -> Saved {len(rows)} rows to exp3_rq3_pareto_sweep.csv")
    return rows


def run_exp4_rq4(pool: ThreadPoolExecutor) -> List[Dict[str, Any]]:
    """RQ4: PRISM 4.10.1 Native IMDP & IDTMC Confidence-Interval Propagation."""
    print("[Exp 4 / RQ4] Running PRISM 4.10.1 native IMDP/IDTMC robustness bounds...")
    imdp_m = MODELS_DIR / "uwb_paper_atk_imdp.pm"
    imdp_p = MODELS_DIR / "uwb_paper_imdp.pctl"
    idtmc_m = MODELS_DIR / "uwb_paper_benign_idtmc.pm"
    idtmc_p = MODELS_DIR / "uwb_paper_idtmc.pctl"

    configs = [
        ("Static_Fast_STS64", 0, 0, 128, 7, 2),
        ("Static_Strict_STS128", 1, 2, 128, 7, 2),
        ("Static_Strict_STS256", 1, 2, 256, 7, 2),
        ("Naive_Adaptive_STS256", 2, 2, 256, 7, 2),
        ("HASP_STS128", 3, 2, 128, 5, 2),
        ("HASP_STS256", 3, 2, 256, 5, 2),
    ]
    ci_scales = [1.0, 2.0, 3.0, 5.0]

    tasks = []
    for scale in ci_scales:
        for name, pid, rmode, sts, mhigh, mpre in configs:
            consts = (
                f"POLICY_ID={pid},RULE_MODE={rmode},STAGE1_STS={sts},"
                f"K_MAX=7,M_REQ=2,MAX_HIGH_ROUNDS={mhigh},MAX_PRE_FAILS={mpre},"
                f"P_INIT_NLOS=0.30,P_LN=0.15,P_NL=0.25,CI_SCALE={scale}"
            )
            meta = {"ci_scale": scale, "policy": name}
            tasks.append((meta, consts))

    def worker(item: Tuple[Dict[str, Any], str]) -> Dict[str, Any]:
        meta, consts = item
        a = run_prism(imdp_m, imdp_p, consts)
        b = run_prism(idtmc_m, idtmc_p, consts)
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
    t0 = time.time()
    global PRISM_BIN
    parser = argparse.ArgumentParser(description="Run RQ1-RQ4 PRISM 4.10.1 verification suite.")
    parser.add_argument("--prism-bin", type=str, default=None, help="Path to prism or prism.bat binary")
    parser.add_argument("--only-exp4", action="store_true", help="Run only Exp 4 (IMDP/IDTMC)")
    args = parser.parse_args()
    if args.prism_bin:
        PRISM_BIN = Path(args.prism_bin)
    if not PRISM_BIN.exists() and shutil.which(str(PRISM_BIN)) is None:
        raise FileNotFoundError(f"PRISM binary not found: {PRISM_BIN}. Pass --prism-bin /path/to/prism")
    only_exp4 = args.only_exp4
    with ThreadPoolExecutor(max_workers=4) as pool:
        if not only_exp4:
            r1 = run_exp1_rq1(pool)
            r2 = run_exp2_rq2(pool)
            r3 = run_exp3_rq3(pool)
        else:
            with (RESULTS_DIR / "exp2_rq2_nlos_energy_lifecycle.csv").open("r", encoding="utf-8") as f:
                r2 = [
                    {
                        k: (float(v) if k not in ("policy",) else v)
                        for k, v in row.items()
                    }
                    for row in csv.DictReader(f)
                ]
        r4 = run_exp4_rq4(pool)

    elapsed = time.time() - t0
    print(f"\n[DONE] All 4 experiment suites completed in {elapsed:.1f}s!")

    print("\n=== Quick Highlights: Exp 2 (NLoS=0.30, K=7, M=2) ===")
    for row in r2:
        if row["p_init_nlos"] == 0.30:
            print(
                f"  {row['policy']:22s} | P_atk={row['p_atk_max']:.2e} | Avail={row['p_avail']:.4f} | "
                f"E_legit={row['e_legit_uj']:6.1f} | E_life(10%)={row['e_life_rho10_uj']:6.1f} | "
                f"E_DoS={row['e_dos_max_uj']:6.1f} uJ"
            )

    print("\n=== Quick Highlights: Exp 4 (IMDP 95% CI, CI_SCALE=1.0 & 5.0) ===")
    for row in r4:
        if row["ci_scale"] in (1.0, 5.0) and row["policy"] in (
            "Static_Fast_STS64",
            "Static_Strict_STS256",
            "HASP_STS128",
            "HASP_STS256",
        ):
            print(
                f"  scale={row['ci_scale']:.0f}x | {row['policy']:22s} | "
                f"P_atk=[{row['p_atk_maxmin']:.2e}, {row['p_atk_maxmax']:.2e}] | "
                f"Avail=[{row['avail_min']:.4f}, {row['avail_max']:.4f}] | "
                f"E_DoS=[{row['e_dos_maxmin_uj']:.1f}, {row['e_dos_maxmax_uj']:.1f}]"
            )


if __name__ == "__main__":
    main()
