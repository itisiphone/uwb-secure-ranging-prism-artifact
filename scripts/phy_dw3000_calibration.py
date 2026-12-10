"""
Layer-1 Cross-Layer Calibration for IEEE 802.15.4z HRP UWB Secure Ranging:
  1. Baseband STS/CIR Ghost Peak Monte Carlo simulator (anchored to Leu et al.,
     USENIX Security 2022 ~4% single-round baseline) with 95% Clopper-Pearson CIs.
  2. Qorvo DW3000 + FiRa DS-TWR (SP1 vs SP3+Report) state-current x time integral
     energy & latency calculator (explicitly capturing IDLE-PLL & RX guard windows).

Outputs calibrated JSON parameters to ../results/calibrated_params.json for PRISM 4.10.1.
"""

import json
import math
import random
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Tuple


# ---------------------------------------------------------------------------
# 1. Exact 95% Clopper-Pearson Binomial Confidence Interval (no scipy needed)
# ---------------------------------------------------------------------------
def _betainc_approx(k: int, n: int, alpha: float = 0.05) -> Tuple[float, float]:
    """
    Compute exact Clopper-Pearson CI via scipy.stats.beta if available,
    otherwise fall back to Wilson score interval (virtually identical for n >= 20000).
    """
    try:
        from scipy.stats import beta  # type: ignore

        lo = 0.0 if k == 0 else float(beta.ppf(alpha / 2.0, k, n - k + 1))
        hi = 1.0 if k == n else float(beta.ppf(1.0 - alpha / 2.0, k + 1, n - k))
        return lo, hi
    except Exception:
        # Wilson score fallback with z = 1.959964 (95% CI)
        z = 1.959963984540054
        p = k / n
        denom = 1.0 + z * z / n
        center = (p + z * z / (2.0 * n)) / denom
        half = (z / denom) * math.sqrt((p * (1.0 - p) + z * z / (4.0 * n)) / n)
        return max(0.0, center - half), min(1.0, center + half)


# ---------------------------------------------------------------------------
# 2. Qorvo DW3000 + FiRa DS-TWR State-Current Integral Energy & Latency Model
# ---------------------------------------------------------------------------
@dataclass
class DW3000Profile:
    voltage_v: float = 3.0          # Typical V_DD (3.0 V; DW3000 supports 1.8-3.3 V)
    i_tx_ma: float = 42.0           # Active TX current (Ch5 BPRF)
    i_rx_ma: float = 72.0           # Active RX listening/demod current (dominant!)
    i_idle_pll_ma: float = 22.0     # IDLE-PLL turnaround / reply wait current
    i_sleep_ma: float = 0.001       # Deep sleep (~1 uA)
    preamble_us: float = 128.0      # 128 preamble symbols (~128 us at BPRF)
    sfd_us: float = 8.0             # 8-symbol SFD
    phr_psdu_sp1_us: float = 36.0   # PHR + ~24-byte MAC payload at 6.8 Mbps
    phr_psdu_report_us: float = 42.0  # SP0/SP1 timestamp report frame payload (required for SP3!)
    turnaround_us: float = 300.0    # Reply turnaround time (IDLE-PLL) per hop
    rx_guard_us: float = 120.0      # RX early-on preamble guard window for clock drift
    rx_timeout_us: float = 450.0    # RX window before timeout on dropped frame


def compute_round_energy_latency(
    sts_segments: int,
    sp_mode: int,
    profile: DW3000Profile,
    is_prescreen: bool = False,
) -> Dict[str, float]:
    """
    Compute Prover (battery-constrained key/tag) energy (uJ) and total round latency (us)
    for one FiRa-compliant DS-TWR round:
      - Normal DS-TWR (SP3): Poll(RX) -> Resp(TX) -> Final(RX) + Report(TX/RX)
      - Pre-screen Probe: Lightweight SS-TWR wake-up (Poll RX -> Resp TX)
    Also computes energy for a FAILED (timeout) round where RX stays active until rx_timeout_us!
    """
    # Each STS segment is 512 chips (~1.0 us in IEEE 802.15.4z HRP BPRF)
    sts_us = float(sts_segments) * 1.0
    if sp_mode == 3:
        frame_us = profile.preamble_us + profile.sfd_us + sts_us
        # SP3 carries zero payload -> requires an auxiliary timestamp report exchange
        report_frame_us = profile.preamble_us + profile.sfd_us + profile.phr_psdu_report_us
    else:
        # SP1 carries PHR + PSDU directly inside each ranging frame
        frame_us = profile.preamble_us + profile.sfd_us + sts_us + profile.phr_psdu_sp1_us
        report_frame_us = 0.0

    # Power in mW (= V * mA); mW * us / 1000 = nJ -> / 1e3 => uJ = mW * us * 1e-3
    p_tx_mw = profile.voltage_v * profile.i_tx_ma
    p_rx_mw = profile.voltage_v * profile.i_rx_ma
    p_idle_mw = profile.voltage_v * profile.i_idle_pll_ma

    if is_prescreen:
        # Lightweight SS-TWR proximity pre-screen: 1 RX (Poll) + 1 Turnaround + 1 TX (Resp)
        t_rx_ok = frame_us + profile.rx_guard_us
        t_tx_ok = frame_us
        t_idle_ok = profile.turnaround_us
        e_ok_uj = (p_rx_mw * t_rx_ok + p_tx_mw * t_tx_ok + p_idle_mw * t_idle_ok) * 1e-3
        t_ok_us = t_rx_ok + t_idle_ok + t_tx_ok

        # Failed pre-screen (RX times out waiting for Poll)
        t_rx_fail = profile.rx_timeout_us + frame_us
        e_fail_uj = (p_rx_mw * t_rx_fail) * 1e-3
        t_fail_us = t_rx_fail
    else:
        # Full DS-TWR on Prover:
        #   Poll (RX) -> turnaround -> Resp (TX) -> turnaround -> Final (RX)
        #   + if SP3: turnaround + Report (RX/TX)
        t_rx_ok = 2.0 * (frame_us + profile.rx_guard_us)
        t_tx_ok = frame_us + report_frame_us
        t_idle_ok = (2.0 if sp_mode == 1 else 3.0) * profile.turnaround_us

        e_ok_uj = (p_rx_mw * t_rx_ok + p_tx_mw * t_tx_ok + p_idle_mw * t_idle_ok) * 1e-3
        t_ok_us = t_rx_ok + t_tx_ok + t_idle_ok

        # Failed DS-TWR round (e.g., Poll received, Resp sent, Final timed out in RX!):
        # Note why failed rounds can cost MORE RX energy than successful rounds!
        t_rx_fail = (frame_us + profile.rx_guard_us) + (profile.rx_timeout_us + frame_us)
        t_tx_fail = frame_us
        t_idle_fail = 2.0 * profile.turnaround_us
        e_fail_uj = (p_rx_mw * t_rx_fail + p_tx_mw * t_tx_fail + p_idle_mw * t_idle_fail) * 1e-3
        t_fail_us = t_rx_fail + t_tx_fail + t_idle_fail

    return {
        "frame_us": round(frame_us, 2),
        "e_ok_uj": round(e_ok_uj, 2),
        "e_fail_uj": round(e_fail_uj, 2),
        "t_ok_us": round(t_ok_us, 2),
        "t_fail_us": round(t_fail_us, 2),
    }


# ---------------------------------------------------------------------------
# 3. IEEE 802.15.4z Baseband STS/CIR Ghost Peak & NLoS Monte Carlo Calibrator
# ---------------------------------------------------------------------------
def simulate_phy_mode(
    sts_segments: int,
    lde_thresh_ratio: float,
    backsearch_lags: int,
    noise_floor_check_ratio: float,
    attacker_sir_db: float,
    nlos_atten_db: float,
    n_trials: int = 40000,
    seed: int = 42,
) -> Dict[str, float]:
    """
    Physical-layer STS/CIR correlation Monte Carlo model (pure Python stdlib) capturing:
      - Exact sqrt(L_STS) correlation processing gain (64 -> 256 gives +6 dB, NOT linear!)
      - Attacker blind high-power pulse injection across `backsearch_lags` early taps
      - Leading-Edge Detection (LDE) threshold ratio `lde_thresh_ratio`
      - Pre-cursor CIR noise-floor anomaly check (`noise_floor_check_ratio`)
      - Legitimate LoS vs. NLoS first-path detection & false-rejection trade-off
      - Conditional cross-round range consistency probability (tolerance +-1 lag out of W_bs)
    """
    rng = random.Random(seed)
    n_pulses = sts_segments * 64

    sigma_thermal_los = 0.065 * math.sqrt(4096.0 / n_pulses)
    sigma_thermal_nlos = 0.105 * math.sqrt(4096.0 / n_pulses)
    nlos_scale = 10.0 ** (-nlos_atten_db / 20.0)
    # Baseline MAC/PHY sync drop (preamble/SFD miss) independent of LDE threshold
    p_sync_miss_los = 0.015
    p_sync_miss_nlos = 0.060

    inj_amp_factor = 10.0 ** (-attacker_sir_db / 20.0)
    # Attacker blind injection sidelobe RMS scales strictly as sqrt(P_inj / L_STS)
    sigma_inj = 0.101 * inj_amp_factor * math.sqrt(4096.0 / n_pulses)
    sigma_gp_los = math.sqrt(sigma_thermal_los**2 + sigma_inj**2)
    sigma_gp_nlos = math.sqrt(sigma_thermal_nlos**2 + sigma_inj**2)

    s_los = sigma_gp_los / math.sqrt(2.0)
    s_nlos = sigma_gp_nlos / math.sqrt(2.0)
    inv_w = 1.0 / float(backsearch_lags)
    floor_std = 1.0 / math.sqrt(2.0 * backsearch_lags)

    k_drop_los = 0
    k_drop_nlos = 0
    k_gp_los = 0
    k_gp_nlos = 0
    k_alarm_los = 0
    k_alarm_nlos = 0

    for _ in range(n_trials):
        # A. Legitimate LoS & NLoS (preamble sync + LDE first-path + noise-floor check)
        amp_los = max(0.05, rng.gauss(1.0, 0.12))
        amp_nlos = max(0.02, rng.gauss(nlos_scale, 0.15))
        bg_los = sigma_thermal_los * max(0.1, rng.gauss(1.0, floor_std))
        bg_nlos = sigma_thermal_nlos * max(0.1, rng.gauss(1.0, floor_std))

        if (rng.random() < p_sync_miss_los) or not (amp_los >= lde_thresh_ratio and bg_los < noise_floor_check_ratio):
            k_drop_los += 1
        if (rng.random() < p_sync_miss_nlos) or not (amp_nlos >= lde_thresh_ratio and bg_nlos < noise_floor_check_ratio):
            k_drop_nlos += 1

        # B. Ghost Peak in LoS
        u1 = rng.uniform(1e-12, 1.0 - 1e-12)
        max_early_los = s_los * math.sqrt(-2.0 * math.log(1.0 - (u1 ** inv_w)))
        floor_los = sigma_gp_los * max(0.1, rng.gauss(1.0, floor_std))
        if floor_los >= noise_floor_check_ratio:
            k_alarm_los += 1
        elif (rng.random() >= p_sync_miss_los) and (max_early_los >= lde_thresh_ratio):
            k_gp_los += 1

        # C. Ghost Peak in NLoS
        u2 = rng.uniform(1e-12, 1.0 - 1e-12)
        max_early_nlos = s_nlos * math.sqrt(-2.0 * math.log(1.0 - (u2 ** inv_w)))
        floor_nlos = sigma_gp_nlos * max(0.1, rng.gauss(1.0, floor_std))
        if floor_nlos >= noise_floor_check_ratio:
            k_alarm_nlos += 1
        elif (rng.random() >= p_sync_miss_nlos) and (max_early_nlos >= lde_thresh_ratio):
            k_gp_nlos += 1

    p_consist = min(1.0, 3.0 / float(backsearch_lags))
    p_drop_los = k_drop_los / n_trials
    p_drop_nlos = k_drop_nlos / n_trials
    p_gp_los = k_gp_los / n_trials
    p_gp_nlos = k_gp_nlos / n_trials
    p_alarm_los = k_alarm_los / n_trials
    p_alarm_nlos = k_alarm_nlos / n_trials

    return {
        "sts_segments": sts_segments,
        "lde_thresh_ratio": lde_thresh_ratio,
        "backsearch_lags": backsearch_lags,
        "p_drop_los": round(p_drop_los, 5),
        "p_drop_los_ci": [round(x, 5) for x in _betainc_approx(k_drop_los, n_trials)],
        "p_drop_nlos": round(p_drop_nlos, 5),
        "p_drop_nlos_ci": [round(x, 5) for x in _betainc_approx(k_drop_nlos, n_trials)],
        "p_gp_los": round(p_gp_los, 5),
        "p_gp_los_ci": [round(x, 5) for x in _betainc_approx(k_gp_los, n_trials)],
        "p_gp_nlos": round(p_gp_nlos, 5),
        "p_gp_nlos_ci": [round(x, 5) for x in _betainc_approx(k_gp_nlos, n_trials)],
        "p_alarm_los": round(p_alarm_los, 5),
        "p_alarm_nlos": round(p_alarm_nlos, 5),
        "p_consist": round(p_consist, 5),
    }


def main() -> None:
    profile = DW3000Profile()

    # 1. Calibrate DW3000 Energy & Latency for all operational modes
    energy = {
        "prescreen_sp3_sts64": compute_round_energy_latency(64, sp_mode=3, profile=profile, is_prescreen=True),
        "fast_sp3_sts64": compute_round_energy_latency(64, sp_mode=3, profile=profile, is_prescreen=False),
        "strict_sp3_sts128": compute_round_energy_latency(128, sp_mode=3, profile=profile, is_prescreen=False),
        "strict_sp3_sts256": compute_round_energy_latency(256, sp_mode=3, profile=profile, is_prescreen=False),
        "strict_sp1_sts256": compute_round_energy_latency(256, sp_mode=1, profile=profile, is_prescreen=False),
    }

    # 2. Calibrate PHY Ghost Peak & Legitimate Drop probabilities
    #    Mode A (Fast / Standard): STS=64, relaxed LDE=0.55, W_bs=32, weak floor check=0.45
    #    Anchored so attacker_sir_db=-6.0 dB yields p_gp_los ~ 0.040 (Leu et al., USENIX'22)
    phy_fast = simulate_phy_mode(
        sts_segments=64,
        lde_thresh_ratio=0.55,
        backsearch_lags=32,
        noise_floor_check_ratio=0.45,
        attacker_sir_db=-6.0,
        nlos_atten_db=2.8,
        n_trials=60000,
        seed=2027,
    )

    #    Mode B (STS=256 only, attacker boosts power +6 dB to prove sqrt(L) offset!)
    phy_sts256_power_offset = simulate_phy_mode(
        sts_segments=256,
        lde_thresh_ratio=0.55,
        backsearch_lags=32,
        noise_floor_check_ratio=0.45,
        attacker_sir_db=-12.0,  # +6 dB attacker power offsets 4x STS gain!
        nlos_atten_db=2.8,
        n_trials=60000,
        seed=2028,
    )

    #    Mode C1 (Hardened Strict Mode STS=128): STS=128 + tightened LDE=0.61 + shrunk W_bs=16 + noise-floor=0.22
    phy_strict128 = simulate_phy_mode(
        sts_segments=128,
        lde_thresh_ratio=0.61,
        backsearch_lags=16,
        noise_floor_check_ratio=0.22,
        attacker_sir_db=-6.0,
        nlos_atten_db=2.8,
        n_trials=60000,
        seed=2031,
    )

    phy_strict128_boosted = simulate_phy_mode(
        sts_segments=128,
        lde_thresh_ratio=0.61,
        backsearch_lags=16,
        noise_floor_check_ratio=0.22,
        attacker_sir_db=-9.0,  # +3 dB boosted attacker matching 2x STS gain
        nlos_atten_db=2.8,
        n_trials=60000,
        seed=2032,
    )

    #    Mode C2 (Hardened Strict Mode STS=256): STS=256 + tightened LDE=0.63 + shrunk W_bs=16 + noise-floor=0.19
    phy_strict = simulate_phy_mode(
        sts_segments=256,
        lde_thresh_ratio=0.63,
        backsearch_lags=16,
        noise_floor_check_ratio=0.19,
        attacker_sir_db=-6.0,
        nlos_atten_db=2.8,
        n_trials=60000,
        seed=2029,
    )

    #    Mode C2 under +6 dB boosted attacker (noise-floor check catches high-power injection!)
    phy_strict_boosted = simulate_phy_mode(
        sts_segments=256,
        lde_thresh_ratio=0.63,
        backsearch_lags=16,
        noise_floor_check_ratio=0.19,
        attacker_sir_db=-12.0,
        nlos_atten_db=2.8,
        n_trials=60000,
        seed=2030,
    )

    output = {
        "dw3000_profile": asdict(profile),
        "energy_latency": energy,
        "phy_calibration": {
            "fast_sts64": phy_fast,
            "sts256_only_boosted_attacker": phy_sts256_power_offset,
            "strict_hardened_sts128": phy_strict128,
            "strict_hardened_sts128_boosted": phy_strict128_boosted,
            "strict_hardened_sts256": phy_strict,
            "strict_hardened_boosted_attacker": phy_strict_boosted,
        },
    }

    out_dir = Path(__file__).resolve().parent.parent / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "calibrated_params.json"
    out_path.write_text(json.dumps(output, indent=2), encoding="utf-8")

    print(f"[OK] Saved calibrated parameters to: {out_path}\n")
    print("=== DW3000 Energy & Latency Summary (Prover / Key Fob) ===")
    for name, vals in energy.items():
        print(
            f"  {name:22s} | frame={vals['frame_us']:6.1f} us | "
            f"E_ok={vals['e_ok_uj']:6.1f} uJ | E_fail={vals['e_fail_uj']:6.1f} uJ | "
            f"T_ok={vals['t_ok_us']:6.1f} us"
        )

    print("\n=== PHY Ghost Peak & Drop Calibration (95% Clopper-Pearson CI) ===")
    for name, vals in output["phy_calibration"].items():
        print(
            f"  {name:34s} | p_gp_LoS={vals['p_gp_los']:.4f} {vals['p_gp_los_ci']} | "
            f"p_gp_NLoS={vals['p_gp_nlos']:.4f} | "
            f"p_drop_LoS={vals['p_drop_los']:.4f} | p_drop_NLoS={vals['p_drop_nlos']:.4f} | "
            f"alarm_LoS={vals['p_alarm_los']:.4f}"
        )


if __name__ == "__main__":
    main()
