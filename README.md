# Artifact: Cross-Layer Probabilistic Verification and Adaptive Defense for IEEE 802.15.4z UWB Secure Ranging

This repository provides the complete, reproducible Layer-1 calibration scripts, PRISM 4.10.1 formal models (MDP, DTMC, native IMDP, and native IDTMC), automated verification runners, and raw experimental outputs for the paper *Cross-Layer Probabilistic Verification and Adaptive Defense for IEEE 802.15.4z UWB Secure Ranging*.

## Requirements

- **Python 3.9+** (standard library only; zero third-party packages required)
- **PRISM 4.10.1** (or PRISM 4.8+ with native IMDP/IDTMC support)
- *(Optional)* **UPPAAL 5.0** (for inspecting `models/uwb_rx_guard_smc.xml`)

## Repository Structure

```text
.
├── models/
│   ├── uwb_paper_atk.pm            # Attack-environment PRISM MDP (fixed blind policy vs. adaptive adversary)
│   ├── uwb_paper_benign.pm         # Benign-environment PRISM DTMC (identical blind policy)
│   ├── uwb_paper_atk_imdp.pm       # PRISM 4.10.1 native Interval MDP (IMDP) for RQ4
│   ├── uwb_paper_benign_idtmc.pm   # PRISM 4.10.1 native Interval DTMC (IDTMC) for RQ4
│   ├── uwb_dstwr_v2_atk.pctl       # Attack MDP PCTL/reward queries (Pmax, Rmax energy/latency)
│   ├── uwb_dstwr_v2_benign.pctl    # Benign DTMC PCTL/reward queries (Availability, energy, latency)
│   ├── uwb_paper_imdp.pctl         # IMDP double-quantified queries (Pmaxmin, Pmaxmax, Rmaxmin, Rmaxmax)
│   ├── uwb_paper_idtmc.pctl        # IDTMC robust interval queries (Pmin, Pmax, Rmin, Rmax)
│   └── uwb_rx_guard_smc.xml        # Reference UPPAAL 5.0 continuous-time SMC model
├── scripts/
│   ├── phy_dw3000_calibration.py   # Layer-1 802.15.4z baseband STS/CIR calibrator + DW3000 energy integral
│   ├── run_layer1_timing_sim.py    # Layer-1 continuous-time RX guard-window & relay-timeout simulator
│   ├── run_all_experiments.py      # Automated parallel PRISM runner for RQ1-RQ4 (330 verified instances)
│   └── generate_secon_assets.py    # Generates SVG previews, pgfplots .tex figures, and booktabs LaTeX tables
└── results/
    ├── calibrated_params.json             # Layer-1 calibrated parameters & 95% Clopper-Pearson CIs (Table I)
    ├── exp0_layer1_guard_timing.csv       # Continuous-time RX guard & relay-timeout sweep (Sec. IV-B)
    ├── exp1_rq1_multirun_ablation.csv     # RQ1: Multi-round amplification, GE vs. i.i.d., rule ablation (Fig. 2)
    ├── exp2_rq2_nlos_energy_lifecycle.csv # RQ2: NLoS sweep, lifecycle energy & DoS comparison (Table II, Fig. 3)
    ├── exp3_rq3_pareto_sweep.csv          # RQ3: 210-point 3D Pareto frontier sweep (Fig. 4)
    └── exp4_rq4_imdp_robustness.csv       # RQ4: PRISM 4.10.1 IMDP/IDTMC uncertainty bounds (Fig. 5, Table III)
```

## Quick Reproduction

### 1. Layer-1 Calibration (~2 seconds)
```bash
python scripts/phy_dw3000_calibration.py
python scripts/run_layer1_timing_sim.py
```

### 2. Layer-2 Formal Verification in PRISM 4.10.1 (~2 minutes with 4 threads)
Ensure `prism` (Linux/macOS) or `prism.bat` (Windows) is on your `PATH`, or specify its path via `--prism-bin` or the `PRISM_BIN` environment variable:
```bash
# Linux / macOS
python scripts/run_all_experiments.py --prism-bin /path/to/prism-4.10.1/bin/prism

# Windows PowerShell
python scripts/run_all_experiments.py --prism-bin "C:\path\to\prism-4.10.1\bin\prism.bat"
```

### 3. Regenerate Paper Figures & LaTeX Tables (<1 second)
```bash
python scripts/generate_secon_assets.py
```

## License
Released under the MIT License for academic reproducibility.
