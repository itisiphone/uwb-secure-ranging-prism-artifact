"""
v3 IEEE SECON 2027 Publication Figure & LaTeX Table Generator (Pure Python Stdlib)
Reads v3 results/*.csv and results/calibrated_params.json and generates:
  1. paper/figures/*.tex  (Native IEEE LaTeX pgfplots vector figures)
  2. paper/figures/*.svg  (Instant XML-valid browser vector previews)
  3. paper/tables/*.tex   (Clean IEEE booktabs tables reflecting fair v3 baselines)
"""

import csv
import html
import json
import math
from pathlib import Path
from typing import Any, Dict, List, Tuple

PROJECT_DIR = Path(__file__).resolve().parent.parent
RESULTS_DIR = PROJECT_DIR / "results"
FIG_DIR = PROJECT_DIR / "paper" / "figures"
TAB_DIR = PROJECT_DIR / "paper" / "tables"


def load_csv(name: str) -> List[Dict[str, str]]:
    with (RESULTS_DIR / name).open("r", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def fmt_sci_tex(val: float) -> str:
    if val <= 0.0:
        return "$0$"
    exp = int(math.floor(math.log10(val)))
    mant = val / (10 ** exp)
    return f"${mant:.2f}\\times 10^{{{exp}}}$"


def write_svg_line_chart(
    out_path: Path,
    title: str,
    xlabel: str,
    ylabel: str,
    series: List[Dict[str, Any]],
    y_log: bool = False,
    y_min_force: float = None,
    y_max_force: float = None,
    hline: Tuple[float, str] = None,
) -> None:
    W, H = 680, 420
    ml, mr, mt, mb = 85, 30, 45, 65
    pw, ph = W - ml - mr, H - mt - mb

    all_x = [pt[0] for s in series for pt in s["pts"]]
    all_y = [pt[1] for s in series for pt in s["pts"] if (not y_log or pt[1] > 0)]
    xmin, xmax = min(all_x), max(all_x)
    if xmin == xmax:
        xmax = xmin + 1.0

    if y_log:
        ymin = math.log10(y_min_force) if y_min_force else math.floor(math.log10(min(all_y)))
        ymax = math.log10(y_max_force) if y_max_force else math.ceil(math.log10(max(all_y)))
    else:
        ymin = y_min_force if y_min_force is not None else min(all_y) * 0.95
        ymax = y_max_force if y_max_force is not None else max(all_y) * 1.08

    def sx(x: float) -> float:
        return ml + (x - xmin) / (xmax - xmin) * pw

    def sy(y: float) -> float:
        val = math.log10(max(y, 1e-12)) if y_log else y
        val = max(ymin, min(ymax, val))
        return mt + ph - (val - ymin) / (ymax - ymin) * ph

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        '<style>text{font-family:Arial,Helvetica,sans-serif;fill:#222;} .title{font-size:14px;font-weight:bold;} .ax{font-size:12px;font-weight:bold;} .tk{font-size:11px;} .lg{font-size:11px;}</style>',
        f'<text x="{W/2}" y="24" text-anchor="middle" class="title">{html.escape(title)}</text>',
    ]

    n_yt = int(ymax - ymin) if y_log else 5
    n_yt = max(2, min(8, n_yt))
    for i in range(n_yt + 1):
        yv = ymin + (ymax - ymin) * i / n_yt
        yp = mt + ph - ph * i / n_yt
        lines.append(f'<line x1="{ml}" y1="{yp:.1f}" x2="{ml+pw}" y2="{yp:.1f}" stroke="#e5e7eb" stroke-dasharray="3,3"/>')
        lbl = f"10^{int(round(yv))}" if y_log else (f"{yv:.2f}" if ymax <= 1.2 else f"{yv:.0f}")
        lines.append(f'<text x="{ml-8}" y="{yp+4:.1f}" text-anchor="end" class="tk">{lbl}</text>')

    uniq_x = sorted(set(all_x))
    x_ticks = uniq_x if len(uniq_x) <= 7 else [xmin + (xmax - xmin) * i / 5 for i in range(6)]
    for xv in x_ticks:
        xp = sx(xv)
        lines.append(f'<line x1="{xp:.1f}" y1="{mt}" x2="{xp:.1f}" y2="{mt+ph}" stroke="#e5e7eb" stroke-dasharray="3,3"/>')
        lines.append(f'<text x="{xp:.1f}" y="{mt+ph+18}" text-anchor="middle" class="tk">{xv:g}</text>')

    lines.append(f'<rect x="{ml}" y="{mt}" width="{pw}" height="{ph}" fill="none" stroke="#333" stroke-width="1.2"/>')
    lines.append(f'<text x="{ml+pw/2}" y="{H-14}" text-anchor="middle" class="ax">{html.escape(xlabel)}</text>')
    lines.append(f'<text x="20" y="{mt+ph/2}" text-anchor="middle" class="ax" transform="rotate(-90 20 {mt+ph/2})">{html.escape(ylabel)}</text>')

    if hline is not None:
        hy = sy(hline[0])
        lines.append(f'<line x1="{ml}" y1="{hy:.1f}" x2="{ml+pw}" y2="{hy:.1f}" stroke="#b91c1c" stroke-width="1.4" stroke-dasharray="6,4"/>')
        lines.append(f'<text x="{ml+pw-6}" y="{hy-5:.1f}" text-anchor="end" class="tk" fill="#b91c1c">{html.escape(hline[1])}</text>')

    for s in series:
        color = s["color"]
        dash = s.get("dash", "")
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
        pts = [(sx(p[0]), sy(p[1])) for p in s["pts"]]
        if not s.get("scatter_only", False):
            d = " ".join(f"{'M' if i==0 else 'L'}{x:.1f},{y:.1f}" for i, (x, y) in enumerate(pts))
            lines.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="2.2"{dash_attr}/>')
        for idx, (x, y) in enumerate(pts):
            raw = s["pts"][idx]
            if len(raw) == 4:
                ylo, yhi = sy(raw[2]), sy(raw[3])
                lines.append(f'<line x1="{x:.1f}" y1="{ylo:.1f}" x2="{x:.1f}" y2="{yhi:.1f}" stroke="{color}" stroke-width="1.8"/>')
                lines.append(f'<line x1="{x-4:.1f}" y1="{ylo:.1f}" x2="{x+4:.1f}" y2="{ylo:.1f}" stroke="{color}" stroke-width="1.5"/>')
                lines.append(f'<line x1="{x-4:.1f}" y1="{yhi:.1f}" x2="{x+4:.1f}" y2="{yhi:.1f}" stroke="{color}" stroke-width="1.5"/>')
            lines.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.6" fill="{color}" stroke="#fff" stroke-width="0.8"/>')

    lx, ly = ml + 10, mt + 10
    lbox_h = 17 * len(series) + 10
    lines.append(f'<rect x="{lx}" y="{ly}" width="235" height="{lbox_h}" fill="#ffffff" fill-opacity="0.88" stroke="#d1d5db"/>')
    for i, s in enumerate(series):
        yy = ly + 15 + i * 17
        dash_attr = f' stroke-dasharray="{s["dash"]}"' if s.get("dash") else ""
        lines.append(f'<line x1="{lx+8}" y1="{yy-4}" x2="{lx+30}" y2="{yy-4}" stroke="{s["color"]}" stroke-width="2.2"{dash_attr}/>')
        lines.append(f'<circle cx="{lx+19}" cy="{yy-4}" r="2.8" fill="{s["color"]}"/>')
        lines.append(f'<text x="{lx+36}" y="{yy}" class="lg">{html.escape(s["label"])}</text>')

    lines.append("</svg>")
    out_path.write_text("\n".join(lines), encoding="utf-8")


def build_fig1_rq1(r1: List[Dict[str, str]]) -> None:
    def get_pts(ch: str, pol: str, rule: str) -> List[Tuple[float, float]]:
        return sorted([
            (float(r["k_max"]), float(r["p_atk_max"]))
            for r in r1
            if r["channel_model"] == ch and r["policy"] == pol and r["rule_mode"] == rule
        ])

    series = [
        {"label": "Fast STS-64, M-of-K (GE Slow)", "color": "#dc2626", "pts": get_pts("GE_Slow", "Static_Fast_STS64", "M_of_K")},
        {"label": "Fast STS-64, Consec-M (GE Slow)", "color": "#ea580c", "pts": get_pts("GE_Slow", "Static_Fast_STS64", "Consec_M")},
        {"label": "Fast STS-64, Consec-M (i.i.d.)", "color": "#ea580c", "dash": "5,4", "pts": get_pts("IID_Memoryless", "Static_Fast_STS64", "Consec_M")},
        {"label": "Fast STS-64, Consec-M+Consist", "color": "#2563eb", "pts": get_pts("GE_Slow", "Static_Fast_STS64", "Consec_M_Consist")},
        {"label": "Strict STS-128, M-of-K (Power-Adap)", "color": "#7c3aed", "pts": get_pts("GE_Slow", "Static_Strict_STS128", "M_of_K")},
        {"label": "Strict STS-128, Consec-M+Consist", "color": "#059669", "pts": get_pts("GE_Slow", "Static_Strict_STS128", "Consec_M_Consist")},
    ]
    write_svg_line_chart(
        FIG_DIR / "fig1_rq1_ablation.svg",
        "RQ1: Multi-Round Ghost Peak Amplification, Slow Fading & Rule Ablation",
        "Session Round Budget (K_max, M=2)",
        "Worst-Case Attack Prob. P_max (log scale)",
        series,
        y_log=True,
        y_min_force=1e-6,
        y_max_force=1.0,
    )

    def coords(pts: List[Tuple[float, float]]) -> str:
        return " ".join(f"({x:g},{y:.6e})" for x, y in pts)

    tex = rf"""% Auto-generated v3 IEEE SECON 2027 Figure (RQ1)
\begin{{tikzpicture}}
\begin{{semilogyaxis}}[
    width=\columnwidth,
    height=4.7cm,
    xlabel={{Session Round Budget $K_{{\max}}$ ($M=2$, $\pi_{{\text{{NLoS}}}}=37.5\%$)}},
    ylabel={{Worst-Case $P_{{\max}}(\text{{unlock}})$}},
    xmin=2, xmax=10,
    xtick={{2,4,6,8,10}},
    ymin=5e-6, ymax=0.5,
    grid=both,
    grid style={{dotted, gray!50}},
    legend style={{font=\scriptsize, at={{(0.5,1.03)}}, anchor=south, legend columns=2, draw=gray!50}},
    tick label style={{font=\footnotesize}},
    label style={{font=\footnotesize}},
    thick
]
\addplot[color=red!80!black, mark=square*] coordinates {{{coords(series[0]["pts"])}}};
\addlegendentry{{Fast STS-64, $M$-of-$K$ (Slow GE)}}
\addplot[color=orange!90!black, mark=triangle*] coordinates {{{coords(series[1]["pts"])}}};
\addlegendentry{{Fast STS-64, Consec-$M$ (Slow GE)}}
\addplot[color=orange!90!black, dashed, mark=triangle] coordinates {{{coords(series[2]["pts"])}}};
\addlegendentry{{Fast STS-64, Consec-$M$ (i.i.d.)}}
\addplot[color=blue!80!black, mark=diamond*] coordinates {{{coords(series[3]["pts"])}}};
\addlegendentry{{Fast STS-64, Consec-$M$+Consist}}
\addplot[color=violet!80!black, mark=pentagon*] coordinates {{{coords(series[4]["pts"])}}};
\addlegendentry{{Strict STS-128, $M$-of-$K$ (Slow GE)}}
\addplot[color=teal!80!black, mark=*] coordinates {{{coords(series[5]["pts"])}}};
\addlegendentry{{Strict STS-128, Consec-$M$+Consist}}
\end{{semilogyaxis}}
\end{{tikzpicture}}
"""
    (FIG_DIR / "fig1_rq1_ablation.tex").write_text(tex, encoding="utf-8")


def build_fig2_rq2(r2: List[Dict[str, str]]) -> None:
    def get_pts(pol: str, col: str) -> List[Tuple[float, float]]:
        return sorted([(float(r["p_init_nlos"]), float(r[col])) for r in r2 if r["policy"] == pol])

    series_e = [
        {"label": "Static Strict STS-256 (No EA)", "color": "#dc2626", "pts": get_pts("Static_Strict_STS256", "e_life_rho10_uj")},
        {"label": "Naive Adaptive STS-256", "color": "#ea580c", "dash": "5,3", "pts": get_pts("Naive_Adaptive_STS256", "e_life_rho10_uj")},
        {"label": "Static Strict EA STS-256 (Fair)", "color": "#7c3aed", "pts": get_pts("Static_EA_STS256", "e_life_rho10_uj")},
        {"label": "Static Strict EA STS-128 (Fair)", "color": "#64748b", "dash": "3,3", "pts": get_pts("Static_EA_STS128", "e_life_rho10_uj")},
        {"label": "HASP STS-256 (Proposed)", "color": "#2563eb", "pts": get_pts("HASP_STS256", "e_life_rho10_uj")},
        {"label": "HASP STS-128 (Proposed)", "color": "#059669", "pts": get_pts("HASP_STS128", "e_life_rho10_uj")},
    ]
    write_svg_line_chart(
        FIG_DIR / "fig2_rq2_lifecycle_energy.svg",
        "RQ2: BLE-Triggered UWB Polling Energy vs. NLoS Severity (rho=10%, K=7)",
        "Initial NLoS Probability (P_init_NLoS)",
        "Expected UWB Energy (uJ / session)",
        series_e,
        y_log=False,
        y_min_force=0.0,
        y_max_force=2700.0,
    )

    def coords(pts: List[Tuple[float, float]]) -> str:
        return " ".join(f"({x:g},{y:.2f})" for x, y in pts)

    tex = rf"""% Auto-generated v3 IEEE SECON 2027 Figure (RQ2)
\begin{{tikzpicture}}
\begin{{axis}}[
    width=\columnwidth,
    height=4.5cm,
    xlabel={{Initial NLoS Probability $P_{{\text{{init}}}}^{{\text{{NLoS}}}}$ ($K=7, M=2, \rho=10\%$)}},
    ylabel={{Expected UWB Energy ($\mu$J/session)}},
    xmin=0, xmax=0.9,
    xtick={{0,0.15,0.3,0.5,0.7,0.9}},
    ymin=0, ymax=2700,
    grid=both,
    grid style={{dotted, gray!50}},
    legend style={{font=\scriptsize, at={{(0.5,1.03)}}, anchor=south, legend columns=2, draw=gray!50}},
    tick label style={{font=\footnotesize}},
    label style={{font=\footnotesize}},
    thick
]
\addplot[color=red!80!black, mark=square*] coordinates {{{coords(series_e[0]["pts"])}}};
\addlegendentry{{Static Strict STS-256}}
\addplot[color=orange!90!black, dashed, mark=triangle*] coordinates {{{coords(series_e[1]["pts"])}}};
\addlegendentry{{Naive Adaptive STS-256}}
\addplot[color=violet!80!black, mark=diamond*] coordinates {{{coords(series_e[2]["pts"])}}};
\addlegendentry{{Static EA STS-256 (Fair)}}
\addplot[color=gray!80!black, dotted, mark=x] coordinates {{{coords(series_e[3]["pts"])}}};
\addlegendentry{{Static EA STS-128 (Fair)}}
\addplot[color=blue!80!black, mark=pentagon*] coordinates {{{coords(series_e[4]["pts"])}}};
\addlegendentry{{HASP STS-256 (Ours)}}
\addplot[color=teal!80!black, mark=*] coordinates {{{coords(series_e[5]["pts"])}}};
\addlegendentry{{HASP STS-128 (Ours)}}
\end{{axis}}
\end{{tikzpicture}}
"""
    (FIG_DIR / "fig2_rq2_lifecycle_energy.tex").write_text(tex, encoding="utf-8")


def build_fig3_rq3(r3: List[Dict[str, str]]) -> None:
    usable = [r for r in r3 if float(r["p_avail"]) >= 0.95]

    families = [
        ("Static_Fast_STS64", "#64748b", "Static Fast STS-64"),
        ("Naive_Adaptive_STS256", "#ea580c", "Naive Adaptive STS-256"),
        ("Static_EA_STS128", "#7c3aed", "Static EA STS-128 (Fair)"),
        ("Static_EA_STS256", "#dc2626", "Static EA STS-256 (Fair)"),
        ("HASP_STS128", "#059669", "HASP STS-128 (Ours)"),
        ("HASP_STS256", "#2563eb", "HASP STS-256 (Ours)"),
    ]
    series = []
    for fam, col, lbl in families:
        pts = [
            (float(r["e_life_rho10_uj"]), max(1e-9, float(r["p_atk_distant"])))
            for r in usable
            if r["family"] == fam
        ]
        if pts:
            series.append({"label": lbl, "color": col, "pts": sorted(pts), "scatter_only": True})

    write_svg_line_chart(
        FIG_DIR / "fig3_rq3_pareto.svg",
        "RQ3: Security-Energy Trade-off Space (Avail >= 95%, Slow GE, NLoS=0.3)",
        "Expected UWB Polling Energy (uJ / session, rho=10%)",
        "Distant-Key Attack Prob. P_max (log scale)",
        series,
        y_log=True,
        y_min_force=1e-9,
        y_max_force=1.0,
        hline=(1e-6, "10^-6 Security Reference"),
    )

    def coords(pts: List[Tuple[float, float]]) -> str:
        return " ".join(f"({x:.1f},{y:.3e})" for x, y in pts)

    styles = [
        "only marks, color=gray!80!black, mark=x, mark size=2.3pt",
        "only marks, color=orange!90!black, mark=triangle*, mark size=2.2pt",
        "only marks, color=violet!80!black, mark=diamond*, mark size=2.2pt",
        "only marks, color=red!80!black, mark=square*, mark size=2.1pt",
        "only marks, color=teal!80!black, mark=*, mark size=2.4pt",
        "only marks, color=blue!80!black, mark=pentagon*, mark size=2.4pt",
    ]
    tex_plots = [
        f"\\addplot[{st}] coordinates {{{coords(s['pts'])}}};\n\\addlegendentry{{{s['label']}}}"
        for s, st in zip(series, styles)
    ]

    tex = rf"""% Auto-generated v3 IEEE SECON 2027 Figure (RQ3 Pareto)
\begin{{tikzpicture}}
\begin{{semilogyaxis}}[
    width=\columnwidth,
    height=4.7cm,
    xlabel={{Expected UWB Energy ($\mu$J/session, $\rho=10\%$, $\text{{Avail}}\ge 95\%$)}},
    ylabel={{Distant-Key $P_{{\max}}(\text{{unlock}})$}},
    xmin=250, xmax=2900,
    ymin=1e-9, ymax=0.5,
    grid=both,
    grid style={{dotted, gray!50}},
    legend style={{font=\scriptsize, at={{(0.5,1.03)}}, anchor=south, legend columns=2, draw=gray!50}},
    tick label style={{font=\footnotesize}},
    label style={{font=\footnotesize}}
]
{chr(10).join(tex_plots)}
\addplot[domain=250:2900, dashed, red!75!black, thick] {{1e-6}};
\node[anchor=south east, font=\scriptsize, text=red!75!black] at (axis cs:2860,1.4e-6) {{$10^{{-6}}$ Reference}};
\end{{semilogyaxis}}
\end{{tikzpicture}}
"""
    (FIG_DIR / "fig3_rq3_pareto.tex").write_text(tex, encoding="utf-8")


def build_fig4_rq4(r4: List[Dict[str, str]]) -> None:
    def get_band(pol: str) -> List[Tuple[float, float, float, float]]:
        pts = []
        for r in r4:
            if r["policy"] == pol:
                x = float(r["ci_scale"])
                lo = max(1e-11, float(r["p_atk_maxmin"]))
                hi = max(1e-11, float(r["p_atk_maxmax"]))
                pts.append((x, math.sqrt(lo * hi), lo, hi))
        return sorted(pts)

    series = [
        {"label": "Static EA STS-128 (Fair)", "color": "#7c3aed", "pts": get_band("Static_EA_STS128")},
        {"label": "Static EA STS-256 (Fair)", "color": "#dc2626", "pts": get_band("Static_EA_STS256")},
        {"label": "HASP STS-128 (Ours)", "color": "#059669", "pts": get_band("HASP_STS128")},
        {"label": "HASP STS-256 (Ours)", "color": "#2563eb", "pts": get_band("HASP_STS256")},
    ]
    write_svg_line_chart(
        FIG_DIR / "fig4_rq4_imdp_robustness.svg",
        "RQ4: PRISM 4.10.1 Asymmetric IMDP Security Bounds vs. Stress Scale",
        "Asymmetric Sensitivity Scale Factor (kappa)",
        "IMDP Attack Prob. Envelope [P_maxmin, P_maxmax]",
        series,
        y_log=True,
        y_min_force=1e-10,
        y_max_force=1e-4,
        hline=(1e-6, "10^-6 Reference"),
    )

    def coords_hi(pts: List[Tuple[float, float, float, float]]) -> str:
        return " ".join(f"({x:g},{hi:.3e})" for x, _, _, hi in pts)

    tex = rf"""% Auto-generated v3 IEEE SECON 2027 Figure (RQ4 IMDP Sensitivity)
\begin{{tikzpicture}}
\begin{{semilogyaxis}}[
    width=\columnwidth,
    height=4.3cm,
    xlabel={{Parametric Uncertainty Multiplier $\kappa$ ($\kappa=1$: 95\% CP CI)}},
    ylabel={{IMDP Upper Bound $P_{{\max\max}}$}},
    xmin=1, xmax=5,
    xtick={{1,2,3,5}},
    ymin=1e-8, ymax=1e-4,
    grid=both,
    grid style={{dotted, gray!50}},
    legend style={{font=\scriptsize, at={{(0.5,1.03)}}, anchor=south, legend columns=2, draw=gray!50}},
    tick label style={{font=\footnotesize}},
    label style={{font=\footnotesize}},
    thick
]
\addplot[color=violet!80!black, mark=diamond*] coordinates {{{coords_hi(series[0]["pts"])}}};
\addlegendentry{{Static EA STS-128}}
\addplot[color=red!80!black, mark=square*] coordinates {{{coords_hi(series[1]["pts"])}}};
\addlegendentry{{Static EA STS-256}}
\addplot[color=teal!80!black, mark=*] coordinates {{{coords_hi(series[2]["pts"])}}};
\addlegendentry{{HASP STS-128 (Ours)}}
\addplot[color=blue!80!black, mark=pentagon*] coordinates {{{coords_hi(series[3]["pts"])}}};
\addlegendentry{{HASP STS-256 (Ours)}}
\addplot[domain=1:5, dashed, red!75!black, thick] {{1e-6}};
\end{{semilogyaxis}}
\end{{tikzpicture}}
"""
    (FIG_DIR / "fig4_rq4_imdp_robustness.tex").write_text(tex, encoding="utf-8")


def build_tables(cal: Dict[str, Any], r2: List[Dict[str, str]], r4: List[Dict[str, str]]) -> None:
    e = cal["energy_latency"]
    p = cal["phy_calibration"]

    # Table I: v3 Multi-Power PHY & DW3000 Calibration (with benign NLoS false alarm!)
    t1 = rf"""% Table I: Layer-1 v3 Multi-Power PHY & DW3000 Calibration
\begin{{table}}[t]
\centering
\caption{{Layer-1 Calibrated IEEE 802.15.4z PHY and DW3000 Energy Parameters ($N=80{{,}}000$ Trials; Benign NLoS False Alarm $p_{{\text{{fa}}}}^{{\text{{NLoS}}}}$).}}
\label{{tab:calibration}}
\scriptsize
\setlength{{\tabcolsep}}{{2.4pt}}
\begin{{tabular}}{{lcccccc}}
\toprule
\textbf{{Mode / Power Tier}} & \textbf{{$E_{{\text{{ok}}}}$}} & \textbf{{$E_{{\text{{fail}}}}$}} & \textbf{{$p_{{\text{{gp}}}}^{{\text{{LoS}}}}$}} & \textbf{{$p_{{\text{{al}}}}^{{\text{{LoS}}}}$}} & \textbf{{$p_{{\text{{drop}}}}^{{\text{{NLoS}}}}$}} & \textbf{{$p_{{\text{{fa}}}}^{{\text{{NLoS}}}}$}} \\
\midrule
Pre-screen (SP3/64) & {e["prescreen_sp3_sts64"]["e_ok_uj"]:.1f} & {e["prescreen_sp3_sts64"]["e_fail_uj"]:.1f} & {p["fast_sts64"]["p_gp_los"]:.4f} & 0.000 & {p["fast_sts64"]["p_drop_nlos"]:.3f} & 0.0000 \\
Fast DS-TWR (SP3/64) & {e["fast_sp3_sts64"]["e_ok_uj"]:.1f} & {e["fast_sp3_sts64"]["e_fail_uj"]:.1f} & {p["fast_sts64"]["p_gp_los"]:.4f} & 0.000 & {p["fast_sts64"]["p_drop_nlos"]:.3f} & 0.0000 \\
STS-256 Only ($-12$\,dB) & {e["strict_sp3_sts256"]["e_ok_uj"]:.1f} & {e["strict_sp3_sts256"]["e_fail_uj"]:.1f} & {p["sts256_only_boosted"]["p_gp_los"]:.4f} & 0.000 & {p["sts256_only_boosted"]["p_drop_nlos"]:.3f} & 0.0000 \\
\midrule
Hard.\ 128 (Stealth) & {e["strict_sp3_sts128"]["e_ok_uj"]:.1f} & {e["strict_sp3_sts128"]["e_fail_uj"]:.1f} & {p["s128_stealth"]["p_gp_los"]:.4f} & {p["s128_stealth"]["p_alarm_los"]:.3f} & {p["s128_stealth"]["p_drop_nlos"]:.3f} & {p["s128_stealth"]["p_benign_alarm_nlos"]:.4f} \\
Hard.\ 128 (Mid) & {e["strict_sp3_sts128"]["e_ok_uj"]:.1f} & {e["strict_sp3_sts128"]["e_fail_uj"]:.1f} & {p["s128_mid"]["p_gp_los"]:.4f} & {p["s128_mid"]["p_alarm_los"]:.3f} & {p["s128_mid"]["p_drop_nlos"]:.3f} & {p["s128_mid"]["p_benign_alarm_nlos"]:.4f} \\
Hard.\ 128 (Boost) & {e["strict_sp3_sts128"]["e_ok_uj"]:.1f} & {e["strict_sp3_sts128"]["e_fail_uj"]:.1f} & {p["s128_boost"]["p_gp_los"]:.4f} & {p["s128_boost"]["p_alarm_los"]:.3f} & {p["s128_boost"]["p_drop_nlos"]:.3f} & {p["s128_boost"]["p_benign_alarm_nlos"]:.4f} \\
\midrule
Hard.\ 256 (Stealth) & {e["strict_sp3_sts256"]["e_ok_uj"]:.1f} & {e["strict_sp3_sts256"]["e_fail_uj"]:.1f} & {p["s256_stealth"]["p_gp_los"]:.4f} & {p["s256_stealth"]["p_alarm_los"]:.3f} & {p["s256_stealth"]["p_drop_nlos"]:.3f} & {p["s256_stealth"]["p_benign_alarm_nlos"]:.4f} \\
Hard.\ 256 (Mid) & {e["strict_sp3_sts256"]["e_ok_uj"]:.1f} & {e["strict_sp3_sts256"]["e_fail_uj"]:.1f} & {p["s256_mid"]["p_gp_los"]:.4f} & {p["s256_mid"]["p_alarm_los"]:.3f} & {p["s256_mid"]["p_drop_nlos"]:.3f} & {p["s256_mid"]["p_benign_alarm_nlos"]:.4f} \\
Hard.\ 256 (Boost) & {e["strict_sp3_sts256"]["e_ok_uj"]:.1f} & {e["strict_sp3_sts256"]["e_fail_uj"]:.1f} & {p["s256_boost"]["p_gp_los"]:.4f} & {p["s256_boost"]["p_alarm_los"]:.3f} & {p["s256_boost"]["p_drop_nlos"]:.3f} & {p["s256_boost"]["p_benign_alarm_nlos"]:.4f} \\
\bottomrule
\multicolumn{{7}}{{l}}{{\tiny Energies in $\mu$J ($V=3.0$\,V, $I_{{\text{{TX}}}}=42$\,mA, $I_{{\text{{RX}}}}=72$\,mA, $I_{{\text{{PLL}}}}=22$\,mA).}}
\end{{tabular}}
\end{{table}}
"""
    (TAB_DIR / "table1_calibration.tex").write_text(t1, encoding="utf-8")

    # Table II: Fair 8-Policy Comparison with DUAL DoS & Fair Early-Abort Baselines!
    name_map = {
        "Static_Fast_STS64": "Static Fast (STS-64)",
        "Static_Strict_STS128": "Static Strict (STS-128)",
        "Static_Strict_STS256": "Static Strict (STS-256)",
        "Static_EA_STS128": "Static Strict EA (STS-128)",
        "Static_EA_STS256": "Static Strict EA (STS-256)",
        "Naive_Adaptive_STS256": "Naive Adaptive (STS-256)",
        "HASP_STS128": "\\textbf{HASP-128 (Ours)}",
        "HASP_STS256": "\\textbf{HASP-256 (Ours)}",
    }
    slice_r2 = [r for r in r2 if abs(float(r["p_init_nlos"]) - 0.30) < 1e-6]
    t2_rows = []
    for r in slice_r2:
        nm = name_map.get(r["policy"], r["policy"])
        t2_rows.append(
            f"{nm} & {fmt_sci_tex(float(r['p_atk_distant']))} & {fmt_sci_tex(float(r['p_atk_nearby']))} & "
            f"{float(r['p_avail'])*100:.2f}\\% & {float(r['e_legit_uj']):.1f} & "
            f"{float(r['e_life_rho10_uj']):.1f} & {float(r['e_dos_distant_uj']):.1f} & "
            f"{float(r['e_dos_nearby_uj']):.1f} \\\\"
        )

    t2 = rf"""% Table II: Fair 8-Policy Comparison (Slow GE 0.03/0.05, K=7, M=2, Power-Adaptive Adversary)
\begin{{table*}}[t]
\centering
\caption{{Fair Policy Comparison Under Power-Adaptive Adversary and Slow Fading ($K=7, M=2, P_{{\text{{init}}}}^{{\text{{NLoS}}}}=0.30, P_{{\text{{LN}}}}=0.03, P_{{\text{{NL}}}}=0.05, \rho=10\%$). All Strict Policies Share Identical CIR Noise-Floor Alarm Aborts.}}
\label{{tab:main_comparison}}
\scriptsize
\setlength{{\tabcolsep}}{{4.5pt}}
\begin{{tabular}}{{lccccccc}}
\toprule
\textbf{{Blind Defense Policy}} & \textbf{{Distant $P_{{\max}}$ $\downarrow$}} & \textbf{{Nearby $P_{{\max}}$ $\downarrow$}} & \textbf{{Benign Avail.\ $\uparrow$}} & \textbf{{$E_{{\text{{legit}}}}$ ($\mu$J) $\downarrow$}} & \textbf{{$E_{{\text{{life}}}}$ ($\mu$J) $\downarrow$}} & \textbf{{DoS$_{{\text{{dist}}}}$ ($\mu$J) $\downarrow$}} & \textbf{{DoS$_{{\text{{near}}}}$ ($\mu$J) $\downarrow$}} \\
\midrule
{chr(10).join(t2_rows)}
\bottomrule
\end{{tabular}}
\end{{table*}}
"""
    (TAB_DIR / "table2_policy_comparison.tex").write_text(t2, encoding="utf-8")

    # Table III: Asymmetric IMDP/IDTMC Sensitivity Envelopes (Fair EA vs HASP!)
    t3_rows = []
    for scale in ["1.0", "5.0"]:
        for pol in ["Static_EA_STS128", "Static_EA_STS256", "HASP_STS128", "HASP_STS256"]:
            row = next(r for r in r4 if float(r["ci_scale"]) == float(scale) and r["policy"] == pol)
            t3_rows.append(
                f"{int(float(scale))}$\\times$ & {name_map[pol]} & "
                f"[{float(row['p_atk_maxmin']):.2e}, {float(row['p_atk_maxmax']):.2e}] & "
                f"[{float(row['avail_min'])*100:.2f}\\%, {float(row['avail_max'])*100:.2f}\\%] \\\\"
            )
        if scale == "1.0":
            t3_rows.append("\\midrule")

    t3 = rf"""% Table III: PRISM 4.10.1 Asymmetric IMDP/IDTMC Sensitivity Envelopes
\begin{{table}}[t]
\centering
\caption{{PRISM 4.10.1 Asymmetric IMDP/IDTMC Sensitivity Envelopes ($\kappa=1\times$: Marginal 95\% Clopper--Pearson CI; $\kappa=5\times$: Stress Envelope, $K=7, M=2$).}}
\label{{tab:imdp_bounds}}
\scriptsize
\setlength{{\tabcolsep}}{{3.5pt}}
\begin{{tabular}}{{clcc}}
\toprule
\textbf{{$\kappa$}} & \textbf{{Policy}} & \textbf{{Distant $[P_{{\max\min}}, P_{{\max\max}}]$}} & \textbf{{Benign Avail.\ Interval}} \\
\midrule
{chr(10).join(t3_rows)}
\bottomrule
\end{{tabular}}
\end{{table}}
"""
    (TAB_DIR / "table3_imdp_bounds.tex").write_text(t3, encoding="utf-8")


def main() -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    TAB_DIR.mkdir(parents=True, exist_ok=True)

    cal = json.loads((RESULTS_DIR / "calibrated_params.json").read_text(encoding="utf-8"))
    r1 = load_csv("exp1_rq1_multirun_ablation.csv")
    r2 = load_csv("exp2_rq2_nlos_energy_lifecycle.csv")
    r3 = load_csv("exp3_rq3_pareto_sweep.csv")
    r4 = load_csv("exp4_rq4_imdp_robustness.csv")

    build_fig1_rq1(r1)
    build_fig2_rq2(r2)
    build_fig3_rq3(r3)
    build_fig4_rq4(r4)
    build_tables(cal, r2, r4)
    print("[OK] Regenerated all v3 SVG + pgfplots figures and IEEE booktabs tables!")


if __name__ == "__main__":
    main()
