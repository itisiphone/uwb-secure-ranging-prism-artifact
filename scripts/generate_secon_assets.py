"""
IEEE SECON 2027 Publication Figure & LaTeX Table Generator (Pure Python Stdlib)
Reads results/*.csv and results/calibrated_params.json and generates:
  1. paper/figures/*.tex  (Native IEEE LaTeX pgfplots vector figures for Overleaf/TeXLive)
  2. paper/figures/*.svg  (Instant high-res vector previews viewable in any browser)
  3. paper/tables/*.tex   (Clean IEEE booktabs tables with no vertical rules)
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


# ---------------------------------------------------------------------------
# Lightweight Clean Vector SVG Chart Engine (zero external dependencies)
# ---------------------------------------------------------------------------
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

    # Grid & Y ticks
    n_yt = int(ymax - ymin) if y_log else 5
    n_yt = max(2, min(8, n_yt))
    for i in range(n_yt + 1):
        yv = ymin + (ymax - ymin) * i / n_yt
        yp = mt + ph - ph * i / n_yt
        lines.append(f'<line x1="{ml}" y1="{yp:.1f}" x2="{ml+pw}" y2="{yp:.1f}" stroke="#e5e7eb" stroke-dasharray="3,3"/>')
        lbl = f"10^{int(round(yv))}" if y_log else (f"{yv:.2f}" if ymax <= 1.2 else f"{yv:.0f}")
        lines.append(f'<text x="{ml-8}" y="{yp+4:.1f}" text-anchor="end" class="tk">{lbl}</text>')

    # X ticks
    uniq_x = sorted(set(all_x))
    x_ticks = uniq_x if len(uniq_x) <= 7 else [xmin + (xmax - xmin) * i / 5 for i in range(6)]
    for xv in x_ticks:
        xp = sx(xv)
        lines.append(f'<line x1="{xp:.1f}" y1="{mt}" x2="{xp:.1f}" y2="{mt+ph}" stroke="#e5e7eb" stroke-dasharray="3,3"/>')
        lbl = f"{xv:g}"
        lines.append(f'<text x="{xp:.1f}" y="{mt+ph+18}" text-anchor="middle" class="tk">{lbl}</text>')

    # Axes box
    lines.append(f'<rect x="{ml}" y="{mt}" width="{pw}" height="{ph}" fill="none" stroke="#333" stroke-width="1.2"/>')
    lines.append(f'<text x="{ml+pw/2}" y="{H-14}" text-anchor="middle" class="ax">{html.escape(xlabel)}</text>')
    lines.append(f'<text x="20" y="{mt+ph/2}" text-anchor="middle" class="ax" transform="rotate(-90 20 {mt+ph/2})">{html.escape(ylabel)}</text>')

    # Optional threshold horizontal line
    if hline is not None:
        hy = sy(hline[0])
        lines.append(f'<line x1="{ml}" y1="{hy:.1f}" x2="{ml+pw}" y2="{hy:.1f}" stroke="#b91c1c" stroke-width="1.4" stroke-dasharray="6,4"/>')
        lines.append(f'<text x="{ml+pw-6}" y="{hy-5:.1f}" text-anchor="end" class="tk" fill="#b91c1c">{html.escape(hline[1])}</text>')

    # Plot series
    for s in series:
        color = s["color"]
        dash = s.get("dash", "")
        dash_attr = f' stroke-dasharray="{dash}"' if dash else ""
        pts = [(sx(p[0]), sy(p[1])) for p in s["pts"]]
        if not s.get("scatter_only", False):
            d = " ".join(f"{'M' if i==0 else 'L'}{x:.1f},{y:.1f}" for i, (x, y) in enumerate(pts))
            lines.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="2.2"{dash_attr}/>')
        for idx, (x, y) in enumerate(pts):
            # Optional vertical error bars (p = (x, y, y_lo, y_hi))
            raw = s["pts"][idx]
            if len(raw) == 4:
                ylo, yhi = sy(raw[2]), sy(raw[3])
                lines.append(f'<line x1="{x:.1f}" y1="{ylo:.1f}" x2="{x:.1f}" y2="{yhi:.1f}" stroke="{color}" stroke-width="1.8"/>')
                lines.append(f'<line x1="{x-4:.1f}" y1="{ylo:.1f}" x2="{x+4:.1f}" y2="{ylo:.1f}" stroke="{color}" stroke-width="1.5"/>')
                lines.append(f'<line x1="{x-4:.1f}" y1="{yhi:.1f}" x2="{x+4:.1f}" y2="{yhi:.1f}" stroke="{color}" stroke-width="1.5"/>')
            lines.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.8" fill="{color}" stroke="#fff" stroke-width="0.8"/>')

    # Legend (top-right inside box or bottom)
    lx, ly = ml + 12, mt + 12
    lbox_h = 18 * len(series) + 10
    lines.append(f'<rect x="{lx}" y="{ly}" width="225" height="{lbox_h}" fill="#ffffff" fill-opacity="0.88" stroke="#d1d5db"/>')
    for i, s in enumerate(series):
        yy = ly + 15 + i * 18
        dash_attr = f' stroke-dasharray="{s["dash"]}"' if s.get("dash") else ""
        lines.append(f'<line x1="{lx+8}" y1="{yy-4}" x2="{lx+30}" y2="{yy-4}" stroke="{s["color"]}" stroke-width="2.2"{dash_attr}/>')
        lines.append(f'<circle cx="{lx+19}" cy="{yy-4}" r="3" fill="{s["color"]}"/>')
        lines.append(f'<text x="{lx+36}" y="{yy}" class="lg">{html.escape(s["label"])}</text>')

    lines.append("</svg>")
    out_path.write_text("\n".join(lines), encoding="utf-8")


# ---------------------------------------------------------------------------
# Figure 1 (RQ1): Multi-Round Amplification, GE vs IID & Rule Ablation
# ---------------------------------------------------------------------------
def build_fig1_rq1(r1: List[Dict[str, str]]) -> None:
    def get_pts(ch: str, pol: str, rule: str) -> List[Tuple[float, float]]:
        pts = [
            (float(r["k_max"]), float(r["p_atk_max"]))
            for r in r1
            if r["channel_model"] == ch and r["policy"] == pol and r["rule_mode"] == rule
        ]
        return sorted(pts)

    series = [
        {"label": "Fast STS=64, M-of-K (GE)", "color": "#dc2626", "pts": get_pts("Gilbert_Elliott", "Static_Fast_STS64", "M_of_K")},
        {"label": "Fast STS=64, Consec-M (GE)", "color": "#ea580c", "pts": get_pts("Gilbert_Elliott", "Static_Fast_STS64", "Consec_M")},
        {"label": "Fast STS=64, Consec-M (i.i.d.)", "color": "#ea580c", "dash": "5,4", "pts": get_pts("IID_Memoryless", "Static_Fast_STS64", "Consec_M")},
        {"label": "Fast STS=64, Consec-M+Consist (GE)", "color": "#2563eb", "pts": get_pts("Gilbert_Elliott", "Static_Fast_STS64", "Consec_M_Consist")},
        {"label": "Strict STS=128, M-of-K (GE)", "color": "#7c3aed", "pts": get_pts("Gilbert_Elliott", "Static_Strict_STS128", "M_of_K")},
        {"label": "Strict STS=128, Consec-M+Consist (GE)", "color": "#059669", "pts": get_pts("Gilbert_Elliott", "Static_Strict_STS128", "Consec_M_Consist")},
    ]
    write_svg_line_chart(
        FIG_DIR / "fig1_rq1_ablation.svg",
        "RQ1: Multi-Round Ghost Peak Amplification & Rule Ablation (M=2)",
        "Session Round Budget (K_max)",
        "Worst-Case Attack Prob. P_max (log scale)",
        series,
        y_log=True,
        y_min_force=1e-7,
        y_max_force=1.0,
    )

    # Native IEEE LaTeX pgfplots version
    def coords(pts: List[Tuple[float, float]]) -> str:
        return " ".join(f"({x:g},{y:.6e})" for x, y in pts)

    tex = rf"""% Auto-generated IEEE SECON 2027 Figure 1 (RQ1)
\begin{{tikzpicture}}
\begin{{semilogyaxis}}[
    width=\columnwidth,
    height=5.6cm,
    xlabel={{Session Round Budget $K_{{\max}}$ ($M=2$)}},
    ylabel={{Worst-Case Attack Prob. $P_{{\max}}(\text{{unlock}})$}},
    xmin=2, xmax=10,
    xtick={{2,4,6,8,10}},
    ymin=1e-7, ymax=0.5,
    grid=both,
    grid style={{dotted, gray!50}},
    legend style={{font=\scriptsize, at={{(0.5,1.03)}}, anchor=south, legend columns=2, draw=gray!50}},
    tick label style={{font=\footnotesize}},
    label style={{font=\footnotesize}},
    thick
]
\addplot[color=red!80!black, mark=square*] coordinates {{{coords(series[0]["pts"])}}};
\addlegendentry{{Fast STS-64, $M$-of-$K$ (GE)}}
\addplot[color=orange!90!black, mark=triangle*] coordinates {{{coords(series[1]["pts"])}}};
\addlegendentry{{Fast STS-64, Consec-$M$ (GE)}}
\addplot[color=orange!90!black, dashed, mark=triangle] coordinates {{{coords(series[2]["pts"])}}};
\addlegendentry{{Fast STS-64, Consec-$M$ (i.i.d.)}}
\addplot[color=blue!80!black, mark=diamond*] coordinates {{{coords(series[3]["pts"])}}};
\addlegendentry{{Fast STS-64, Consec-$M$+Consist}}
\addplot[color=violet!80!black, mark=pentagon*] coordinates {{{coords(series[4]["pts"])}}};
\addlegendentry{{Strict STS-128, $M$-of-$K$ (GE)}}
\addplot[color=teal!80!black, mark=*] coordinates {{{coords(series[5]["pts"])}}};
\addlegendentry{{Strict STS-128, Consec-$M$+Consist}}
\end{{semilogyaxis}}
\end{{tikzpicture}}
"""
    (FIG_DIR / "fig1_rq1_ablation.tex").write_text(tex, encoding="utf-8")


# ---------------------------------------------------------------------------
# Figure 2 (RQ2): NLoS Sweep — PKES Lifecycle Energy & Battery-Drain DoS
# ---------------------------------------------------------------------------
def build_fig2_rq2(r2: List[Dict[str, str]]) -> None:
    def get_pts(pol: str, col: str) -> List[Tuple[float, float]]:
        return sorted([(float(r["p_init_nlos"]), float(r[col])) for r in r2 if r["policy"] == pol])

    series_e = [
        {"label": "Static Strict STS=256 (Lifecycle)", "color": "#dc2626", "pts": get_pts("Static_Strict_STS256", "e_life_rho10_uj")},
        {"label": "Naive Adaptive STS=256 (Lifecycle)", "color": "#ea580c", "dash": "5,3", "pts": get_pts("Naive_Adaptive_STS256", "e_life_rho10_uj")},
        {"label": "Static Strict STS=128 (Lifecycle)", "color": "#7c3aed", "pts": get_pts("Static_Strict_STS128", "e_life_rho10_uj")},
        {"label": "Static Fast STS=64 (Lifecycle)", "color": "#64748b", "dash": "2,3", "pts": get_pts("Static_Fast_STS64", "e_life_rho10_uj")},
        {"label": "HASP STS=256 (Proposed)", "color": "#2563eb", "pts": get_pts("HASP_STS256", "e_life_rho10_uj")},
        {"label": "HASP STS=128 (Proposed)", "color": "#059669", "pts": get_pts("HASP_STS128", "e_life_rho10_uj")},
    ]
    write_svg_line_chart(
        FIG_DIR / "fig2_rq2_lifecycle_energy.svg",
        "RQ2: PKES Lifecycle Energy vs. NLoS Severity (rho=10%, K=7, M=2)",
        "Initial NLoS Channel Probability (P_init_NLoS)",
        "Expected PKES Lifecycle Energy (uJ / session)",
        series_e,
        y_log=False,
        y_min_force=0.0,
        y_max_force=2800.0,
    )

    def coords(pts: List[Tuple[float, float]]) -> str:
        return " ".join(f"({x:g},{y:.2f})" for x, y in pts)

    tex = rf"""% Auto-generated IEEE SECON 2027 Figure 2 (RQ2)
\begin{{tikzpicture}}
\begin{{axis}}[
    width=\columnwidth,
    height=5.4cm,
    xlabel={{Initial NLoS Probability $P_{{\text{{init}}}}^{{\text{{NLoS}}}}$ ($K=7, M=2, \rho=10\%$)}},
    ylabel={{PKES Lifecycle Energy ($\mu$J/session)}},
    xmin=0, xmax=0.9,
    xtick={{0,0.15,0.3,0.5,0.7,0.9}},
    ymin=0, ymax=2800,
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
\addlegendentry{{Static Strict STS-128}}
\addplot[color=gray!80!black, dotted, mark=x] coordinates {{{coords(series_e[3]["pts"])}}};
\addlegendentry{{Static Fast STS-64}}
\addplot[color=blue!80!black, mark=pentagon*] coordinates {{{coords(series_e[4]["pts"])}}};
\addlegendentry{{HASP STS-256 (Proposed)}}
\addplot[color=teal!80!black, mark=*] coordinates {{{coords(series_e[5]["pts"])}}};
\addlegendentry{{HASP STS-128 (Proposed)}}
\end{{axis}}
\end{{tikzpicture}}
"""
    (FIG_DIR / "fig2_rq2_lifecycle_energy.tex").write_text(tex, encoding="utf-8")


# ---------------------------------------------------------------------------
# Figure 3 (RQ3): Pareto Frontier (Lifecycle Energy vs Worst-Case Security, Avail >= 0.95)
# ---------------------------------------------------------------------------
def build_fig3_rq3(r3: List[Dict[str, str]]) -> None:
    # Filter practical usable configurations: Avail >= 0.95
    usable = [r for r in r3 if float(r["p_avail"]) >= 0.95]

    families = [
        ("Static_Fast_STS64", "#64748b", "Static Fast STS=64"),
        ("Naive_Adaptive_STS256", "#ea580c", "Naive Adaptive STS=256"),
        ("Static_Strict_STS128", "#7c3aed", "Static Strict STS=128"),
        ("Static_Strict_STS256", "#dc2626", "Static Strict STS=256"),
        ("HASP_STS128", "#059669", "HASP STS=128 (Proposed)"),
        ("HASP_STS256", "#2563eb", "HASP STS=256 (Proposed)"),
    ]
    series = []
    for fam, col, lbl in families:
        pts = [
            (float(r["e_life_rho10_uj"]), max(1e-10, float(r["p_atk_max"])))
            for r in usable
            if r["family"] == fam
        ]
        if pts:
            series.append({"label": lbl, "color": col, "pts": sorted(pts), "scatter_only": True})

    write_svg_line_chart(
        FIG_DIR / "fig3_rq3_pareto.svg",
        "RQ3: Security-Energy Pareto Frontier (All Configs with Avail >= 95%, NLoS=0.3)",
        "PKES Lifecycle Energy (uJ / session, rho=10%)",
        "Worst-Case Attack Prob. P_max (log scale)",
        series,
        y_log=True,
        y_min_force=1e-10,
        y_max_force=1.0,
        hline=(1e-6, "Target Security Threshold (10^-6)"),
    )

    def coords(pts: List[Tuple[float, float]]) -> str:
        return " ".join(f"({x:.1f},{y:.3e})" for x, y in pts)

    tex_plots = []
    styles = [
        "only marks, color=gray!80!black, mark=x, mark size=2.4pt",
        "only marks, color=orange!90!black, mark=triangle*, mark size=2.3pt",
        "only marks, color=violet!80!black, mark=diamond*, mark size=2.3pt",
        "only marks, color=red!80!black, mark=square*, mark size=2.2pt",
        "only marks, color=teal!80!black, mark=*, mark size=2.5pt",
        "only marks, color=blue!80!black, mark=pentagon*, mark size=2.5pt",
    ]
    for s, st in zip(series, styles):
        tex_plots.append(f"\\addplot[{st}] coordinates {{{coords(s['pts'])}}};\n\\addlegendentry{{{s['label']}}}")

    tex = rf"""% Auto-generated IEEE SECON 2027 Figure 3 (RQ3 Pareto Frontier)
\begin{{tikzpicture}}
\begin{{semilogyaxis}}[
    width=\columnwidth,
    height=5.6cm,
    xlabel={{PKES Lifecycle Energy ($\mu$J/session, $\rho=10\%$, $\text{{Avail}}\ge 95\%$)}},
    ylabel={{Worst-Case Attack Prob. $P_{{\max}}(\text{{unlock}})$}},
    xmin=150, xmax=3100,
    ymin=1e-10, ymax=1.0,
    grid=both,
    grid style={{dotted, gray!50}},
    legend style={{font=\scriptsize, at={{(0.5,1.03)}}, anchor=south, legend columns=2, draw=gray!50}},
    tick label style={{font=\footnotesize}},
    label style={{font=\footnotesize}}
]
{chr(10).join(tex_plots)}
\addplot[domain=150:3100, dashed, red!75!black, thick] {{1e-6}};
\node[anchor=south east, font=\scriptsize, text=red!75!black] at (axis cs:3050,1.4e-6) {{$10^{{-6}}$ Target}};
\end{{semilogyaxis}}
\end{{tikzpicture}}
"""
    (FIG_DIR / "fig3_rq3_pareto.tex").write_text(tex, encoding="utf-8")


# ---------------------------------------------------------------------------
# Figure 4 (RQ4): PRISM 4.10.1 Native IMDP Robust Bounds vs Uncertainty Scale
# ---------------------------------------------------------------------------
def build_fig4_rq4(r4: List[Dict[str, str]]) -> None:
    def get_band(pol: str) -> List[Tuple[float, float, float, float]]:
        pts = []
        for r in r4:
            if r["policy"] == pol:
                x = float(r["ci_scale"])
                lo = max(1e-12, float(r["p_atk_maxmin"]))
                hi = max(1e-12, float(r["p_atk_maxmax"]))
                mid = math.sqrt(lo * hi)
                pts.append((x, mid, lo, hi))
        return sorted(pts)

    series = [
        {"label": "Static Fast STS=64 [IMDP CI]", "color": "#64748b", "pts": get_band("Static_Fast_STS64")},
        {"label": "Naive Adaptive STS=256 [IMDP CI]", "color": "#ea580c", "pts": get_band("Naive_Adaptive_STS256")},
        {"label": "Static Strict STS=256 [IMDP CI]", "color": "#dc2626", "pts": get_band("Static_Strict_STS256")},
        {"label": "HASP STS=128 [IMDP CI]", "color": "#059669", "pts": get_band("HASP_STS128")},
        {"label": "HASP STS=256 [IMDP CI]", "color": "#2563eb", "pts": get_band("HASP_STS256")},
    ]
    write_svg_line_chart(
        FIG_DIR / "fig4_rq4_imdp_robustness.svg",
        "RQ4: PRISM 4.10.1 IMDP Robust Attack Probability Bounds vs. CI Scale",
        "Clopper-Pearson Uncertainty Multiplier (CI_SCALE)",
        "IMDP Attack Prob. Interval [P_maxmin, P_maxmax]",
        series,
        y_log=True,
        y_min_force=1e-12,
        y_max_force=1.0,
        hline=(1e-6, "10^-6 Safety Guarantee"),
    )

    # Native pgfplots showing upper worst-case bound Pmaxmax (with lower bound dashed)
    def coords_hi(pts: List[Tuple[float, float, float, float]]) -> str:
        return " ".join(f"({x:g},{hi:.3e})" for x, _, _, hi in pts)

    tex = rf"""% Auto-generated IEEE SECON 2027 Figure 4 (RQ4 IMDP Robustness)
\begin{{tikzpicture}}
\begin{{semilogyaxis}}[
    width=\columnwidth,
    height=5.2cm,
    xlabel={{Uncertainty Multiplier $\kappa$ ($\times$ 95\% Clopper-Pearson CI)}},
    ylabel={{IMDP Upper Bound $P_{{\max\max}}(\text{{unlock}})$}},
    xmin=1, xmax=5,
    xtick={{1,2,3,5}},
    ymin=1e-9, ymax=0.2,
    grid=both,
    grid style={{dotted, gray!50}},
    legend style={{font=\scriptsize, at={{(0.5,1.03)}}, anchor=south, legend columns=2, draw=gray!50}},
    tick label style={{font=\footnotesize}},
    label style={{font=\footnotesize}},
    thick
]
\addplot[color=gray!80!black, mark=x] coordinates {{{coords_hi(series[0]["pts"])}}};
\addlegendentry{{Static Fast STS-64}}
\addplot[color=orange!90!black, mark=triangle*] coordinates {{{coords_hi(series[1]["pts"])}}};
\addlegendentry{{Naive Adaptive STS-256}}
\addplot[color=red!80!black, mark=square*] coordinates {{{coords_hi(series[2]["pts"])}}};
\addlegendentry{{Static Strict STS-256}}
\addplot[color=teal!80!black, mark=*] coordinates {{{coords_hi(series[3]["pts"])}}};
\addlegendentry{{HASP STS-128 (Proposed)}}
\addplot[color=blue!80!black, mark=pentagon*] coordinates {{{coords_hi(series[4]["pts"])}}};
\addlegendentry{{HASP STS-256 (Proposed)}}
\addplot[domain=1:5, dashed, red!75!black, thick] {{1e-6}};
\end{{semilogyaxis}}
\end{{tikzpicture}}
"""
    (FIG_DIR / "fig4_rq4_imdp_robustness.tex").write_text(tex, encoding="utf-8")


# ---------------------------------------------------------------------------
# Clean IEEE booktabs LaTeX Tables (no vertical rules!)
# ---------------------------------------------------------------------------
def build_tables(cal: Dict[str, Any], r2: List[Dict[str, str]], r4: List[Dict[str, str]]) -> None:
    # Table 1: Layer-1 PHY & DW3000 Calibration Table
    e = cal["energy_latency"]
    p = cal["phy_calibration"]
    t1 = rf"""% Table I: Layer-1 IEEE 802.15.4z PHY & DW3000 Calibration
\begin{{table}}[t]
\centering
\caption{{Layer-1 Calibrated IEEE 802.15.4z PHY and Qorvo DW3000 Energy Parameters ($V=3.0$\,V, $I_{{\text{{TX}}}}=42$\,mA, $I_{{\text{{RX}}}}=72$\,mA, $I_{{\text{{PLL}}}}=22$\,mA, $N=60{{,}}000$ Trials).}}
\label{{tab:calibration}}
\scriptsize
\setlength{{\tabcolsep}}{{3.5pt}}
\begin{{tabular}}{{lcccccc}}
\toprule
\textbf{{Mode (SP / STS)}} & \textbf{{$E_{{\text{{ok}}}}$ ($\mu$J)}} & \textbf{{$E_{{\text{{fail}}}}$ ($\mu$J)}} & \textbf{{$p_{{\text{{gp}}}}^{{\text{{LoS}}}}$}} & \textbf{{$p_{{\text{{drop}}}}^{{\text{{NLoS}}}}$}} & \textbf{{$p_{{\text{{alarm}}}}^{{\text{{LoS}}}}$}} \\
\midrule
Pre-screen (SP3 / 64) & {e["prescreen_sp3_sts64"]["e_ok_uj"]:.1f} & {e["prescreen_sp3_sts64"]["e_fail_uj"]:.1f} & {p["fast_sts64"]["p_gp_los"]:.4f} & {p["fast_sts64"]["p_drop_nlos"]:.4f} & {p["fast_sts64"]["p_alarm_los"]:.4f} \\
Fast DS-TWR (SP3 / 64) & {e["fast_sp3_sts64"]["e_ok_uj"]:.1f} & {e["fast_sp3_sts64"]["e_fail_uj"]:.1f} & {p["fast_sts64"]["p_gp_los"]:.4f} & {p["fast_sts64"]["p_drop_nlos"]:.4f} & {p["fast_sts64"]["p_alarm_los"]:.4f} \\
STS-256 Only (+6\,dB Atk) & {e["strict_sp3_sts256"]["e_ok_uj"]:.1f} & {e["strict_sp3_sts256"]["e_fail_uj"]:.1f} & {p["sts256_only_boosted_attacker"]["p_gp_los"]:.4f} & {p["sts256_only_boosted_attacker"]["p_drop_nlos"]:.4f} & {p["sts256_only_boosted_attacker"]["p_alarm_los"]:.4f} \\
Hardened (SP3 / 128)$^\dagger$ & {e["strict_sp3_sts128"]["e_ok_uj"]:.1f} & {e["strict_sp3_sts128"]["e_fail_uj"]:.1f} & {p["strict_hardened_sts128_boosted"]["p_gp_los"]:.4f} & {p["strict_hardened_sts128_boosted"]["p_drop_nlos"]:.4f} & {p["strict_hardened_sts128_boosted"]["p_alarm_los"]:.4f} \\
Hardened (SP3 / 256)$^\dagger$ & {e["strict_sp3_sts256"]["e_ok_uj"]:.1f} & {e["strict_sp3_sts256"]["e_fail_uj"]:.1f} & {p["strict_hardened_boosted_attacker"]["p_gp_los"]:.4f} & {p["strict_hardened_boosted_attacker"]["p_drop_nlos"]:.4f} & {p["strict_hardened_boosted_attacker"]["p_alarm_los"]:.4f} \\
\bottomrule
\multicolumn{{6}}{{l}}{{\tiny $^\dagger$Evaluated under power-boosted Ghost Peak attacker (+3\,dB for STS-128, +6\,dB for STS-256).}}
\end{{tabular}}
\end{{table}}
"""
    (TAB_DIR / "table1_calibration.tex").write_text(t1, encoding="utf-8")

    # Table 2: Main Policy Comparison at NLoS=0.30, K=7, M=2
    slice_r2 = [r for r in r2 if abs(float(r["p_init_nlos"]) - 0.30) < 1e-6]
    t2_rows = []
    name_map = {
        "Static_Fast_STS64": "Static Fast (STS-64)",
        "Static_Strict_STS128": "Static Strict (STS-128)",
        "Static_Strict_STS256": "Static Strict (STS-256)",
        "Naive_Adaptive_STS256": "Naive Adaptive (STS-256)",
        "HASP_STS128": "\\textbf{HASP-128 (Ours)}",
        "HASP_STS256": "\\textbf{HASP-256 (Ours)}",
    }
    for r in slice_r2:
        nm = name_map.get(r["policy"], r["policy"])
        patk = f"${float(r['p_atk_max']):.2e}$".replace("e-0", "\\times 10^{-").replace("e-", "\\times 10^{-") + "}"
        # Clean scientific notation formatting
        val = float(r["p_atk_max"])
        exp = int(math.floor(math.log10(val)))
        mant = val / (10 ** exp)
        patk = f"${mant:.2f}\\times 10^{{{exp}}}$"
        t2_rows.append(
            f"{nm} & {patk} & {float(r['p_avail'])*100:.2f}\\% & "
            f"{float(r['e_legit_uj']):.1f} & {float(r['e_life_rho10_uj']):.1f} & "
            f"{float(r['e_dos_max_uj']):.1f} & {float(r['lat_legit_ms']):.2f} \\\\"
        )

    t2 = rf"""% Table II: Main Policy Comparison (K=7, M=2, Mixed NLoS=0.30)
\begin{{table*}}[t]
\centering
\caption{{Quantitative Security, Availability, Energy, and Battery-Drain DoS Comparison across Blind Policies ($K=7, M=2, P_{{\text{{init}}}}^{{\text{{NLoS}}}}=0.30, \rho=10\%$).}}
\label{{tab:main_comparison}}
\footnotesize
\begin{{tabular}}{{lcccccc}}
\toprule
\textbf{{Defense Policy}} & \textbf{{Worst-Case $P_{{\max}}(\text{{unlock}})$ $\downarrow$}} & \textbf{{Legit. Avail. $\uparrow$}} & \textbf{{$E_{{\text{{legit}}}}$ ($\mu$J) $\downarrow$}} & \textbf{{$E_{{\text{{life}}}}$ ($\mu$J) $\downarrow$}} & \textbf{{Max DoS $E_{{\text{{DoS}}}}$ ($\mu$J) $\downarrow$}} & \textbf{{Latency (ms) $\downarrow$}} \\
\midrule
{chr(10).join(t2_rows)}
\bottomrule
\end{{tabular}}
\end{{table*}}
"""
    (TAB_DIR / "table2_policy_comparison.tex").write_text(t2, encoding="utf-8")

    # Table 3: PRISM 4.10.1 IMDP / IDTMC Robustness Bounds
    t3_rows = []
    for scale in ["1.0", "5.0"]:
        for pol in ["Static_Fast_STS64", "Static_Strict_STS256", "HASP_STS128", "HASP_STS256"]:
            row = next(r for r in r4 if float(r["ci_scale"]) == float(scale) and r["policy"] == pol)
            t3_rows.append(
                f"{int(float(scale))}$\\times$ & {name_map[pol]} & "
                f"[{float(row['p_atk_maxmin']):.2e}, {float(row['p_atk_maxmax']):.2e}] & "
                f"[{float(row['avail_min'])*100:.2f}\\%, {float(row['avail_max'])*100:.2f}\\%] & "
                f"[{float(row['e_dos_maxmin_uj']):.1f}, {float(row['e_dos_maxmax_uj']):.1f}] \\\\"
            )
    t3 = rf"""% Table III: PRISM 4.10.1 Native IMDP/IDTMC Uncertainty Propagation Bounds
\begin{{table}}[t]
\centering
\caption{{PRISM 4.10.1 IMDP/IDTMC Robust Verification Bounds under $1\times$ and $5\times$ 95\% Clopper-Pearson Uncertainty ($K=7, M=2$).}}
\label{{tab:imdp_bounds}}
\scriptsize
\setlength{{\tabcolsep}}{{3.2pt}}
\begin{{tabular}}{{clccc}}
\toprule
\textbf{{$\kappa$}} & \textbf{{Policy}} & \textbf{{$[P_{{\max\min}}, P_{{\max\max}}]$}} & \textbf{{Avail. Interval}} & \textbf{{$E_{{\text{{DoS}}}}$ ($\mu$J)}} \\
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

    print("[OK] Generated 4 SVG + 4 LaTeX pgfplots figures in:", FIG_DIR)
    print("[OK] Generated 3 IEEE booktabs LaTeX tables in:    ", TAB_DIR)


if __name__ == "__main__":
    main()
