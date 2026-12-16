"""
Publication-Ready Chart Generator — Muhuji Editorial Ink-and-Wash Theme
=======================================================================
Reads the live-measured JSON results from Experiments 1, 2, and 3 and renders
three high-DPI (200 DPI) editorial ink-and-watercolor charts matching the exact
paper tone (#F4F4F2), charcoal linework (#1F2428), serif headlines, and muted
slate-blue / burnt-terracotta / warm-ochre / sage palette of our cast portraits
and New Yorker-style cartoons.

Outputs (saved in experiments/results/):
  - chart1_three_eras_size_explosion.png
  - chart2_tls_handshake_mtu_initcwnd.png
  - chart3_cbom_triage_summary.png
"""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
from matplotlib.patches import Patch

RESULTS_DIR = Path(__file__).parent / "results"

# Muhuji Editorial Ink-and-Wash Palette (matches cast portraits & cartoons!)
C_PAPER = "#F4F4F2"      # Warm off-white editorial paper
C_CARD = "#FAF9F6"       # Subtle lighter wash for plot panels
C_INK = "#1F2428"        # Warm India ink (outlines & headings)
C_MUTED = "#525B63"      # Soft graphite ink
C_GRID = "#D6D3CC"       # Subtle pencil rule lines

C_ERA1 = "#7E878E"       # Muted Stone / Charcoal wash (Era 1: RSA)
C_ERA2 = "#C98D3B"       # Warm Ochre wash (Era 2: ECC - Modern Trap)
C_ERA3 = "#547B92"       # Muted Slate-Blue wash (Era 3: Lattice PQC)
C_HYBRID = "#666B99"     # Muted Indigo wash (Hybrid Transition)
C_DANGER = "#B84A39"     # Burnt Terracotta / Rust wash (Failure / Exposed)
C_DANGER_BG = "#F3DFD9"
C_SAFE = "#4E7D65"       # Botanical Sage-Green wash (Safe)

SERIF = "Georgia"

plt.rcParams.update(
    {
        "font.family": "sans-serif",
        "font.sans-serif": ["Segoe UI", "DejaVu Sans", "Arial"],
        "axes.edgecolor": C_INK,
        "axes.linewidth": 1.15,
        "figure.facecolor": C_PAPER,
        "axes.facecolor": C_CARD,
        # Subtle hand-inked editorial nib wobble (refined, not comic-book!)
        "path.sketch": (0.65, 115.0, 2.0),
    }
)


def style_editorial_axes(ax, grid_axis: str = "x") -> None:
    ax.set_facecolor(C_CARD)
    ax.grid(axis=grid_axis, color=C_GRID, linestyle=":", linewidth=0.95, alpha=0.9)
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color(C_INK)
    ax.spines["bottom"].set_color(C_INK)
    ax.tick_params(colors=C_INK)


def make_chart1_size_explosion() -> None:
    data = json.loads((RESULTS_DIR / "exp1_era_benchmark.json").read_text(encoding="utf-8"))

    kex_pick = ["RSA-2048 (OAEP)", "ECDH P-256", "X25519", "ML-KEM-768", "X25519MLKEM768 (Hybrid)"]
    sig_pick = ["RSA-2048 (PSS)", "ECDSA P-256", "Ed25519", "ML-DSA-44", "ML-DSA-65"]

    kex_rows = [next(r for r in data["key_exchange"] if r["name"] == k) for k in kex_pick]
    sig_rows = [next(r for r in data["signatures"] if r["name"] == s) for s in sig_pick]

    def era_color(era: str) -> str:
        if "Era 1" in era:
            return C_ERA1
        if "Era 2+3" in era:
            return C_HYBRID
        if "Era 2" in era:
            return C_ERA2
        return C_ERA3

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.6, 5.6), dpi=200)
    fig.patch.set_facecolor(C_PAPER)

    # Panel A: Key Exchange Wire Total
    labels1 = [r["name"].replace(" (OAEP)", "").replace(" (Hybrid)", "\n(Hybrid)") for r in kex_rows]
    vals1 = [r["wire_key_exchange_bytes"] for r in kex_rows]
    colors1 = [era_color(r["era"]) for r in kex_rows]
    bars1 = ax1.barh(labels1, vals1, color=colors1, alpha=0.84, height=0.56, edgecolor=C_INK, linewidth=1.25)
    ax1.invert_yaxis()
    ax1.set_title("Key Exchange Wire Footprint\n(Public Key + Ciphertext / Share)", fontname=SERIF, fontsize=11.5, fontweight="bold", color=C_INK, pad=12)
    ax1.set_xlabel("Bytes on the Wire", fontsize=9.8, color=C_MUTED)
    style_editorial_axes(ax1, "x")
    ax1.set_xlim(0, max(vals1) * 1.32)

    for bar, r in zip(bars1, kex_rows):
        mult = f" ({r['vs_x25519_multiplier']}x X25519)" if r["name"] != "X25519" else " (baseline)"
        ax1.text(
            bar.get_width() + 55,
            bar.get_y() + bar.get_height() / 2,
            f"{r['wire_key_exchange_bytes']:,} B{mult}",
            va="center",
            fontsize=8.7,
            fontweight="bold" if "ML-KEM" in r["name"] else "normal",
            color=C_INK,
        )

    # Panel B: Digital Signatures Wire Total
    labels2 = [r["name"].replace(" (PSS)", "") for r in sig_rows]
    vals2 = [r["wire_auth_bytes"] for r in sig_rows]
    colors2 = [era_color(r["era"]) for r in sig_rows]
    bars2 = ax2.barh(labels2, vals2, color=colors2, alpha=0.84, height=0.56, edgecolor=C_INK, linewidth=1.25)
    ax2.invert_yaxis()
    ax2.set_title("Digital Signature Wire Footprint\n(Public Key + Signature)", fontname=SERIF, fontsize=11.5, fontweight="bold", color=C_INK, pad=12)
    ax2.set_xlabel("Bytes on the Wire", fontsize=9.8, color=C_MUTED)
    style_editorial_axes(ax2, "x")
    ax2.set_xlim(0, max(vals2) * 1.36)

    for bar, r in zip(bars2, sig_rows):
        mult = f" ({r['vs_ed25519_multiplier']}x Ed25519)" if r["name"] != "Ed25519" else " (baseline)"
        ax2.text(
            bar.get_width() + 110,
            bar.get_y() + bar.get_height() / 2,
            f"{r['wire_auth_bytes']:,} B{mult}",
            va="center",
            fontsize=8.7,
            fontweight="bold" if "ML-DSA" in r["name"] else "normal",
            color=C_INK,
        )

    legend_handles = [
        Patch(facecolor=C_ERA1, edgecolor=C_INK, alpha=0.84, label="Era 1: Prime Factorization (RSA — Quantum-Vulnerable)"),
        Patch(facecolor=C_ERA2, edgecolor=C_INK, alpha=0.84, label="Era 2: Elliptic Curves (ECC — 'Modern Trap', Quantum-Vulnerable)"),
        Patch(facecolor=C_ERA3, edgecolor=C_INK, alpha=0.84, label="Era 3: Lattice Matrices (NIST FIPS 203/204 — Quantum-Safe)"),
        Patch(facecolor=C_HYBRID, edgecolor=C_INK, alpha=0.84, label="Transition: Hybrid Classical + Lattice (TLS 1.3)"),
    ]
    fig.legend(
        handles=legend_handles,
        loc="lower center",
        ncol=2,
        frameon=False,
        fontsize=8.9,
        bbox_to_anchor=(0.5, 0.015),
    )
    fig.suptitle(
        "The 3-Era Size Explosion: Why Post-Quantum Crypto Reverses 15 Years of Shrinking Payloads",
        fontname=SERIF,
        fontsize=13.2,
        fontweight="bold",
        color=C_INK,
        y=0.975,
    )
    plt.tight_layout(rect=[0.01, 0.12, 0.99, 0.92])
    fig.savefig(RESULTS_DIR / "chart1_three_eras_size_explosion.png", dpi=200, facecolor=C_PAPER)
    plt.close(fig)


def make_chart2_tls_failure() -> None:
    data = json.loads((RESULTS_DIR / "exp2_tls_mtu_failure.json").read_text(encoding="utf-8"))
    scenarios = data["scenarios"]
    mss = data["network_constants"]["effective_tcp_mss_bytes"]
    initcwnd = data["network_constants"]["tcp_initcwnd_bytes"]

    labels = [s["short_label"] for s in scenarios]
    ch_bytes = [s["client_hello_bytes"] for s in scenarios]
    sf_bytes = [s["server_first_flight_bytes"] for s in scenarios]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.8, 5.7), dpi=200)
    fig.patch.set_facecolor(C_PAPER)

    x = np.arange(len(labels))

    # Left: ClientHello vs 1 TCP Packet
    ch_colors = [C_SAFE if b <= mss else C_DANGER for b in ch_bytes]
    bars1 = ax1.bar(x, ch_bytes, color=ch_colors, alpha=0.84, width=0.56, edgecolor=C_INK, linewidth=1.2)
    ax1.axhline(mss, color=C_DANGER, linestyle="--", linewidth=1.7, label=f"1 TCP Packet Limit (MSS = {mss:,} B)")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=8.2, color=C_INK)
    ax1.set_ylabel("ClientHello Bytes", fontsize=9.8, color=C_MUTED)
    ax1.set_title("Flight 1: TLS 1.3 ClientHello\n(Legacy Middlebox 1-Packet Trap)", fontname=SERIF, fontsize=11.3, fontweight="bold", color=C_INK, pad=10)
    ax1.set_ylim(0, max(ch_bytes) * 1.30)
    style_editorial_axes(ax1, "y")
    ax1.legend(loc="upper left", frameon=True, facecolor=C_DANGER_BG, edgecolor=C_DANGER, fontsize=8.4)

    for bar, b in zip(bars1, ch_bytes):
        tag = "1 pkt" if b <= mss else "2 pkts!"
        ax1.text(
            bar.get_x() + bar.get_width() / 2,
            b + 42,
            f"{b:,} B\n({tag})",
            ha="center",
            va="bottom",
            fontsize=8.2,
            fontweight="bold",
            color=C_DANGER if b > mss else C_INK,
        )

    # Right: Server First Flight vs TCP initcwnd
    sf_colors = [C_SAFE if b <= initcwnd else C_DANGER for b in sf_bytes]
    bars2 = ax2.bar(x, sf_bytes, color=sf_colors, alpha=0.84, width=0.56, edgecolor=C_INK, linewidth=1.2)
    ax2.axhline(initcwnd, color=C_DANGER, linestyle="--", linewidth=1.7, label=f"TCP initcwnd Limit (10 MSS = {initcwnd:,} B)")
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, fontsize=8.2, color=C_INK)
    ax2.set_ylabel("Server First Flight Bytes", fontsize=9.8, color=C_MUTED)
    ax2.set_title("Flight 2: ServerHello + Cert Chain + Verify\n(TCP initcwnd +1 RTT Cliff)", fontname=SERIF, fontsize=11.3, fontweight="bold", color=C_INK, pad=10)
    ax2.set_ylim(0, max(sf_bytes) * 1.24)
    style_editorial_axes(ax2, "y")
    ax2.legend(loc="upper left", frameon=True, facecolor=C_DANGER_BG, edgecolor=C_DANGER, fontsize=8.4)

    for bar, b in zip(bars2, sf_bytes):
        tag = "+1 RTT!" if b > initcwnd else "0 extra RTT"
        ax2.text(
            bar.get_x() + bar.get_width() / 2,
            b + 400,
            f"{b/1000:.1f} KB\n({tag})",
            ha="center",
            va="bottom",
            fontsize=8.2,
            fontweight="bold",
            color=C_DANGER if b > initcwnd else C_INK,
        )

    fig.suptitle(
        'Experiment 2 ("The First Failure"): Where Post-Quantum TLS 1.3 Hits Real Network Ceilings',
        fontname=SERIF,
        fontsize=13.0,
        fontweight="bold",
        color=C_INK,
        y=0.975,
    )
    plt.tight_layout(rect=[0.01, 0.02, 0.99, 0.92])
    fig.savefig(RESULTS_DIR / "chart2_tls_handshake_mtu_initcwnd.png", dpi=200, facecolor=C_PAPER)
    plt.close(fig)


def make_chart3_cbom_triage() -> None:
    data = json.loads((RESULTS_DIR / "exp3_cbom.json").read_text(encoding="utf-8"))
    summary = data["bucket_summary"]

    ordered = [
        ("Bucket A: Broken Classical Debt", "Bucket A:\nBroken Classical Debt\n(Fix Now, Not PQC)", C_DANGER),
        ("Bucket B: Quantum-Resilient Workhorses", "Bucket B:\nQuantum-Resilient\n(AES-256 / SHA-384)", C_SAFE),
        ("Bucket C: Shor Blast Radius", "Bucket C:\nShor Blast Radius\n(RSA + ECC Targets)", C_ERA2),
        ("Bucket D: PQC / Hybrid Ready", "Bucket D:\nPQC / Hybrid Pilot\n(X25519MLKEM768)", C_HYBRID),
    ]

    labels = [o[1] for o in ordered]
    counts = [summary.get(o[0], 0) for o in ordered]
    colors = [o[2] for o in ordered]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.6, 5.4), dpi=200, gridspec_kw={"width_ratios": [1.1, 1.25]})
    fig.patch.set_facecolor(C_PAPER)

    bars = ax1.bar(labels, counts, color=colors, alpha=0.84, width=0.54, edgecolor=C_INK, linewidth=1.2)
    ax1.set_title("Sample Enterprise CBOM Triage\n(14 Scanned Certs, Keys & Services)", fontname=SERIF, fontsize=11.3, fontweight="bold", color=C_INK, pad=10)
    ax1.set_ylabel("Number of Cryptographic Assets", fontsize=9.8, color=C_MUTED)
    ax1.set_ylim(0, max(counts) + 2)
    style_editorial_axes(ax1, "y")
    ax1.tick_params(axis="x", labelsize=8.3)

    for bar, c in zip(bars, counts):
        ax1.text(
            bar.get_x() + bar.get_width() / 2,
            c + 0.2,
            f"{c} {'asset' if c == 1 else 'assets'}",
            ha="center",
            va="bottom",
            fontsize=9.3,
            fontweight="bold",
            color=C_INK,
        )

    # Panel B: Mosca's Theorem Breakdown for Bucket C
    bucket_c = [e for e in data["cbom"] if e["bucket"] == "Bucket C: Shor Blast Radius"]
    horizon = data["assumed_quantum_horizon_years"]
    c_labels = [e["asset"].split(" ")[0].replace("_pkcs8.key", " (key)").replace(".pem", " (cert)") for e in bucket_c]
    c_totals = [e["mosca_total_years"] for e in bucket_c]
    c_colors = [C_DANGER if t > horizon else C_ERA3 for t in c_totals]

    y = np.arange(len(c_labels))
    bars2 = ax2.barh(y, c_totals, color=c_colors, alpha=0.84, height=0.56, edgecolor=C_INK, linewidth=1.2)
    ax2.axvline(horizon, color=C_INK, linestyle="--", linewidth=1.6, label=f"Planning Quantum Horizon ({horizon} yrs)")
    ax2.set_yticks(y)
    ax2.set_yticklabels(c_labels, fontsize=8.4, color=C_INK)
    ax2.invert_yaxis()
    ax2.set_xlabel("Mosca Sum: Data Shelf-Life + Migration Time (Years)", fontsize=9.6, color=C_MUTED)
    ax2.set_title("Prioritizing Bucket C via Mosca's Theorem\n(Terracotta = Harvest-Now-Decrypt-Later Exposed)", fontname=SERIF, fontsize=11.3, fontweight="bold", color=C_INK, pad=10)
    ax2.set_xlim(0, max(c_totals) + 3.4)
    style_editorial_axes(ax2, "x")
    ax2.legend(loc="lower right", frameon=True, facecolor=C_PAPER, edgecolor=C_INK, fontsize=8.4)

    for bar, t in zip(bars2, c_totals):
        status = "ACT NOW" if t > horizon else "ROADMAP"
        ax2.text(
            bar.get_width() + 0.28,
            bar.get_y() + bar.get_height() / 2,
            f"{t} yrs ({status})",
            va="center",
            fontsize=8.4,
            fontweight="bold",
            color=C_DANGER if t > horizon else C_ERA3,
        )

    fig.suptitle(
        "Experiment 3 (CBOM Triage): Don't Boil the Ocean — Separate Legacy Debt, Safe Workhorses & Shor Targets",
        fontname=SERIF,
        fontsize=12.6,
        fontweight="bold",
        color=C_INK,
        y=0.975,
    )
    plt.tight_layout(rect=[0.01, 0.02, 0.99, 0.92])
    fig.savefig(RESULTS_DIR / "chart3_cbom_triage_summary.png", dpi=200, facecolor=C_PAPER)
    plt.close(fig)


def main() -> None:
    make_chart1_size_explosion()
    make_chart2_tls_failure()
    make_chart3_cbom_triage()
    print("Generated 3 editorial ink-and-wash charts in experiments/results/:")
    for p in sorted(RESULTS_DIR.glob("chart*.png")):
        print(f"  - {p.name} ({p.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
