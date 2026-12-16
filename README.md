# Post-Quantum Cryptography Field Guide & Experiment Lab

> **Bridging the comprehension gap between the boardroom and the engineering floor during the Post-Quantum Cryptography (PQC) migration.**  
> *By Muhuji Mshana*

Headlines scream that *"AI is cracking RSA."* Finance teams are seeing 2027 PQC hardware budgets without knowing why. Procurement is drowning in *"Quantum-Safe"* vendor pitch decks. Meanwhile, senior engineering leaders and staff security engineers are suddenly asked to deliver a dated migration roadmap without breaking production firewalls, load balancers, or reverse proxies.

This repository is the open-source companion to the **two-altitude Medium blog series**—containing the **reproducible Python experiment lab (`SimA → SimB → SimC`, no C-compiler installation required)**, **1-page printable role cheat sheets**, and **master primary references** behind every byte count and chart in the articles.

---

## Start Here: Choose Your Role & Toolkit

| Audience | Companion Articles (On Medium) | Printable Cheat Sheets & Repo Assets |
| :--- | :--- | :--- |
| **Executives, Finance, Procurement & Non-Crypto Readers** *(Frank, Janet & Andrew)* | [**Part 1:** *Why "AI Cracking RSA" Is Filling Your Feed—And What Frank, Janet, and Andrew Actually Need to Know*](https://medium.com/@maloya86/why-ai-cracking-rsa-is-filling-your-feed-and-what-frank-janet-and-andrew-actually-need-to-3c7e3047bdc4) | [Frank's 2027 Budget Decoder](./cheatsheets/frank-2027-budget-decoder.md) · [Janet's Vendor RFP Checklist](./cheatsheets/janet-vendor-rfp-checklist.md) |
| **Engineering Directors, AppSec Leads & Senior Staff Engineers** *(Bob, Alice & Mallory)* | [**Part 2:** *Hey Bob, Alice & Mallory — A Level-300 Systems Guide to the Post-Quantum Infrastructure Shockwave*](https://medium.com/@maloya86/hey-bob-alice-mallory-a-level-300-systems-guide-to-the-post-quantum-infrastructure-shockwave-06dfa7c00ee9) | [Bob, Alice & Mallory's PQC Triage & Architecture Quick Reference](./cheatsheets/bob-alice-pqc-triage-matrix.md) |
| **Hands-On Lab (`SimA → SimB → SimC`)** | — | **[Experiment Lab Guide (`experiments/`)](./experiments/README.md)** — Live OpenSSL + NIST FIPS 203 (`ML-KEM`) & FIPS 204 (`ML-DSA`) Python scripts |
| **References & Original Proof** | — | **[Master References & Lab Provenance](./REFERENCES.md)** — Verified NIST FIPS/IR DOIs, IETF RFCs & papers |

---

## Headline Numbers Measured Live in This Repo

All results below are produced directly by [`experiments/`](./experiments/README.md) on real OpenSSL classical keys and NIST FIPS 203 / 204 implementations:

- **36.5× Key-Exchange Wire Jump:** Moving from Era 2 `X25519` (`64 B`) to Hybrid TLS 1.3 `X25519MLKEM768` (`2,336 B`).
- **54.8× Signature Wire Jump:** Moving from Era 2 `Ed25519` (`96 B`) to NIST `ML-DSA-65` (`5,261 B`; **38.4×** vs. `ECDSA P-256`).
- **The 1-Packet Legacy Firewall Cliff:** Enabling hybrid `X25519MLKEM768` swells a TLS 1.3 `ClientHello` from `522 B` (1 TCP packet) to **`1,706 B` (2 TCP segments)**—tripping legacy middleboxes that assume SNI lives inside packet #1.
- **The TCP `initcwnd` Cliff:** A 3-cert enterprise `ML-DSA-65` server flight hits **`21.4 KB` (15 TCP segments)**, blowing past the standard `14,480 B` (10 MSS) `initcwnd` ceiling and adding `+1 RTT` unless chains are flattened or compressed.

![The 3-Era Size Explosion](./experiments/results/chart1_three_eras_size_explosion.png)

---

## Reproduce Every Experiment in Under 5 Minutes

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements.txt

python experiments/exp1_era_benchmark.py
python experiments/exp2_tls_mtu_failure.py
python experiments/exp3_cbom_triage.py
python experiments/generate_charts.py
```

All raw JSON outputs, diagnostic reports, and 200 DPI PNG charts land in [`experiments/results/`](./experiments/results/).

