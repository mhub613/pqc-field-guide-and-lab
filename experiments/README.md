# Hands-On PQC Experiment Lab (`SimA â†’ SimB â†’ SimC`)

Every number, byte count, TLS fragmentation cliff, and CBOM triage table in Parts 1 and 2 of the blog series comes directly from running the scripts in this folder. No black-box vendor slidewareâ€”just reproducible Python code you can inspect, break, and extend.

## Quickstart (30 Seconds â€” Zero C Compilation Required)

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements.txt
```

Run the full progression (`SimA â†’ SimB â†’ SimC`) and regenerate all charts:

```bash
python experiments/exp1_era_benchmark.py
python experiments/exp2_tls_mtu_failure.py
python experiments/exp3_cbom_triage.py
python experiments/generate_charts.py
python experiments/generate_algorithm_visuals.py
```

---

## What Each Experiment Proves

| Step | Script | What It Does | Real-World Takeaway |
| :--- | :--- | :--- | :--- |
| **SimA** | `exp1_era_benchmark.py` | Live-executes Era 1 (`RSA-2048/4096`), Era 2 (`ECDH/ECDSA P-256`, `X25519`, `Ed25519`), and Era 3 (`ML-KEM-512/768/1024`, `ML-DSA-44/65/87`, and Hybrid `X25519MLKEM768` via HKDF-SHA256). | Shows the exact wire explosion: **36.5Ã—** larger key exchange (`X25519MLKEM768` vs `X25519`) and **54.8Ã—** larger signature payloads (`ML-DSA-65` vs `Ed25519`). |
| **SimB** | `exp2_tls_mtu_failure.py` | Generates real X.509 certificate chains and models TLS 1.3 `ClientHello` and `ServerHello + Certificate Chain` flights against standard Ethernet **TCP MSS (1,448 B)** and **TCP `initcwnd` (14,480 B)**. | Demonstrates **"The First Failure"**: hybrid `ClientHello` (1,706 B) splits across 2 TCP packets (tripping legacy middleboxes), and a 3-cert `ML-DSA-65` chain (21.4 KB server flight) breaches `initcwnd` (+1 RTT stall). |
| **SimC** | `exp3_cbom_triage.py` | Mints a realistic sample enterprise stack (`sample_enterprise_stack/`) of real PEM X.509 certs, PKCS#8 keys, a hybrid pilot config, and service manifests, then parses them into a CycloneDX-style CBOM with **4-Bucket Triage** and **Mosca's Theorem** scoring. | Proves you don't need to panic or boil the ocean: separates already-broken classical debt (`RSA-1024`, `3DES`, `MD5/SHA-1`) from safe workhorses (`AES-256`, `SHA-384`) and HNDL-exposed RSA/ECC targets. |
| **Charts** | `generate_charts.py` | Renders all three live JSON outputs into publication-ready 200 DPI PNGs under `experiments/results/`. | Ready to drop straight into Substack, Medium, LinkedIn carousels, and executive decks. |

