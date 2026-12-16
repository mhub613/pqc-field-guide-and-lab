# Bob, Alice & Mallory's Level-300 PQC Triage & Architecture Quick Reference

> **Audience:** Engineering Directors, AppSec Leads, Principal & Senior Staff Engineers, Security Architects  
> **Companion to:** *Part 2 — Hey Bob, Alice & Mallory: A Level-300 Systems Guide to the Post-Quantum Infrastructure Shockwave*

---

## 1. The 4-Bucket Codebase Triage Matrix (Stop Treating Every Crypto Ticket Equally)

| Bucket | Primitives Found in CBOM | Quantum Reality | Action Plan |
| :--- | :--- | :--- | :--- |
| **Bucket A: Broken Classical Debt** | `RSA-1024`, `3DES`, `DES`, `RC4`, `MD5`, `SHA-1` | Already classically broken today | **Fix now as standard hygiene.** Do *not* inflate Frank's PQC budget with old tech debt. |
| **Bucket B: Quantum-Resilient Workhorses** | `AES-256-GCM`, `ChaCha20-Poly1305`, `SHA-384/512`, `BLAKE3` | Grover gives only a quadratic speedup ($2^{256} \to 2^{128}$) | **Keep in place.** Upgrade any lingering `AES-128` on high-sensitivity long-term archives to `AES-256`. |
| **Bucket C: The Shor Blast Radius** | `RSA-2048/4096`, `DH`, `ECDH`, `X25519`, `ECDSA P-256/384`, `Ed25519` | **Broken by Shor's algorithm** (shared hidden repeating rhythm) | **Primary PQC migration target.** Remember: whether you stayed on RSA-2048 or upgraded to ECC, both sit on the same quantum fault line. Prioritize via Mosca's Theorem. |
| **Bucket D: NIST PQC & Hybrid Targets** | `ML-KEM-768` (FIPS 203), `ML-DSA-65` (FIPS 204), `SLH-DSA` (FIPS 205), `FN-DSA` (FIPS 206 draft), `HQC` (backup KEM), `X25519MLKEM768` | No known polynomial-time quantum attack | **Target state.** Deploy Hybrid KEM first for HNDL defense; stage signature/PKI upgrades carefully. |

---

## 2. Live-Measured Wire Footprint Reference (From `experiments/exp1_era_benchmark.py`)

| Algorithm | Role | Public Key (B) | Ciphertext / Sig (B) | Wire Total (B) | Multiplier vs. Era 2 |
| :--- | :--- | ---: | ---: | ---: | :---: |
| `X25519` | Key Exchange (Era 2) | 32 | 32 | **64** | 1.0× (baseline) |
| `ECDH P-256` | Key Exchange (Era 2) | 65 | 65 | **130** | 2.0× |
| `RSA-2048 (OAEP)` | Key Transport (Era 1) | 256 | 256 | **512** | 8.0× |
| `ML-KEM-768` (FIPS 203) | KEM (Era 3) | 1,184 | 1,088 | **2,272** | **35.5×** |
| `X25519MLKEM768` | Hybrid TLS 1.3 KEM | 1,216 | 1,120 | **2,336** | **36.5×** |
| `Ed25519` | Signature (Era 2) | 32 | 64 | **96** | 1.0× (baseline) |
| `ECDSA P-256` | Signature (Era 2) | 65 | 72 | **137** | 1.4× |
| `RSA-2048 (PSS)` | Signature (Era 1) | 256 | 256 | **512** | 5.3× |
| `ML-DSA-65` (FIPS 204) | Signature (Era 3) | 1,952 | 3,309 | **5,261** | **54.8×** |
| `SLH-DSA-SHA2-128s` (FIPS 205) | Hash-Based Sig Hedge | 32 | 7,856 | **7,888** | **82.2×** |

---

## 3. Where Production Plumbing Actually Breaks (`PKCS`, `X.509`, `TLS 1.3`)

- **TLS 1.3 `ClientHello` Fragmentation (The 1,448 B Cliff):**  
  Classical `X25519` ClientHello (~522 B) fits in **1 TCP packet**. Hybrid `X25519MLKEM768` jumps to **~1,706 B (2 TCP segments)**—tripping legacy DPI firewalls and load balancers that assume SNI lives inside packet #1. *Test every egress/ingress middlebox before flipping hybrid TLS globally.*
- **TLS 1.3 Server Flight & TCP `initcwnd` (The 14,480 B Cliff):**  
  A 2-cert `ECDSA P-256` server flight is ~1.0 KB; a 3-cert enterprise `ML-DSA-65` chain + `CertificateVerify` jumps to **~21.4 KB (15 TCP segments)**, blowing past `initcwnd` (10 MSS) and adding **+1 RTT** unless you flatten CA chains, enable RFC 8879 certificate compression, or plan for Merkle Tree Certificates.
- **PKCS & Container Blast Radius:**
  - **PKCS#1:** RSA-only; structurally obsolete for PQC.
  - **PKCS#8 / PKCS#12:** Must support new NIST OIDs and 2 KB–4 KB private keys (plus ML-KEM/ML-DSA seed-only vs. expanded-key encoding conventions!).
  - **PKCS#11 (HSMs):** Check HSM firmware v3.2+ support for `CKM_ML_KEM` / `CKM_ML_DSA` mechanisms and slot memory ceilings—older FIPS 140-2 appliances often cannot be firmware-patched.
  - **X.509v3 Chains & JWTs:** Audit fixed database columns (`VARCHAR(2048)`), HTTP header limits (`8 KB` proxies choking on ML-DSA-signed JWTs!), and OID parser tables.

---

## 4. Phased 4-Quarter Execution Playbook (To Hand Back to Andrew & Frank)

1. **Q1 — Visibility (CBOM):** Run automated crypto discovery across TLS endpoints, cert stores, PKCS#8/12 bundles, HSMs, and CI/CD signing keys (`experiments/exp3_cbom_triage.py`). Clean up Bucket A immediately.
2. **Q2 — Stop the Bleeding (HNDL Defense):** Enable hybrid `X25519MLKEM768` on external TLS 1.3 gateways and VPNs—starting with a canary to flush out legacy middlebox fragmentation bugs.
3. **Q3 — Vendor & HSM Gatekeeping:** Partner with Janet on vendor PQC clauses; confirm HSM PKCS#11 v3.2 roadmaps and firmware/hardware refresh cycles for Frank's 2027 CapEx plan.
4. **Q4 — Signatures & Crypto-Agility:** Pilot `ML-DSA-65` (or `SLH-DSA` for ultra-long-lived root/firmware signing) in non-production PKI, verify HTTP/JWT/DB column limits, and abstract crypto behind agile config interfaces.

---

*Part of the [Crypto & PQC Community Guide & Experiment Lab](../README.md) by Muhuji Mshana.*
