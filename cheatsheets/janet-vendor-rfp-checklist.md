# Janet's Procurement & Vendor PQC RFP Litmus Test

> **Audience:** Procurement, Vendor Risk Management (VRM), Legal, and Third-Party Security Reviewers  
> **Companion to:** *Part 1 — Why "AI Cracking RSA" Is Filling Your Feed (And What Frank, Janet, and Andrew Actually Need to Know)*

---

## 1. Spotting "Quantum-Safe" Marketing Fluff in 60 Seconds

Every second SaaS pitch deck now has a *"Quantum-Ready"* or *"Military-Grade Encryption"* badge on slide 14. Use this quick translation table during vendor reviews:

| What the Vendor Pitch Says | What Janet Should Ask Back | Green Flag vs. Red Flag |
| :--- | :--- | :--- |
| *"We use military-grade AES-256 encryption, so we're quantum-safe."* | *"Great—that covers bulk data (Box 1). What protects your **key exchange and digital signatures (Box 2)**?"* | **Red Flag:** Hiding behind AES-256 while ignoring RSA/ECC key exchange and X.509 certificates. |
| *"We already modernized off RSA to Elliptic Curves (ECC)."* | *"ECC falls to the exact same quantum algorithm (Shor's) as RSA. What is your dated plan for **ML-KEM** and **ML-DSA**?"* | **Green Flag:** Acknowledges ECC is Era 2 (quantum-vulnerable) and provides a NIST FIPS 203/204 roadmap. |
| *"Don't worry—we rotate our encryption keys every 90 days."* | *"Key rotation changes the **key** (teeth), not the underlying **cipher** (lock design) or **X.509 certificates**. When are you migrating off RSA/ECC algorithms?"* | **Red Flag:** Confusing routine key hygiene with Post-Quantum cipher and certificate migration. |
| *"We offer Quantum Cryptography / QKD."* | *"Are you shipping NIST-standardized **PQC software algorithms**, or proprietary laser/fiber hardware?"* | **Red Flag:** Conflating QKD hardware with enterprise PQC software migration. |
| *"Our proprietary post-quantum algorithm is unbreakable."* | *"Are you implementing **NIST-standardized FIPS 203/204/205** via vetted libraries, or custom math?"* | **Red Flag:** Never sign a 5-year contract for "custom" or unstandardized PQC math. |

---

## 2. Five Mandatory Questions for Every 2027–2028 RFP & Renewal

Copy-paste these directly into vendor security questionnaires before locking into any multi-year agreement:

1. **Cryptographic Bill of Materials (CBOM):**  
   *Can you provide a current inventory (or CBOM) of the asymmetric algorithms (RSA, DH, ECDSA, ECDH, Ed25519) used across your TLS endpoints, APIs, mobile SDKs, code signing, and PKCS/X.509 certificates?*
2. **NIST Standards Alignment:**  
   *What is your dated roadmap (by quarter/year) for supporting NIST-standardized PQC: **FIPS 203 (ML-KEM)** for key establishment and **FIPS 204 (ML-DSA)** or **FIPS 205 (SLH-DSA)** for digital signatures?*
3. **Hybrid Transition Support:**  
   *Do you support (or plan to support) **hybrid key exchange** (e.g., `X25519MLKEM768` in TLS 1.3) so we are protected against both future quantum computers and any unforeseen flaws in newly deployed lattice implementations?*
4. **Crypto-Agility (No Hardcoded Algorithms):**  
   *Can cryptographic algorithms, key sizes, and certificate chains be updated via configuration or standard software updates—without requiring a forklift hardware swap or breaking API contracts?*
5. **Hardware & Legacy Constraints:**  
   *Do your cloud endpoints, appliances, or HSM integrations handle the **20×–50× larger key and signature payloads** of ML-KEM/ML-DSA without dropping fragmented TLS handshakes or failing certificate-size limits?*

---

## 3. Sample Contract Clause Language (Starter Template for Legal Review)

> **Cryptographic Agility & Post-Quantum Transition:**  
> *Vendor shall maintain cryptographic agility across all Covered Services such that cryptographic primitives (including key establishment, digital signatures, and certificate formats) can be migrated without material service disruption or undocumented hardware replacement fees. Upon Customer's written request (no more than annually), Vendor shall provide an updated Cryptographic Bill of Materials (CBOM) summary and a dated migration roadmap aligned with NIST Post-Quantum Cryptography standards (FIPS 203, FIPS 204, FIPS 205, and successor standards).*

---

*Part of the [Crypto & PQC Community Guide & Experiment Lab](../README.md) by Muhuji Mshana.*
