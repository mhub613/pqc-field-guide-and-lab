# References, Primary Standards & Original Proof

> *"Show your receipts."* Every claim in this repositoryâ€”across **Part 1 (Frank, Janet & Andrew)**, **Part 2 (Bob, Alice & Mallory)**, the **printable cheat sheets**â€”is backed by either an authoritative primary standard/paper below or an original, reproducible experiment you can run yourself in [`experiments/`](./experiments/README.md).

---

## 1. Original Experimental Proof & Reproducible Artifacts (By Muhuji Mshana)

All byte-size multipliers, TLS 1.3 packet fragmentation cliffs, CBOM triage breakdowns, and figures in this project were generated live from the open-source scripts in this repository:

| Experiment / Script | What It Measures or Generates | Reproducible Output |
| :--- | :--- | :--- |
| **[`experiments/exp1_era_benchmark.py`](./experiments/exp1_era_benchmark.py)** (`SimA`) | Live execution of `RSA-2048/4096`, `ECDH/ECDSA P-256`, `X25519`, `Ed25519`, `ML-KEM-512/768/1024`, `ML-DSA-44/65/87`, and Hybrid `X25519MLKEM768` (HKDF-SHA256). | [`exp1_era_benchmark.json`](./experiments/results/exp1_era_benchmark.json) Â· [`exp1_summary.txt`](./experiments/results/exp1_summary.txt) |
| **[`experiments/exp2_tls_mtu_failure.py`](./experiments/exp2_tls_mtu_failure.py)** (`SimB`) | Mints real DER X.509 certificate chains and stress-tests TLS 1.3 `ClientHello` and `ServerHello + Cert Chain` flights against TCP MSS (`1,448 B`) and `initcwnd` (`14,480 B`). | [`exp2_tls_mtu_failure.json`](./experiments/results/exp2_tls_mtu_failure.json) Â· [`exp2_tls_report.txt`](./experiments/results/exp2_tls_report.txt) |
| **[`experiments/exp3_cbom_triage.py`](./experiments/exp3_cbom_triage.py)** (`SimC`) | Generates 14 realistic enterprise cryptographic artifacts (PEM certs, PKCS#8 keys, hybrid pilot, service configs) and classifies them into Buckets Aâ€“D with Mosca's Theorem scoring. | [`exp3_cbom.json`](./experiments/results/exp3_cbom.json) Â· [`exp3_triage_report.txt`](./experiments/results/exp3_triage_report.txt) |
| **[`experiments/generate_charts.py`](./experiments/generate_charts.py)** | Renders live JSON outputs into 3 editorial 200 DPI PNG charts. | `experiments/results/chart1..3.png` |

**Open-Source Cryptographic Libraries Used in Our Lab:**
- Python [`cryptography`](https://cryptography.io/) (backed by OpenSSL 3.5+ for classical RSA, ECDSA/ECDH, X25519, Ed25519, X.509, PKCS#8, and HKDF)
- [`kyber-py`](https://github.com/GiacomoPope/kyber-py) (pure-Python NIST FIPS 203 ML-KEM implementation)
- [`dilithium-py`](https://github.com/GiacomoPope/dilithium-py) (pure-Python NIST FIPS 204 ML-DSA implementation)

---

## 2. NIST Post-Quantum Cryptography Standards & Migration Timelines

- **NIST FIPS 203 (August 2024):** *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM).* [csrc.nist.gov/pubs/fips/203/final](https://csrc.nist.gov/pubs/fips/203/final) Â· DOI: [10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203)
- **NIST FIPS 204 (August 2024):** *Module-Lattice-Based Digital Signature Standard (ML-DSA).* [csrc.nist.gov/pubs/fips/204/final](https://csrc.nist.gov/pubs/fips/204/final) Â· DOI: [10.6028/NIST.FIPS.204](https://doi.org/10.6028/NIST.FIPS.204)
- **NIST FIPS 205 (August 2024):** *Stateless Hash-Based Digital Signature Standard (SLH-DSA).* [csrc.nist.gov/pubs/fips/205/final](https://csrc.nist.gov/pubs/fips/205/final) Â· DOI: [10.6028/NIST.FIPS.205](https://doi.org/10.6028/NIST.FIPS.205)
- **NIST IR 8545:** *Status Report on the Fourth Round of the NIST Post-Quantum Cryptography Standardization Process* (selecting **HQC** as a code-based non-lattice KEM backup). [csrc.nist.gov/pubs/nistir/8545/final](https://csrc.nist.gov/pubs/nistir/8545/final)
- **NIST IR 8547 (Finalized October 2026):** Moody, D., Perlner, R., Robinson, A., Regenscheid, A., & Cooper, D. *Transition to Post-Quantum Cryptography Standards* (sets **2030** deprecation and **2035** disallowance milestones for RSA, ECC, and Ed25519). DOI: [10.6028/NIST.IR.8547](https://doi.org/10.6028/NIST.IR.8547)

---

## 3. Foundational Theoretical Computer Science & Quantum Research

- **Shor, P. W. (1997):** *"Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer."* *SIAM Journal on Computing*, Vol. 26, No. 5, pp. 1484â€“1509. DOI: [10.1137/S0097539795293172](https://doi.org/10.1137/S0097539795293172)
- **Grover, L. K. (1996):** *"A Fast Quantum Mechanical Algorithm for Database Search."* *Proceedings of the 28th Annual ACM Symposium on Theory of Computing (STOC '96)*, pp. 212â€“219. DOI: [10.1145/237814.237866](https://doi.org/10.1145/237814.237866)
- **Regev, O. (2005 / 2009):** *"On Lattices, Learning with Errors, Random Linear Codes, and Cryptography."* *Journal of the ACM*, Vol. 56, No. 6, Article 34 (originally STOC '05). DOI: [10.1145/1568318.1568324](https://doi.org/10.1145/1568318.1568324)
- **Mosca, M. (2018):** *"Cybersecurity in an Era with Quantum Computers: Will We Be Ready?"* *IEEE Security & Privacy*, Vol. 16, Issue 5, pp. 38â€“41. DOI: [10.1109/MSP.2018.3761723](https://doi.org/10.1109/MSP.2018.3761723)
- **Bausch, J., Senior, A. W., Heras, F. J. H., et al. (Google DeepMind & Google Quantum AI, November 2024):** *"Learning high-accuracy error decoding for quantum processors"* (*AlphaQubit*). *Nature*, Vol. 635, pp. 834â€“840. DOI: [10.1038/s41586-024-08148-8](https://doi.org/10.1038/s41586-024-08148-8)
- **Gidney, C. (May 2025):** *"How to factor 2048 bit RSA integers with less than a million noisy qubits."* [arXiv:2505.15917](https://arxiv.org/abs/2505.15917) *(Following Gidney & EkerÃ¥, 2019, `arXiv:1905.09749`.)*
- **September 2026 Classical RSA Factoring Milestones (RSA-260 & RSA-896):** AI-assisted GPU engineering pushed classical General Number Field Sieve (GNFS) records past 2020's **RSA-250 (829-bit)** mark to **RSA-260 (862 bits)** (Eric Lu / Cognition, Sept 3, 2026) and **RSA-896 (896 bits)** (Stephen Weis, Sept 19, 2026), while leaving production **RSA-2048/4096** keys unbroken classically.

---

## 4. Internet Protocols, PKI Containers, Hardware Security & Supply Chain Specs

- **IETF RFC 8446 (2018):** *The Transport Layer Security (TLS) Protocol Version 1.3.* [datatracker.ietf.org/doc/html/rfc8446](https://datatracker.ietf.org/doc/html/rfc8446)
- **IETF RFC 8879 (2020):** *TLS Certificate Compression.* [datatracker.ietf.org/doc/html/rfc8879](https://datatracker.ietf.org/doc/html/rfc8879)
- **IETF TLS Working Group (`draft-ietf-tls-ecdhe-mlkem`):** *Post-Quantum Hybrid ECDHE-MLKEM Key Agreement for TLSv1.3* (standardizing `X25519MLKEM768`). [datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)
- **IETF LAMPS Working Group:** *Limited Additional Mechanisms for PKIX and S/MIME* (X.509v3 certificates, CMS, and PKCS#8 private-key encodings for ML-KEM, ML-DSA, and SLH-DSA). [datatracker.ietf.org/wg/lamps/documents/](https://datatracker.ietf.org/wg/lamps/documents/)
- **OASIS PKCS #11 v3.2:** *Cryptographic Token Interface Specification* (adds `CKM_ML_KEM`, `CKM_ML_DSA`, `C_EncapsulateKey`, `C_DecapsulateKey` for HSMs). [oasis-open.org/committees/pkcs11](https://www.oasis-open.org/committees/tc_home.php?wg_abbrev=pkcs11)
- **OWASP CycloneDX (ECMA-424):** *Cryptographic Bill of Materials (CBOM) Specification.* [cyclonedx.org/capabilities/cbom/](https://cyclonedx.org/capabilities/cbom/)
- **Cloudflare Research / Engineering:** Post-quantum TLS 1.3 deployment telemetry, `ClientHello` multi-packet fragmentation, and middlebox ossification studies. [blog.cloudflare.com/tag/post-quantum/](https://blog.cloudflare.com/tag/post-quantum/)
- **IBM Think:** *"Types of Cryptography"* â€” high-level taxonomy reference for symmetric, asymmetric, hash, and post-quantum primitives. [ibm.com/think/topics/cryptography-types](https://www.ibm.com/think/topics/cryptography-types)
- **Sectigo:** *"What are the differences between RSA, DSA, and ECC encryption algorithms?"* â€” Industry overview confirming RSA's continued ubiquity across enterprise PKI alongside ECC's rapid adoption in modern web, mobile, and IoT deployments. [sectigo.com/blog/rsa-vs-dsa-vs-ecc-encryption](https://www.sectigo.com/blog/rsa-vs-dsa-vs-ecc-encryption)

