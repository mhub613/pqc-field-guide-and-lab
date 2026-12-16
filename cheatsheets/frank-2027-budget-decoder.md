# Frank's 2027 PQC Budget & Market-Noise Decoder

> **Audience:** Accounting, Finance, FP&A, Budget Approvers, and Everyday Tech Investors  
> **Companion to:** *Part 1 — Why "AI Cracking RSA" Is Filling Your Feed (And What Frank, Janet, and Andrew Actually Need to Know)*

---

## 1. The 30-Second Sanity Check (When Headlines Move the Market)

Next time a headline screams *"AI Cracks Encryption!"* or *"Quantum Breakthrough Breaks RSA!"*, run it through this 3-question filter before touching your portfolio—or panicking over an IT budget deck:

| Question to Ask | What It Usually Means | Real Impact |
| :--- | :--- | :--- |
| **1. Did it break *Asymmetric* locks (RSA/ECC) or *Symmetric* vaults (AES)?** | Almost every quantum headline targets **Box 2 (RSA / ECC)**—the key-exchange courier and digital wax seal. **Box 1 (AES-256)** and **Box 3 (SHA-384/512)** remain strong. | Expected. Already planned for via NIST Post-Quantum Cryptography (PQC). |
| **2. Is it *AI factoring huge numbers directly*, or *AI improving quantum hardware*?** | Machine learning is helping quantum computers correct errors with fewer qubits—*compressing the arrival timeline*, not magically solving `P = NP` on a laptop tonight. | Timeline pressure is real (see **Harvest Now, Decrypt Later**), not an overnight apocalypse. |
| **3. Is a vendor pitching *PQC* (math) or *QKD* (quantum laser hardware)?** | **PQC** (ML-KEM / ML-DSA) is a software/math upgrade that runs on normal servers. **QKD** requires specialized lasers and fiber optics. | 99% of enterprise budgets belong in **PQC**, not exotic quantum hardware. |

---

## 2. Quick Glossary: Cipher vs. Key vs. Certificate (Don't Let Jargon Blur the Budget)

- **Cipher / Algorithm** *(The Lock Mechanism — e.g., `AES-256`, `RSA`, `ECC`, `ML-KEM`):* The math design itself. Bulk ciphers (`AES-256`) stay; asymmetric ciphers (`RSA`, `ECC`) must be replaced.
- **Key** *(The Teeth Cut Into the Key):* The unique secret string fitting that lock (stored in keystores/HSMs). **Rotating keys does NOT make an RSA or ECC lock quantum-safe.**
- **Certificate** *(The Notarized Passport — `X.509`):* Proves a public key belongs to a real company/server and carries a trusted authority's signature. Upgrading certificates to `ML-DSA` enlarges every cert in the chain, driving network and hardware refresh costs.

---

## 3. Why This Isn't a "Free Software Patch" (Where the 2027–2028 Money Actually Goes)

When IT asks for multi-year capital and operating budget—even though your banking app looks completely fine today—here is what you are actually funding:

1. **Discovery & Inventory (CBOM — Cryptographic Bill of Materials):**  
   You cannot replace locks you cannot find. Most organizations have decades of certificates, API keys, VPNs, and signing keys scattered across cloud, SaaS, and legacy servers. *Fund visibility first.*
2. **Legacy Hardware & HSM Replacements (CapEx):**  
   Lattice-based PQC keys (ML-KEM / ML-DSA) are **20× to 50× larger** than sleek Elliptic Curve (ECC) keys. Older Hardware Security Modules (HSMs), firewalls, load balancers, and embedded devices often cannot run lattice math or choke on larger handshake packets.
3. **Network, Compute & Testing Overhead (OpEx):**  
   Larger keys and certificate chains mean heavier TLS handshakes, extra bandwidth at scale, dual-running **hybrid cryptography** during transition years, and regression testing across vendor APIs.
4. **Data Shelf-Life Protection (Mosca's Theorem):**  
   $$\text{If } (\text{Migration Time}) + (\text{Data Shelf-Life}) > (\text{Quantum Arrival Time}), \text{ you are already exposed.}$$
   Adversaries can record encrypted traffic *today* and decrypt it years from now (**Harvest Now, Decrypt Later**). If financial records, IP, or customer data must stay confidential for 7–10 years, waiting until quantum computers arrive is already too late.

---

## 4. Four Smart Questions Frank Should Ask Before Signing Off on a 2027 PQC Budget

1. **"Show me the inventory first."** — *Have we mapped where RSA and ECC actually live (our CBOM), or are we buying tools blind?*
2. **"Separate legacy hygiene from PQC migration."** — *How much of this request is fixing already-broken classical debt (3DES, SHA-1, expired certs) vs. true PQC upgrades?*
3. **"Are we migrating in phases by data shelf-life?"** — *Are we prioritizing long-lived secrets, external TLS/VPNs, and customer-facing signing pipelines first, rather than boiling the ocean?*
4. **"Are we buying crypto-agility?"** — *Will this new hardware/software let us swap algorithms via configuration later, or are we hardcoding ourselves into another 10-year trap?*

---

*Part of the [Crypto & PQC Community Guide & Experiment Lab](../README.md) by Muhuji Mshana.*
