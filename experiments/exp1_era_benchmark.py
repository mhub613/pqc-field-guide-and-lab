"""
Experiment 1 (SimA): The 3-Era Reality Check
============================================
Measures real cryptographic artifact sizes (public keys, private keys, ciphertexts,
signatures, and total wire footprints) and execution timings across the three eras
of asymmetric cryptography:

  - Era 1 (Prime Factorization): RSA-2048, RSA-4096
  - Era 2 ("The Modern Trap" - Elliptic Curves): ECDH/ECDSA P-256, X25519, Ed25519
  - Era 3 (Noisy Lattices - NIST PQC): ML-KEM-512/768/1024 (FIPS 203),
    ML-DSA-44/65/87 (FIPS 204), and Hybrid X25519MLKEM768

All measurements are live-executed (classical via OpenSSL/cryptography, PQC via
pure-Python NIST FIPS 203/204 reference implementations kyber-py and dilithium-py).
Note: Because kyber-py and dilithium-py are pure Python while cryptography uses C/Rust
OpenSSL, byte sizes are exact wire/spec truth; timings are noted as implementation-bound
(C/OpenSSL vs pure Python) and kept transparent in the output.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
from kyber_py.ml_kem import ML_KEM_512, ML_KEM_768, ML_KEM_1024

RESULTS_DIR = Path(__file__).parent / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)


def bench_rsa_key_transport(bits: int) -> dict:
    t0 = time.perf_counter()
    priv = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    t_keygen = (time.perf_counter() - t0) * 1000

    pub = priv.public_key()
    pub_der = pub.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_pkcs8_der = priv.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    shared_secret = os.urandom(32)

    t0 = time.perf_counter()
    ct = pub.encrypt(
        shared_secret,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    t_enc = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    pt = priv.decrypt(
        ct,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    t_dec = (time.perf_counter() - t0) * 1000
    assert pt == shared_secret

    return {
        "name": f"RSA-{bits} (OAEP)",
        "era": "Era 1: Prime Factorization",
        "math_problem": "Integer Factorization (Z_n*)",
        "quantum_status": "Broken (Shor)",
        "public_key_bytes": bits // 8,
        "public_key_spki_der_bytes": len(pub_der),
        "private_key_pkcs8_der_bytes": len(priv_pkcs8_der),
        "ciphertext_or_share_bytes": len(ct),
        "wire_key_exchange_bytes": (bits // 8) + len(ct),
        "keygen_ms": round(t_keygen, 3),
        "encaps_ms": round(t_enc, 3),
        "decaps_ms": round(t_dec, 3),
        "implementation": "OpenSSL (C/ASM via cryptography)",
    }


def bench_ecdh_p256() -> dict:
    t0 = time.perf_counter()
    priv_a = ec.generate_private_key(ec.SECP256R1())
    t_keygen = (time.perf_counter() - t0) * 1000
    priv_b = ec.generate_private_key(ec.SECP256R1())

    pub_a_raw = priv_a.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    pub_a_spki = priv_a.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_a_pkcs8 = priv_a.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    t0 = time.perf_counter()
    ss_a = priv_a.exchange(ec.ECDH(), priv_b.public_key())
    t_exch = (time.perf_counter() - t0) * 1000
    ss_b = priv_b.exchange(ec.ECDH(), priv_a.public_key())
    assert ss_a == ss_b

    return {
        "name": "ECDH P-256",
        "era": "Era 2: Elliptic Curves (Modern Trap)",
        "math_problem": "ECDLP over E(F_p)",
        "quantum_status": "Broken (Shor)",
        "public_key_bytes": len(pub_a_raw),  # 65 B uncompressed SEC1 point
        "public_key_spki_der_bytes": len(pub_a_spki),
        "private_key_pkcs8_der_bytes": len(priv_a_pkcs8),
        "ciphertext_or_share_bytes": len(pub_a_raw),  # Peer ephemeral share
        "wire_key_exchange_bytes": len(pub_a_raw) * 2,
        "keygen_ms": round(t_keygen, 3),
        "encaps_ms": round(t_exch, 3),
        "decaps_ms": round(t_exch, 3),
        "implementation": "OpenSSL (C/ASM via cryptography)",
    }


def bench_x25519() -> dict:
    t0 = time.perf_counter()
    priv_a = x25519.X25519PrivateKey.generate()
    t_keygen = (time.perf_counter() - t0) * 1000
    priv_b = x25519.X25519PrivateKey.generate()

    pub_a_raw = priv_a.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    pub_a_spki = priv_a.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_a_pkcs8 = priv_a.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    t0 = time.perf_counter()
    ss_a = priv_a.exchange(priv_b.public_key())
    t_exch = (time.perf_counter() - t0) * 1000
    ss_b = priv_b.exchange(priv_a.public_key())
    assert ss_a == ss_b

    return {
        "name": "X25519",
        "era": "Era 2: Elliptic Curves (Modern Trap)",
        "math_problem": "ECDLP on Curve25519",
        "quantum_status": "Broken (Shor)",
        "public_key_bytes": len(pub_a_raw),  # 32 B
        "public_key_spki_der_bytes": len(pub_a_spki),
        "private_key_pkcs8_der_bytes": len(priv_a_pkcs8),
        "ciphertext_or_share_bytes": len(pub_a_raw),  # 32 B
        "wire_key_exchange_bytes": len(pub_a_raw) * 2,
        "keygen_ms": round(t_keygen, 3),
        "encaps_ms": round(t_exch, 3),
        "decaps_ms": round(t_exch, 3),
        "implementation": "OpenSSL (C/ASM via cryptography)",
    }


def bench_ml_kem(name: str, kem_obj) -> dict:
    t0 = time.perf_counter()
    ek, dk = kem_obj.keygen()
    t_keygen = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    ss_enc, ct = kem_obj.encaps(ek)
    t_enc = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    ss_dec = kem_obj.decaps(dk, ct)
    t_dec = (time.perf_counter() - t0) * 1000
    assert ss_enc == ss_dec

    return {
        "name": name,
        "era": "Era 3: Lattice Matrices (NIST FIPS 203)",
        "math_problem": "Module-LWE over Z_q[X]/(X^256+1)",
        "quantum_status": "Quantum-Resistant",
        "public_key_bytes": len(ek),
        "public_key_spki_der_bytes": len(ek) + 22,  # Standard ASN.1 SPKI header (~22 B)
        "private_key_pkcs8_der_bytes": len(dk),
        "ciphertext_or_share_bytes": len(ct),
        "wire_key_exchange_bytes": len(ek) + len(ct),
        "keygen_ms": round(t_keygen, 3),
        "encaps_ms": round(t_enc, 3),
        "decaps_ms": round(t_dec, 3),
        "implementation": "kyber-py (pure Python FIPS 203)",
    }


def bench_hybrid_x25519_mlkem768() -> dict:
    """Real hybrid key exchange: X25519 + ML-KEM-768 combined via HKDF-SHA256."""
    t0 = time.perf_counter()
    c_x_priv = x25519.X25519PrivateKey.generate()
    c_x_pub = c_x_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    ek, dk = ML_KEM_768.keygen()
    client_share = ek + c_x_pub  # IETF draft-ietf-tls-ecdhe-mlkem order: ML-KEM || X25519
    t_keygen = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    s_x_priv = x25519.X25519PrivateKey.generate()
    s_x_pub = s_x_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    ss_kem_s, ct = ML_KEM_768.encaps(ek)
    ss_x_s = s_x_priv.exchange(x25519.X25519PublicKey.from_public_bytes(c_x_pub))
    hybrid_secret_s = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=b"X25519MLKEM768-demo"
    ).derive(ss_kem_s + ss_x_s)
    server_share = ct + s_x_pub
    t_enc = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    ss_kem_c = ML_KEM_768.decaps(dk, ct)
    ss_x_c = c_x_priv.exchange(x25519.X25519PublicKey.from_public_bytes(s_x_pub))
    hybrid_secret_c = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=b"X25519MLKEM768-demo"
    ).derive(ss_kem_c + ss_x_c)
    t_dec = (time.perf_counter() - t0) * 1000

    assert hybrid_secret_s == hybrid_secret_c

    return {
        "name": "X25519MLKEM768 (Hybrid)",
        "era": "Era 2+3: Hybrid Transition (TLS 1.3)",
        "math_problem": "ECDLP + Module-LWE (Defense-in-Depth)",
        "quantum_status": "Quantum-Resistant (Hybrid)",
        "public_key_bytes": len(client_share),  # 1184 + 32 = 1216 B
        "public_key_spki_der_bytes": len(client_share),
        "private_key_pkcs8_der_bytes": len(dk) + 32,
        "ciphertext_or_share_bytes": len(server_share),  # 1088 + 32 = 1120 B
        "wire_key_exchange_bytes": len(client_share) + len(server_share),  # 2336 B
        "keygen_ms": round(t_keygen, 3),
        "encaps_ms": round(t_enc, 3),
        "decaps_ms": round(t_dec, 3),
        "implementation": "OpenSSL X25519 + kyber-py ML-KEM-768",
    }


def bench_rsa_sig(bits: int, message: bytes) -> dict:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    pub = priv.public_key()
    pub_spki = pub.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    priv_pkcs8 = priv.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    t0 = time.perf_counter()
    sig = priv.sign(
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256(),
    )
    t_sign = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    pub.verify(
        sig,
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256(),
    )
    t_verify = (time.perf_counter() - t0) * 1000

    return {
        "name": f"RSA-{bits} (PSS)",
        "era": "Era 1: Prime Factorization",
        "math_problem": "Integer Factorization (Z_n*)",
        "quantum_status": "Broken (Shor)",
        "public_key_bytes": bits // 8,
        "public_key_spki_der_bytes": len(pub_spki),
        "private_key_bytes": len(priv_pkcs8),
        "signature_bytes": len(sig),
        "wire_auth_bytes": (bits // 8) + len(sig),
        "sign_ms": round(t_sign, 3),
        "verify_ms": round(t_verify, 3),
        "implementation": "OpenSSL (C/ASM via cryptography)",
    }


def bench_ecdsa_p256(message: bytes) -> dict:
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    pub_raw = pub.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    pub_spki = pub.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    priv_pkcs8 = priv.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    t0 = time.perf_counter()
    sig = priv.sign(message, ec.ECDSA(hashes.SHA256()))
    t_sign = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    pub.verify(sig, message, ec.ECDSA(hashes.SHA256()))
    t_verify = (time.perf_counter() - t0) * 1000

    return {
        "name": "ECDSA P-256",
        "era": "Era 2: Elliptic Curves (Modern Trap)",
        "math_problem": "ECDLP over E(F_p)",
        "quantum_status": "Broken (Shor)",
        "public_key_bytes": len(pub_raw),  # 65 B raw uncompressed
        "public_key_spki_der_bytes": len(pub_spki),
        "private_key_bytes": len(priv_pkcs8),
        "signature_bytes": len(sig),  # ~70-72 B DER (64 B raw r||s)
        "wire_auth_bytes": len(pub_raw) + len(sig),
        "sign_ms": round(t_sign, 3),
        "verify_ms": round(t_verify, 3),
        "implementation": "OpenSSL (C/ASM via cryptography)",
    }


def bench_ed25519(message: bytes) -> dict:
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()
    pub_raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pub_spki = pub.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    priv_pkcs8 = priv.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    t0 = time.perf_counter()
    sig = priv.sign(message)
    t_sign = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    pub.verify(sig, message)
    t_verify = (time.perf_counter() - t0) * 1000

    return {
        "name": "Ed25519",
        "era": "Era 2: Elliptic Curves (Modern Trap)",
        "math_problem": "ECDLP on Edwards25519",
        "quantum_status": "Broken (Shor)",
        "public_key_bytes": len(pub_raw),  # 32 B
        "public_key_spki_der_bytes": len(pub_spki),
        "private_key_bytes": len(priv_pkcs8),
        "signature_bytes": len(sig),  # 64 B
        "wire_auth_bytes": len(pub_raw) + len(sig),  # 96 B!
        "sign_ms": round(t_sign, 3),
        "verify_ms": round(t_verify, 3),
        "implementation": "OpenSSL (C/ASM via cryptography)",
    }


def bench_ml_dsa(name: str, dsa_obj, message: bytes) -> dict:
    pk, sk = dsa_obj.keygen()

    t0 = time.perf_counter()
    sig = dsa_obj.sign(sk, message)
    t_sign = (time.perf_counter() - t0) * 1000

    t0 = time.perf_counter()
    ok = dsa_obj.verify(pk, message, sig)
    t_verify = (time.perf_counter() - t0) * 1000
    assert ok

    return {
        "name": name,
        "era": "Era 3: Lattice Matrices (NIST FIPS 204)",
        "math_problem": "Module-LWE / Module-SIS",
        "quantum_status": "Quantum-Resistant",
        "public_key_bytes": len(pk),
        "public_key_spki_der_bytes": len(pk) + 22,
        "private_key_bytes": len(sk),
        "signature_bytes": len(sig),
        "wire_auth_bytes": len(pk) + len(sig),
        "sign_ms": round(t_sign, 3),
        "verify_ms": round(t_verify, 3),
        "implementation": "dilithium-py (pure Python FIPS 204)",
    }


def main() -> None:
    sample_msg = b"PQC-Migration-Audit-Payload::2027-Budget-Approval::Order#4092"

    key_exchange = [
        bench_rsa_key_transport(2048),
        bench_rsa_key_transport(4096),
        bench_ecdh_p256(),
        bench_x25519(),
        bench_ml_kem("ML-KEM-512", ML_KEM_512),
        bench_ml_kem("ML-KEM-768", ML_KEM_768),
        bench_ml_kem("ML-KEM-1024", ML_KEM_1024),
        bench_hybrid_x25519_mlkem768(),
    ]

    signatures = [
        bench_rsa_sig(2048, sample_msg),
        bench_rsa_sig(4096, sample_msg),
        bench_ecdsa_p256(sample_msg),
        bench_ed25519(sample_msg),
        bench_ml_dsa("ML-DSA-44", ML_DSA_44, sample_msg),
        bench_ml_dsa("ML-DSA-65", ML_DSA_65, sample_msg),
        bench_ml_dsa("ML-DSA-87", ML_DSA_87, sample_msg),
    ]

    # Reference NIST specs for non-lattice / compact PQC signatures (not live-executed)
    nist_spec_references = [
        {
            "name": "SLH-DSA-SHA2-128s (FIPS 205)",
            "era": "Era 3: Stateless Hash-Based Hedge",
            "math_problem": "Hash Preimage / Collision Resistance",
            "quantum_status": "Quantum-Resistant (Conservative Hedge)",
            "public_key_bytes": 32,
            "signature_bytes": 7856,
            "wire_auth_bytes": 7888,
            "note": "NIST FIPS 205 spec constants (tiny public key, large signature)",
        },
        {
            "name": "FN-DSA-512 / FALCON (FIPS 206 draft)",
            "era": "Era 3: NTRU Lattice (Compact Sig)",
            "math_problem": "NTRU Lattice (SIS)",
            "quantum_status": "Quantum-Resistant",
            "public_key_bytes": 897,
            "signature_bytes": 666,
            "wire_auth_bytes": 1563,
            "note": "NIST FIPS 206 target constants (compact, requires floating-point FFT care)",
        },
        {
            "name": "HQC-128 (NIST Selected Backup KEM)",
            "era": "Era 3: Code-Based KEM Hedge",
            "math_problem": "Quasi-Cyclic Syndrome Decoding",
            "quantum_status": "Quantum-Resistant (Non-Lattice Backup)",
            "public_key_bytes": 2249,
            "ciphertext_or_share_bytes": 4481,
            "wire_key_exchange_bytes": 6730,
            "note": "NIST selected non-lattice KEM backup in case a lattice breakthrough ever emerges",
        },
    ]

    # Compute exact expansion multipliers against Era 2 baselines (X25519 & Ed25519 / ECDSA P-256)
    x25519_wire = next(x["wire_key_exchange_bytes"] for x in key_exchange if x["name"] == "X25519")
    ecdh_wire = next(x["wire_key_exchange_bytes"] for x in key_exchange if x["name"] == "ECDH P-256")
    ed25519_wire = next(x["wire_auth_bytes"] for x in signatures if x["name"] == "Ed25519")
    ecdsa_wire = next(x["wire_auth_bytes"] for x in signatures if x["name"] == "ECDSA P-256")

    for row in key_exchange:
        row["vs_x25519_multiplier"] = round(row["wire_key_exchange_bytes"] / x25519_wire, 1)
        row["vs_ecdh_p256_multiplier"] = round(row["wire_key_exchange_bytes"] / ecdh_wire, 1)

    for row in signatures:
        row["vs_ed25519_multiplier"] = round(row["wire_auth_bytes"] / ed25519_wire, 1)
        row["vs_ecdsa_p256_multiplier"] = round(row["wire_auth_bytes"] / ecdsa_wire, 1)

    payload = {
        "experiment": "SimA - 3-Era Cryptographic Size & Operation Reality Check",
        "key_exchange": key_exchange,
        "signatures": signatures,
        "nist_spec_references": nist_spec_references,
        "headline_multipliers": {
            "ml_kem_768_vs_x25519_wire": next(
                x["vs_x25519_multiplier"] for x in key_exchange if x["name"] == "ML-KEM-768"
            ),
            "hybrid_x25519_mlkem768_vs_x25519_wire": next(
                x["vs_x25519_multiplier"]
                for x in key_exchange
                if x["name"] == "X25519MLKEM768 (Hybrid)"
            ),
            "ml_dsa_65_vs_ed25519_wire": next(
                x["vs_ed25519_multiplier"] for x in signatures if x["name"] == "ML-DSA-65"
            ),
            "ml_dsa_65_vs_ecdsa_p256_wire": next(
                x["vs_ecdsa_p256_multiplier"] for x in signatures if x["name"] == "ML-DSA-65"
            ),
        },
    }

    json_path = RESULTS_DIR / "exp1_era_benchmark.json"
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    # Pretty console + text summary
    lines = []
    lines.append("=" * 94)
    lines.append("EXPERIMENT 1 (SimA): THE 3-ERA CRYPTOGRAPHIC REALITY CHECK (LIVE MEASURED BYTES)")
    lines.append("=" * 94)
    lines.append("\n[1] KEY EXCHANGE / ENCAPSULATION (Public Key + Ciphertext/Peer Share)")
    lines.append(
        f"{'Algorithm':<26} {'PubKey (B)':>10} {'CT/Share (B)':>12} {'Wire Total':>11} {'vs X25519':>10}  {'Quantum Status'}"
    )
    lines.append("-" * 94)
    for r in key_exchange:
        lines.append(
            f"{r['name']:<26} {r['public_key_bytes']:>10,} {r['ciphertext_or_share_bytes']:>12,} "
            f"{r['wire_key_exchange_bytes']:>11,} {r['vs_x25519_multiplier']:>9.1f}x  {r['quantum_status']}"
        )

    lines.append("\n[2] DIGITAL SIGNATURES (Public Key + Signature)")
    lines.append(
        f"{'Algorithm':<26} {'PubKey (B)':>10} {'Sig (B)':>12} {'Wire Total':>11} {'vs Ed25519':>10}  {'Quantum Status'}"
    )
    lines.append("-" * 94)
    for r in signatures:
        lines.append(
            f"{r['name']:<26} {r['public_key_bytes']:>10,} {r['signature_bytes']:>12,} "
            f"{r['wire_auth_bytes']:>11,} {r['vs_ed25519_multiplier']:>9.1f}x  {r['quantum_status']}"
        )

    lines.append("\n[3] HEADLINE TAKEAWAYS (EXACT MEASURED MULTIPLIERS)")
    hm = payload["headline_multipliers"]
    lines.append(f"  * ML-KEM-768 wire exchange vs X25519:           {hm['ml_kem_768_vs_x25519_wire']}x larger")
    lines.append(f"  * Hybrid X25519MLKEM768 vs X25519:              {hm['hybrid_x25519_mlkem768_vs_x25519_wire']}x larger")
    lines.append(f"  * ML-DSA-65 (pk+sig) vs Ed25519:                {hm['ml_dsa_65_vs_ed25519_wire']}x larger")
    lines.append(f"  * ML-DSA-65 (pk+sig) vs ECDSA P-256:            {hm['ml_dsa_65_vs_ecdsa_p256_wire']}x larger")
    lines.append("=" * 94)

    summary_text = "\n".join(lines)
    (RESULTS_DIR / "exp1_summary.txt").write_text(summary_text, encoding="utf-8")
    print(summary_text)


if __name__ == "__main__":
    main()
