"""
Experiment 3 (SimC): Mini CBOM Generator & 3-Bucket Enterprise PQC Triage Scanner
===============================================================================
1. Generates a realistic sample enterprise cryptographic stack under
   `experiments/sample_enterprise_stack/` containing REAL X.509 certificates,
   PKCS#8 private keys, a hybrid ML-KEM pilot config, and a service cipher manifest.
2. Inspects every artifact on disk (parsing real ASN.1/X.509/PKCS#8 files—not mock
   strings!), classifies every cryptographic primitive into the 4-Bucket Triage Matrix:
     - Bucket A: Already Broken Classical Debt (Fix Now, Not PQC)
     - Bucket B: Quantum-Resilient Workhorses (Keep & Parameter-Tune)
     - Bucket C: The Shor Blast Radius (PQC Migration Target — includes RSA AND ECC!)
     - Bucket D: PQC / Hybrid Pilot Ready
3. Evaluates Mosca's Theorem (Migration_Years + Data_Shelf_Life_Years > Quantum_Horizon)
   so Andrew, Frank, Janet, and Bob & Alice share one factual priority list.
"""

from __future__ import annotations

import datetime
import json
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID
from kyber_py.ml_kem import ML_KEM_768

BASE_DIR = Path(__file__).parent
STACK_DIR = BASE_DIR / "sample_enterprise_stack"
RESULTS_DIR = BASE_DIR / "results"
STACK_DIR.mkdir(parents=True, exist_ok=True)
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

ASSUMED_QUANTUM_HORIZON_YEARS = 10  # Conservative planning window (2026 -> 2036)


def generate_sample_enterprise_stack() -> None:
    """Create realistic enterprise certs, PKCS#8 keys, and service configs on disk."""
    now = datetime.datetime.now(datetime.timezone.utc)

    # 1. Legacy Billing Cert: RSA-1024 (Bucket A - Broken Classical Debt!)
    # Note: Modern cryptography/OpenSSL 3.5+ refuses to even mint SHA-1 certs,
    # so RSA-1024 represents already-deprecated classical key strength on disk.
    legacy_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    legacy_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "legacy-billing.internal.corp")])
    legacy_cert = (
        x509.CertificateBuilder()
        .subject_name(legacy_name)
        .issuer_name(legacy_name)
        .public_key(legacy_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(legacy_key, hashes.SHA256())
    )
    (STACK_DIR / "legacy_billing_rsa1024.pem").write_bytes(
        legacy_cert.public_bytes(serialization.Encoding.PEM)
    )

    # 2. External Customer API Cert + PKCS#8 Key: RSA-2048 + SHA-256 (Bucket C - Era 1)
    api_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    api_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.customer-portal.corp")])
    api_cert = (
        x509.CertificateBuilder()
        .subject_name(api_name)
        .issuer_name(api_name)
        .public_key(api_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(api_key, hashes.SHA256())
    )
    (STACK_DIR / "prod_api_rsa2048.pem").write_bytes(
        api_cert.public_bytes(serialization.Encoding.PEM)
    )
    (STACK_DIR / "prod_api_rsa2048_pkcs8.key").write_bytes(
        api_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )

    # 3. Mobile Gateway Cert + PKCS#8 Key: ECDSA P-256 (Bucket C - Era 2 "The Modern Trap!")
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ec_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mobile-gw.customer-portal.corp")])
    ec_cert = (
        x509.CertificateBuilder()
        .subject_name(ec_name)
        .issuer_name(ec_name)
        .public_key(ec_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .sign(ec_key, hashes.SHA256())
    )
    (STACK_DIR / "mobile_gateway_ecdsa_p256.pem").write_bytes(
        ec_cert.public_bytes(serialization.Encoding.PEM)
    )
    (STACK_DIR / "mobile_gateway_ecdsa_pkcs8.key").write_bytes(
        ec_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )

    # 4. CI/CD Software Release Signing Key: Ed25519 PKCS#8 (Bucket C - Era 2)
    ed_key = ed25519.Ed25519PrivateKey.generate()
    (STACK_DIR / "release_signing_ed25519_pkcs8.key").write_bytes(
        ed_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )

    # 5. Live PQC Pilot Artifact: ML-KEM-768 Public Encapsulation Key Snapshot (Bucket D)
    ek, _ = ML_KEM_768.keygen()
    pqc_pilot = {
        "service": "edge-tls-pilot",
        "protocol": "TLS 1.3 Hybrid Key Exchange",
        "algorithm": "X25519MLKEM768",
        "fips_standard": "FIPS 203",
        "ml_kem_ek_bytes": len(ek),
        "data_shelf_life_years": 10,
        "migration_years_est": 1,
    }
    (STACK_DIR / "pqc_pilot_x25519mlkem768.json").write_text(
        json.dumps(pqc_pilot, indent=2), encoding="utf-8"
    )

    # 6. Service-Level Cryptographic Config Manifest (Symmetric, Hashes, HSM/PKCS#11)
    service_manifest = {
        "organization": "Example Enterprise Corp",
        "components": [
            {
                "asset": "customer-db-encryption-at-rest",
                "algorithm": "AES-256-GCM",
                "category": "Symmetric Bulk Encryption",
                "data_shelf_life_years": 10,
                "migration_years_est": 0,
            },
            {
                "asset": "mobile-offline-cache",
                "algorithm": "ChaCha20-Poly1305",
                "category": "Symmetric Stream Cipher",
                "data_shelf_life_years": 3,
                "migration_years_est": 0,
            },
            {
                "asset": "legacy-payroll-archive-tool",
                "algorithm": "3DES-CBC",
                "category": "Symmetric Legacy Block Cipher",
                "data_shelf_life_years": 7,
                "migration_years_est": 1,
            },
            {
                "asset": "artifact-integrity-pipeline",
                "algorithm": "SHA-384",
                "category": "Cryptographic Hash",
                "data_shelf_life_years": 10,
                "migration_years_est": 0,
            },
            {
                "asset": "legacy-partner-webhook-check",
                "algorithm": "MD5 / SHA-1",
                "category": "Cryptographic Hash",
                "data_shelf_life_years": 2,
                "migration_years_est": 1,
            },
            {
                "asset": "payment-hsm-pkcs11-slot-0",
                "algorithm": "RSA-2048 (PKCS#11 HSM)",
                "category": "HSM Asymmetric Signing/Unwrap",
                "data_shelf_life_years": 10,
                "migration_years_est": 3,
            },
            {
                "asset": "sso-jwt-identity-provider",
                "algorithm": "ECDSA P-256 (ES256 JWT)",
                "category": "Asymmetric Token Signing",
                "data_shelf_life_years": 1,
                "migration_years_est": 2,
            },
        ],
    }
    (STACK_DIR / "services_crypto_config.json").write_text(
        json.dumps(service_manifest, indent=2), encoding="utf-8"
    )


def evaluate_mosca(shelf_life: int, migration_years: int, bucket: str) -> dict:
    if bucket in ("Bucket B: Quantum-Resilient Workhorses", "Bucket D: PQC / Hybrid Ready"):
        return {
            "mosca_total_years": shelf_life + migration_years,
            "mosca_status": "SAFE (Quantum-Resilient)",
        }
    if bucket == "Bucket A: Broken Classical Debt":
        return {
            "mosca_total_years": shelf_life + migration_years,
            "mosca_status": "CRITICAL NOW (Broken Classically)",
        }
    total = shelf_life + migration_years
    exposed = total > ASSUMED_QUANTUM_HORIZON_YEARS
    return {
        "mosca_total_years": total,
        "mosca_status": f"ACT NOW (HNDL Exposed: {shelf_life}+{migration_years}={total}y > {ASSUMED_QUANTUM_HORIZON_YEARS}y)"
        if exposed
        else f"PLAN ROADMAP ({shelf_life}+{migration_years}={total}y <= {ASSUMED_QUANTUM_HORIZON_YEARS}y)",
    }


def scan_enterprise_stack() -> dict:
    cbom_entries = []

    # 1. Scan real X.509 certificates (.pem)
    for pem_file in sorted(STACK_DIR.glob("*.pem")):
        cert = x509.load_pem_x509_certificate(pem_file.read_bytes())
        pub = cert.public_key()
        sig_hash = cert.signature_hash_algorithm.name.upper() if cert.signature_hash_algorithm else "UNKNOWN"
        cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value

        if isinstance(pub, rsa.RSAPublicKey):
            algo = f"RSA-{pub.key_size} + {sig_hash}"
            if pub.key_size < 2048 or sig_hash == "SHA1":
                bucket = "Bucket A: Broken Classical Debt"
                action = "Remediate immediately (classical hygiene: SHA-1/RSA-1024 already broken)"
                shelf_life, mig = 7, 1
            else:
                bucket = "Bucket C: Shor Blast Radius"
                action = "Migrate TLS/X.509 to hybrid X25519MLKEM768 + ML-DSA-65 roadmap"
                shelf_life, mig = 8, 3
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            algo = f"ECDSA {pub.curve.name.upper()} + {sig_hash}"
            bucket = "Bucket C: Shor Blast Radius"
            action = "Era 2 'Modern Trap'! ECC still falls to Shor — add to ML-DSA/hybrid plan"
            shelf_life, mig = 8, 3
        else:
            algo = type(pub).__name__
            bucket = "Bucket C: Shor Blast Radius"
            action = "Review asymmetric algorithm"
            shelf_life, mig = 5, 2

        cbom_entries.append(
            {
                "asset": f"{pem_file.name} (CN={cn})",
                "artifact_type": "X.509 Certificate (PEM)",
                "algorithm": algo,
                "bucket": bucket,
                "recommended_action": action,
                **evaluate_mosca(shelf_life, mig, bucket),
            }
        )

    # 2. Scan real PKCS#8 private keys (.key)
    for key_file in sorted(STACK_DIR.glob("*.key")):
        priv = serialization.load_pem_private_key(key_file.read_bytes(), password=None)
        if isinstance(priv, rsa.RSAPrivateKey):
            algo = f"RSA-{priv.key_size} (PKCS#8)"
            bucket = "Bucket C: Shor Blast Radius"
            action = "Replace PKCS#8 RSA key wrap & TLS endpoint during PQC migration"
            shelf_life, mig = 8, 3
        elif isinstance(priv, ec.EllipticCurvePrivateKey):
            algo = f"ECDSA {priv.curve.name.upper()} (PKCS#8)"
            bucket = "Bucket C: Shor Blast Radius"
            action = "Replace ECC key — moving from RSA to ECC did not neutralize Shor"
            shelf_life, mig = 8, 3
        elif isinstance(priv, ed25519.Ed25519PrivateKey):
            algo = "Ed25519 (PKCS#8)"
            bucket = "Bucket C: Shor Blast Radius"
            action = "Plan software code-signing transition to ML-DSA-65 or SLH-DSA (FIPS 205)"
            shelf_life, mig = 10, 2
        else:
            algo = type(priv).__name__
            bucket = "Bucket C: Shor Blast Radius"
            action = "Audit private key format"
            shelf_life, mig = 5, 2

        cbom_entries.append(
            {
                "asset": key_file.name,
                "artifact_type": "PKCS#8 Private Key",
                "algorithm": algo,
                "bucket": bucket,
                "recommended_action": action,
                **evaluate_mosca(shelf_life, mig, bucket),
            }
        )

    # 3. Scan PQC pilot JSON
    pilot_file = STACK_DIR / "pqc_pilot_x25519mlkem768.json"
    if pilot_file.exists():
        pilot = json.loads(pilot_file.read_text(encoding="utf-8"))
        bucket = "Bucket D: PQC / Hybrid Ready"
        cbom_entries.append(
            {
                "asset": f"{pilot['service']} ({pilot_file.name})",
                "artifact_type": "TLS 1.3 Hybrid Config",
                "algorithm": f"{pilot['algorithm']} ({pilot['fips_standard']})",
                "bucket": bucket,
                "recommended_action": "Validate MTU/middlebox compatibility and expand rollout",
                **evaluate_mosca(pilot["data_shelf_life_years"], pilot["migration_years_est"], bucket),
            }
        )

    # 4. Scan Service Config Manifest
    manifest = json.loads((STACK_DIR / "services_crypto_config.json").read_text(encoding="utf-8"))
    for comp in manifest["components"]:
        algo = comp["algorithm"]
        if any(bad in algo for bad in ("3DES", "RC4", "MD5", "SHA-1")):
            bucket = "Bucket A: Broken Classical Debt"
            action = "Eliminate immediately as standard security hygiene (NOT a PQC project)"
        elif any(safe in algo for safe in ("AES-256", "ChaCha20", "SHA-384", "SHA-512", "BLAKE3")):
            bucket = "Bucket B: Quantum-Resilient Workhorses"
            action = "Keep in place — resists Grover's quadratic speedup"
        else:
            bucket = "Bucket C: Shor Blast Radius"
            action = "Verify HSM firmware / PKCS#11 FIPS 203/204 support & schedule PQC cutover"

        cbom_entries.append(
            {
                "asset": comp["asset"],
                "artifact_type": comp["category"],
                "algorithm": algo,
                "bucket": bucket,
                "recommended_action": action,
                **evaluate_mosca(comp["data_shelf_life_years"], comp["migration_years_est"], bucket),
            }
        )

    bucket_counts = {}
    for e in cbom_entries:
        bucket_counts[e["bucket"]] = bucket_counts.get(e["bucket"], 0) + 1

    return {
        "experiment": "SimC - Enterprise Mini-CBOM & 4-Bucket PQC Triage",
        "assumed_quantum_horizon_years": ASSUMED_QUANTUM_HORIZON_YEARS,
        "total_assets_scanned": len(cbom_entries),
        "bucket_summary": bucket_counts,
        "cbom": cbom_entries,
    }


def main() -> None:
    generate_sample_enterprise_stack()
    report_data = scan_enterprise_stack()

    (RESULTS_DIR / "exp3_cbom.json").write_text(
        json.dumps(report_data, indent=2), encoding="utf-8"
    )

    lines = []
    lines.append("=" * 102)
    lines.append("EXPERIMENT 3 (SimC): ENTERPRISE MINI-CBOM & 4-BUCKET PQC TRIAGE REPORT")
    lines.append(f"Assets Scanned: {report_data['total_assets_scanned']} | Planning Horizon (Mosca): {ASSUMED_QUANTUM_HORIZON_YEARS} years")
    lines.append("=" * 102)
    for bucket_name in sorted(report_data["bucket_summary"].keys()):
        count = report_data["bucket_summary"][bucket_name]
        lines.append(f"\n[{bucket_name}] — {count} asset(s)")
        lines.append("-" * 102)
        for item in report_data["cbom"]:
            if item["bucket"] == bucket_name:
                lines.append(f"  * {item['asset']}")
                lines.append(f"      Algorithm: {item['algorithm']}  |  Mosca: {item['mosca_status']}")
                lines.append(f"      Action:    {item['recommended_action']}")
    lines.append("\n" + "=" * 102)

    text_report = "\n".join(lines)
    (RESULTS_DIR / "exp3_triage_report.txt").write_text(text_report, encoding="utf-8")
    print(text_report)


if __name__ == "__main__":
    main()
