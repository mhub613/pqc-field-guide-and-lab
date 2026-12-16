"""
Experiment 2 (SimB): "The First Failure" — TLS 1.3 Wire Bloat, MTU Splits & Middlebox Drops
===========================================================================================
Constructs realistic TLS 1.3 handshake flights (ClientHello + ServerHello/Certificate/
CertificateVerify) using REAL generated X.509 certificates (RSA-2048, ECDSA P-256) and
REAL measured NIST FIPS 203/204 byte sizes (ML-KEM-768, ML-DSA-65, Hybrid X25519MLKEM768).

Tests each handshake against two real production network bottlenecks:
  1. Single-Packet ClientHello / Legacy Middlebox DPI Limit (1 TCP MSS = 1,448 B
     with RFC 7323 TCP timestamps on standard 1,500 B Ethernet MTU).
  2. TCP Initial Congestion Window (initcwnd = 10 MSS = 14,480 B) for the server's
     first flight (ServerHello + EncryptedExtensions + 3-cert Chain + CertificateVerify
     + Finished). Exceeding initcwnd forces an extra network round trip (RTT).

This directly demonstrates WHY migrating from Era 2 (ECC) to Era 3 (Lattices) is not a
"silent software patch" — and why legacy firewalls, HSMs, and load balancers show up in
Frank's 2027 budget request and Bob & Alice's outage post-mortems.
"""

from __future__ import annotations

import datetime
import json
import math
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from dilithium_py.ml_dsa import ML_DSA_65
from kyber_py.ml_kem import ML_KEM_768

RESULTS_DIR = Path(__file__).parent / "results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

# Standard Ethernet MTU = 1,500 B
# IPv4 (20 B) + TCP (20 B) + TCP Timestamps Option (12 B) = 52 B -> Effective TCP MSS = 1,448 B
TCP_MSS_BYTES = 1448
TCP_INITCWND_SEGMENTS = 10
TCP_INITCWND_BYTES = TCP_MSS_BYTES * TCP_INITCWND_SEGMENTS  # 14,480 B

# Realistic TLS 1.3 baseline framing constants (Chrome/OpenSSL typical ClientHello without key_share payload)
TLS_RECORD_OVERHEAD = 5
CLIENT_HELLO_FIXED_AND_EXT_BASE = 485  # Version, Random, SessionID, Ciphers, SNI, ALPN, GREASE, SigAlgs, etc.
SERVER_HELLO_FIXED_AND_EXT_BASE = 120  # Record + ServerHello + EncryptedExtensions + Finished overhead
CERT_METADATA_OVERHEAD_PER_CERT = 340  # Subject, Issuer, Validity, SANs, Extensions, ASN.1 DER wrappers


def build_real_x509_chain(algo: str) -> list[bytes]:
    """Generate a real 2-cert wire chain (Leaf + Intermediate; Root is trusted locally)."""
    now = datetime.datetime.now(datetime.timezone.utc)

    def gen_key():
        if algo == "rsa2048":
            return rsa.generate_private_key(public_exponent=65537, key_size=2048)
        if algo == "ecdsa_p256":
            return ec.generate_private_key(ec.SECP256R1())
        raise ValueError(algo)

    root_key = gen_key()
    inter_key = gen_key()
    leaf_key = gen_key()

    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Corp Root CA ({algo})")])
    inter_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Corp Intermediate CA ({algo})")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.enterprise-example.com")])

    inter_cert = (
        x509.CertificateBuilder()
        .subject_name(inter_name)
        .issuer_name(root_name)
        .public_key(inter_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1825))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(root_key, hashes.SHA256())
    )

    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(inter_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("api.enterprise-example.com")]),
            critical=False,
        )
        .sign(inter_key, hashes.SHA256())
    )

    return [
        leaf_cert.public_bytes(serialization.Encoding.DER),
        inter_cert.public_bytes(serialization.Encoding.DER),
    ]


def simulate_legacy_middlebox(client_hello_bytes: int) -> dict:
    """
    Models a real-world enterprise failure mode seen during Chrome's X25519Kyber768/MLKEM768
    rollout: legacy TLS inspection middleboxes/firewalls that assume ClientHello + SNI fits
    in a single TCP segment (<= 1,448 B) and drop or stall fragmented ClientHello packets.
    """
    tcp_segments = math.ceil(client_hello_bytes / TCP_MSS_BYTES)
    middlebox_pass = client_hello_bytes <= TCP_MSS_BYTES
    return {
        "client_hello_bytes": client_hello_bytes,
        "client_hello_tcp_segments": tcp_segments,
        "fits_single_tcp_packet": middlebox_pass,
        "legacy_middlebox_result": "PASS (Single-packet SNI parsed)"
        if middlebox_pass
        else "FAIL -> CONNECTION RESET / HANG (ClientHello fragmented across 2 TCP segments!)",
    }


def main() -> None:
    # Live classical chains
    rsa_chain = build_real_x509_chain("rsa2048")
    ecdsa_chain = build_real_x509_chain("ecdsa_p256")
    rsa_chain_bytes = sum(len(c) for c in rsa_chain)
    ecdsa_chain_bytes = sum(len(c) for c in ecdsa_chain)

    # Live PQC measurements
    mlkem_ek, _ = ML_KEM_768.keygen()
    _, mlkem_ct = ML_KEM_768.encaps(mlkem_ek)
    mldsa_pk, mldsa_sk = ML_DSA_65.keygen()
    mldsa_sig = ML_DSA_65.sign(mldsa_sk, b"TLS 1.3 CertificateVerify transcript hash")

    # Estimate wire size for 2-cert (Leaf + Intermediate) and 3-cert (Leaf + 2 Intermediates) ML-DSA-65 chains:
    # Each X.509 cert holds its own SubjectPublicKeyInfo (ML-DSA-65 pk) + issuer's signature (ML-DSA-65 sig) + DER metadata
    single_mldsa65_cert_bytes = len(mldsa_pk) + len(mldsa_sig) + CERT_METADATA_OVERHEAD_PER_CERT
    mldsa65_2cert_chain = single_mldsa65_cert_bytes * 2
    mldsa65_3cert_chain = single_mldsa65_cert_bytes * 3

    # Composite (Hybrid ECDSA P-256 + ML-DSA-65) 2-cert chain
    single_composite_cert_bytes = single_mldsa65_cert_bytes + 65 + 72 + 40
    composite_2cert_chain = single_composite_cert_bytes * 2

    scenarios = [
        {
            "profile": "1. Era 2 Baseline: X25519 + ECDSA P-256 (2-cert chain)",
            "short_label": "X25519 +\nECDSA P-256",
            "key_share_client_bytes": 32,
            "key_share_server_bytes": 32,
            "cert_chain_bytes": ecdsa_chain_bytes,
            "cert_verify_sig_bytes": 72,
            "cert_source": "Live OpenSSL DER X.509 chain",
        },
        {
            "profile": "2. Era 1 Legacy: X25519 + RSA-2048 (2-cert chain)",
            "short_label": "X25519 +\nRSA-2048",
            "key_share_client_bytes": 32,
            "key_share_server_bytes": 32,
            "cert_chain_bytes": rsa_chain_bytes,
            "cert_verify_sig_bytes": 256,
            "cert_source": "Live OpenSSL DER X.509 chain",
        },
        {
            "profile": "3. Hybrid Step 1 (Today): X25519MLKEM768 + ECDSA P-256 (2-cert)",
            "short_label": "Hybrid KEM +\nECDSA P-256",
            "key_share_client_bytes": len(mlkem_ek) + 32,  # 1,216 B
            "key_share_server_bytes": len(mlkem_ct) + 32,  # 1,120 B
            "cert_chain_bytes": ecdsa_chain_bytes,
            "cert_verify_sig_bytes": 72,
            "cert_source": "Live ML-KEM-768 + Live ECDSA X.509",
        },
        {
            "profile": "4. Full PQC (2-cert): X25519MLKEM768 + ML-DSA-65 (2-cert)",
            "short_label": "Hybrid KEM +\nML-DSA (2-cert)",
            "key_share_client_bytes": len(mlkem_ek) + 32,
            "key_share_server_bytes": len(mlkem_ct) + 32,
            "cert_chain_bytes": mldsa65_2cert_chain,
            "cert_verify_sig_bytes": len(mldsa_sig),
            "cert_source": "Live ML-KEM-768 + Live ML-DSA-65 pk/sig",
        },
        {
            "profile": "5. Full PQC (3-cert enterprise PKI): X25519MLKEM768 + ML-DSA-65 (3-cert)",
            "short_label": "Hybrid KEM +\nML-DSA (3-cert)",
            "key_share_client_bytes": len(mlkem_ek) + 32,
            "key_share_server_bytes": len(mlkem_ct) + 32,
            "cert_chain_bytes": mldsa65_3cert_chain,
            "cert_verify_sig_bytes": len(mldsa_sig),
            "cert_source": "Live ML-KEM-768 + Live ML-DSA-65 pk/sig",
        },
        {
            "profile": "6. Composite Certs (2-cert): X25519MLKEM768 + Composite ECDSA/ML-DSA",
            "short_label": "Hybrid KEM +\nComposite (2-cert)",
            "key_share_client_bytes": len(mlkem_ek) + 32,
            "key_share_server_bytes": len(mlkem_ct) + 32,
            "cert_chain_bytes": composite_2cert_chain,
            "cert_verify_sig_bytes": len(mldsa_sig) + 72,
            "cert_source": "Live ML-KEM-768 + Live ML-DSA-65 + ECDSA",
        },
    ]

    results = []
    for sc in scenarios:
        client_hello = CLIENT_HELLO_FIXED_AND_EXT_BASE + sc["key_share_client_bytes"] + TLS_RECORD_OVERHEAD
        server_flight = (
            SERVER_HELLO_FIXED_AND_EXT_BASE
            + sc["key_share_server_bytes"]
            + sc["cert_chain_bytes"]
            + sc["cert_verify_sig_bytes"]
            + (TLS_RECORD_OVERHEAD * 4)
        )
        middlebox = simulate_legacy_middlebox(client_hello)
        server_tcp_segments = math.ceil(server_flight / TCP_MSS_BYTES)
        exceeds_initcwnd = server_flight > TCP_INITCWND_BYTES

        results.append(
            {
                **sc,
                **middlebox,
                "server_first_flight_bytes": server_flight,
                "server_tcp_segments": server_tcp_segments,
                "exceeds_tcp_initcwnd": exceeds_initcwnd,
                "extra_rtt_penalty": "+1 RTT stall (exceeds initcwnd=10 MSS)"
                if exceeds_initcwnd
                else "0 extra RTT (fits inside initcwnd)",
            }
        )

    output = {
        "experiment": "SimB - The First Failure: TLS 1.3 Wire Bloat, MTU & initcwnd Stress Test",
        "network_constants": {
            "ethernet_mtu_bytes": 1500,
            "effective_tcp_mss_bytes": TCP_MSS_BYTES,
            "tcp_initcwnd_segments": TCP_INITCWND_SEGMENTS,
            "tcp_initcwnd_bytes": TCP_INITCWND_BYTES,
        },
        "measured_chain_references": {
            "ecdsa_p256_2cert_der_bytes": ecdsa_chain_bytes,
            "rsa_2048_2cert_der_bytes": rsa_chain_bytes,
            "mldsa65_single_cert_bytes": single_mldsa65_cert_bytes,
            "mldsa65_2cert_chain_bytes": mldsa65_2cert_chain,
            "mldsa65_3cert_chain_bytes": mldsa65_3cert_chain,
        },
        "scenarios": results,
    }

    (RESULTS_DIR / "exp2_tls_mtu_failure.json").write_text(
        json.dumps(output, indent=2), encoding="utf-8"
    )

    lines = []
    lines.append("=" * 100)
    lines.append('EXPERIMENT 2 (SimB): "THE FIRST FAILURE" — TLS 1.3 MTU & TCP initcwnd DIAGNOSTIC')
    lines.append(f"Network Limits: TCP MSS = {TCP_MSS_BYTES:,} B (1 packet) | TCP initcwnd = {TCP_INITCWND_BYTES:,} B (10 packets)")
    lines.append("=" * 100)
    for r in results:
        lines.append(f"\n>> {r['profile']}")
        lines.append(
            f"   ClientHello:         {r['client_hello_bytes']:>6,} B  ({r['client_hello_tcp_segments']} TCP seg) -> {r['legacy_middlebox_result']}"
        )
        lines.append(
            f"   Server First Flight: {r['server_first_flight_bytes']:>6,} B  ({r['server_tcp_segments']} TCP segs) -> {r['extra_rtt_penalty']}"
        )
        lines.append(
            f"   Breakdown:           CertChain={r['cert_chain_bytes']:,} B, ServerKeyShare={r['key_share_server_bytes']:,} B, CertVerify={r['cert_verify_sig_bytes']:,} B"
        )
    lines.append("\n" + "=" * 100)
    lines.append("KEY ENGINEERING INSIGHT:")
    lines.append("  1. Enabling hybrid X25519MLKEM768 immediately pushes ClientHello past 1,448 B (1 TCP packet),")
    lines.append("     tripping legacy DPI firewalls/load balancers that never handled fragmented ClientHellos.")
    lines.append("  2. Upgrading a typical 3-cert enterprise chain to ML-DSA-65 pushes the Server First Flight")
    lines.append("     past TCP's 14,480 B initcwnd (~21.4 KB!), triggering an extra RTT unless teams flatten")
    lines.append("     PKI chains, enable RFC 8879 cert compression, or adopt Merkle Tree Certificates.")
    lines.append("=" * 100)

    report = "\n".join(lines)
    (RESULTS_DIR / "exp2_tls_report.txt").write_text(report, encoding="utf-8")
    print(report)


if __name__ == "__main__":
    main()
