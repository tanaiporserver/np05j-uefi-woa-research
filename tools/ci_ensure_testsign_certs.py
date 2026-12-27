#!/usr/bin/env python3
"""
ci_ensure_testsign_certs.py — Ensure NP05J code-signing certificates exist for CI/local builds.

Priority:
  1. If all 4 files already exist in --cert-dir (and --force is not set), keep them untouched.
  2. If NP05J_TESTSIGN_CA_CRT_B64, NP05J_TESTSIGN_LEAF_CRT_B64, and NP05J_TESTSIGN_LEAF_KEY_B64
     are set in the environment, decode them into --cert-dir and verify the CA->leaf chain.
  3. Otherwise generate an ephemeral backdated CI test-signing PKI (2020-01-01 to 2045-01-01)
     so `osslsigncode sign -st 1704067200` (2024-01-01) always lies strictly inside validity.

Never prints private key contents.
"""
from __future__ import annotations

import argparse
import base64
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CERT_DIR = ROOT / "out" / "testsign_certs"

ENV_CA_CRT = "NP05J_TESTSIGN_CA_CRT_B64"
ENV_LEAF_CRT = "NP05J_TESTSIGN_LEAF_CRT_B64"
ENV_LEAF_KEY = "NP05J_TESTSIGN_LEAF_KEY_B64"

BACKDATE_START = "20200101000000Z"
BACKDATE_END = "20450101000000Z"


def run_checked(cmd: list[str], cwd: Path | None = None) -> str:
    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout + res.stderr


def verify_chain(ca_crt: Path, leaf_crt: Path, leaf_key: Path) -> None:
    run_checked(["openssl", "verify", "-CAfile", str(ca_crt), str(leaf_crt)])
    # Confirm leaf certificate matches leaf private key via public-key SHA-256 fingerprint check
    pub_crt = run_checked(["openssl", "x509", "-in", str(leaf_crt), "-pubkey", "-noout"]).strip()
    pub_key = run_checked(["openssl", "pkey", "-in", str(leaf_key), "-pubout"]).strip()
    if pub_crt != pub_key:
        raise RuntimeError("Leaf certificate and leaf private key do not match!")
    dates = run_checked(["openssl", "x509", "-in", str(leaf_crt), "-noout", "-dates"]).strip()
    subj = run_checked(["openssl", "x509", "-in", str(leaf_crt), "-noout", "-subject"]).strip()
    print(f"[OK] Verified leaf cert ({subj}; {dates.replace(chr(10), ', ')})")


def write_chain_pem(leaf_crt: Path, ca_crt: Path, chain_pem: Path) -> None:
    leaf_txt = leaf_crt.read_text(encoding="utf-8").strip()
    ca_txt = ca_crt.read_text(encoding="utf-8").strip()
    chain_pem.write_text(f"{leaf_txt}\n{ca_txt}\n", encoding="utf-8")


def install_from_env(cert_dir: Path) -> bool:
    vals = {k: os.environ.get(k, "").strip() for k in (ENV_CA_CRT, ENV_LEAF_CRT, ENV_LEAF_KEY)}
    present = [k for k, v in vals.items() if v]
    if not present:
        return False
    if len(present) != 3:
        missing = [k for k, v in vals.items() if not v]
        raise SystemExit(
            f"[ERROR] Incomplete test-signing secret env vars; missing: {missing}. "
            f"Provide all 3 ({ENV_CA_CRT}, {ENV_LEAF_CRT}, {ENV_LEAF_KEY}) or none."
        )

    cert_dir.mkdir(parents=True, exist_ok=True)
    ca_crt = cert_dir / "np05j_testsign.crt"
    leaf_crt = cert_dir / "np05j_leaf.crt"
    leaf_key = cert_dir / "np05j_leaf.key"
    chain_pem = cert_dir / "np05j_leaf_chain.pem"

    ca_bytes = base64.b64decode(vals[ENV_CA_CRT])
    leaf_bytes = base64.b64decode(vals[ENV_LEAF_CRT])
    key_bytes = base64.b64decode(vals[ENV_LEAF_KEY])

    ca_crt.write_bytes(ca_bytes)
    leaf_crt.write_bytes(leaf_bytes)
    leaf_key.write_bytes(key_bytes)
    os.chmod(leaf_key, 0o600)

    write_chain_pem(leaf_crt, ca_crt, chain_pem)
    verify_chain(ca_crt, leaf_crt, leaf_key)
    print(f"[PASS] Installed test-signing certificates from environment secrets into {cert_dir}")
    return True


def generate_ephemeral_pki(cert_dir: Path) -> None:
    cert_dir.mkdir(parents=True, exist_ok=True)
    ca_crt = cert_dir / "np05j_testsign.crt"
    leaf_crt = cert_dir / "np05j_leaf.crt"
    leaf_key = cert_dir / "np05j_leaf.key"
    chain_pem = cert_dir / "np05j_leaf_chain.pem"

    with tempfile.TemporaryDirectory(prefix="np05j_ci_ca_") as td:
        tdp = Path(td)
        newcerts = tdp / "newcerts"
        newcerts.mkdir()
        index_txt = tdp / "index.txt"
        index_txt.write_text("", encoding="utf-8")
        serial_txt = tdp / "serial"
        serial_txt.write_text("1000\n", encoding="utf-8")

        ca_key = tdp / "ca.key"
        ca_csr = tdp / "ca.csr"
        ca_raw = tdp / "ca_raw.crt"
        leaf_csr = tdp / "leaf.csr"
        leaf_raw = tdp / "leaf_raw.crt"
        openssl_cnf = tdp / "openssl.cnf"

        openssl_cnf.write_text(
            f"""[ ca ]
default_ca = CA_default

[ CA_default ]
dir               = {tdp}
database          = {index_txt}
new_certs_dir     = {newcerts}
serial            = {serial_txt}
certificate       = {ca_crt}
private_key       = {ca_key}
default_md        = sha256
policy            = policy_any
unique_subject    = no
copy_extensions   = none
email_in_dn       = no
preserve          = no
name_opt          = ca_default
cert_opt          = ca_default

[ policy_any ]
countryName            = optional
stateOrProvinceName    = optional
organizationName       = optional
organizationalUnitName = optional
commonName             = supplied

[ v3_ca ]
basicConstraints       = critical,CA:TRUE
keyUsage               = critical,keyCertSign,cRLSign
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always,issuer

[ v3_leaf ]
basicConstraints       = critical,CA:FALSE
keyUsage               = critical,digitalSignature
extendedKeyUsage       = codeSigning
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid,issuer
""",
            encoding="utf-8",
        )

        # 1. Generate ephemeral root CA key & backdated self-signed CA cert
        run_checked(["openssl", "genrsa", "-out", str(ca_key), "2048"])
        run_checked([
            "openssl", "req", "-new",
            "-key", str(ca_key),
            "-subj", "/O=NP05J-WoA CI/CN=NP05J-WoA CI Ephemeral Root CA",
            "-out", str(ca_csr),
        ])
        run_checked([
            "openssl", "ca", "-batch", "-selfsign",
            "-config", str(openssl_cnf),
            "-extensions", "v3_ca",
            "-startdate", BACKDATE_START,
            "-enddate", BACKDATE_END,
            "-in", str(ca_csr),
            "-out", str(ca_raw),
        ])
        # Strip openssl ca human-readable preamble to clean PEM
        run_checked(["openssl", "x509", "-in", str(ca_raw), "-out", str(ca_crt)])

        # 2. Generate leaf key & backdated CA:FALSE code-signing cert
        run_checked(["openssl", "genrsa", "-out", str(leaf_key), "2048"])
        os.chmod(leaf_key, 0o600)
        run_checked([
            "openssl", "req", "-new",
            "-key", str(leaf_key),
            "-subj", "/O=NP05J-WoA CI/CN=NP05J-WoA CI Ephemeral Driver Signer",
            "-out", str(leaf_csr),
        ])
        run_checked([
            "openssl", "ca", "-batch",
            "-config", str(openssl_cnf),
            "-extensions", "v3_leaf",
            "-startdate", BACKDATE_START,
            "-enddate", BACKDATE_END,
            "-in", str(leaf_csr),
            "-out", str(leaf_raw),
        ])
        run_checked(["openssl", "x509", "-in", str(leaf_raw), "-out", str(leaf_crt)])

    # Root CA private key is automatically discarded with TemporaryDirectory
    write_chain_pem(leaf_crt, ca_crt, chain_pem)
    verify_chain(ca_crt, leaf_crt, leaf_key)
    print(f"[PASS] Generated ephemeral backdated CI test-signing PKI ({BACKDATE_START}..{BACKDATE_END}) in {cert_dir}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Ensure NP05J test-signing certificates exist for CI builds")
    ap.add_argument("--cert-dir", type=Path, default=DEFAULT_CERT_DIR)
    ap.add_argument("--force", action="store_true", help="Overwrite existing certs from env or new ephemeral PKI")
    args = ap.parse_args()

    cert_dir: Path = args.cert_dir
    required = [
        cert_dir / "np05j_testsign.crt",
        cert_dir / "np05j_leaf.crt",
        cert_dir / "np05j_leaf.key",
        cert_dir / "np05j_leaf_chain.pem",
    ]
    if not args.force and all(p.is_file() and p.stat().st_size > 0 for p in required):
        verify_chain(required[0], required[1], required[2])
        print(f"[OK] Existing test-signing certificates in {cert_dir} are intact; leaving untouched.")
        return 0

    if not install_from_env(cert_dir):
        generate_ephemeral_pki(cert_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
