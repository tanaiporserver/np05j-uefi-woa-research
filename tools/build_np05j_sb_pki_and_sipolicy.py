#!/usr/bin/env python3
"""
build_np05j_sb_pki_and_sipolicy.py — Generate Production NP05J Secure Boot PKI (PK/KEK),
UEFI SecureBoot-Keys.inc (PK + MS KEK 2011/2023 + NP05J KEK + MS DB 2011/2023 + MS DBX),
and Windows 11 ARM64 WDAC v8 Enforced KMCI Np05jSiPolicy.p7b.

Zero Windows tools required — 100% bit-exact WDAC v8 round-trip verified on Linux!
"""
import hashlib
import re
import struct
import subprocess
import uuid
from pathlib import Path

ROOT = Path("/home/antigravity/np05j-woa")
SB_DIR = ROOT / "out" / "sb_keys"
CERT_DIR = ROOT / "out" / "testsign_certs"
SILICIUM_KEYS_INC = ROOT / "Mu-Silicium/Silicon/Silicium/SiliciumPkg/SecureBoot-Keys.inc"
SILICIUM_SIPOLICY = ROOT / "Mu-Silicium/Silicon/Silicium/SiliciumPkg/Include/Resources/SecureBoot/SiPolicy.p7b"
NP05J_KEYS_INC = ROOT / "Mu-Silicium/Platforms/ZTE/np05jPkg/Include/SecureBoot-Keys.inc"
NP05J_SIPOLICY = ROOT / "Mu-Silicium/Platforms/ZTE/np05jPkg/Resources/SecureBoot/Np05jSiPolicy.p7b"

# EFI_CERT_X509_GUID = a5c059a1-94e4-4aa7-87b5-ab155c2bf072
EFI_CERT_X509_GUID = uuid.UUID("a5c059a1-94e4-4aa7-87b5-ab155c2bf072").bytes_le
# NP05J Production Owner GUID
NP05J_OWNER_GUID = uuid.UUID("8b4e2c91-5f1a-4d73-9e02-6c1a8d3f8750").bytes_le
# Windows Single-Policy SiPolicy.p7b PolicyTypeID/PolicyID/BaseID (HARDCODED in bootmgfw.efi @ 0x2102b8!)
NP05J_POLICY_GUID = uuid.UUID("A244370E-44C9-4C06-B551-F6016E563076").bytes_le


def run(cmd: list[str], capture: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=capture, check=True)


def cert_der_from_pem(pem_path: Path) -> bytes:
    return run(["openssl", "x509", "-in", str(pem_path), "-outform", "DER"]).stdout


def tbs_sha256_from_der(cert_der: bytes) -> bytes:
    def read_tlv(buf: bytes, off: int):
        off2 = off + 1
        l = buf[off2]
        off2 += 1
        if l & 0x80:
            n = l & 0x7F
            l = int.from_bytes(buf[off2 : off2 + n], "big")
            off2 += n
        return off, off2, l, off2 + l

    _, body_start, _, _ = read_tlv(cert_der, 0)
    tbs_start, _, _, tbs_end = read_tlv(cert_der, body_start)
    return hashlib.sha256(cert_der[tbs_start:tbs_end]).digest()


def make_x509_esl(cert_der: bytes, owner_guid_le: bytes) -> bytes:
    """Build an EFI_SIGNATURE_LIST containing one EFI_CERT_X509_GUID entry."""
    sig_size = 16 + len(cert_der)  # SignatureOwner (16B) + DER cert
    list_size = 28 + sig_size      # SignatureType(16) + ListSize(4) + HeaderSize(4) + SigSize(4)
    hdr = EFI_CERT_X509_GUID + struct.pack("<III", list_size, 0, sig_size)
    return hdr + owner_guid_le + cert_der


def parse_pcd_bytes(inc_text: str, pcd_name: str) -> bytes:
    m = re.search(rf"{re.escape(pcd_name)}\|\{{\s*([^}}]+)\s*\}}", inc_text)
    assert m, f"PCD {pcd_name} not found in {SILICIUM_KEYS_INC}"
    vals = [int(x.strip(), 16) for x in m.group(1).split(",") if x.strip()]
    return bytes(vals)


def split_esls(blob: bytes) -> list[bytes]:
    out = []
    pos = 0
    while pos < len(blob):
        list_size = struct.unpack_from("<I", blob, pos + 16)[0]
        assert list_size >= 28 and pos + list_size <= len(blob), f"Malformed ESL at {pos:#x}"
        out.append(blob[pos : pos + list_size])
        pos += list_size
    return out


def esl_cert_subject(esl: bytes) -> str:
    if esl[:16] != EFI_CERT_X509_GUID:
        return "NON-X509"
    der = esl[44:]
    p = subprocess.run(
        ["openssl", "x509", "-inform", "DER", "-noout", "-subject"],
        input=der,
        capture_output=True,
        check=True,
    )
    return p.stdout.decode("utf-8", errors="ignore").strip()


def format_pcd_array(blob: bytes) -> str:
    return "{ " + ", ".join(f"0x{b:02X}" for b in blob) + " }"


def ensure_sb_pki(force_reissue_certs: bool = False):
    import datetime
    from cryptography import x509 as cx509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes as chashes, serialization as cser

    SB_DIR.mkdir(parents=True, exist_ok=True)
    pk_key = SB_DIR / "np05j_pk.key"
    pk_crt = SB_DIR / "np05j_pk.crt"
    kek_key = SB_DIR / "np05j_kek.key"
    kek_crt = SB_DIR / "np05j_kek.crt"

    if not pk_key.exists():
        print("[PKI] Generating NP05J Production Platform Key (RSA-4096)...")
        run(["openssl", "genrsa", "-out", str(pk_key), "4096"])
        pk_key.chmod(0o600)
    if not kek_key.exists():
        print("[PKI] Generating NP05J Production KEK Key (RSA-4096)...")
        run(["openssl", "genrsa", "-out", str(kek_key), "4096"])
        kek_key.chmod(0o600)

    not_before = datetime.datetime(2020, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)
    not_after  = datetime.datetime(2045, 12, 31, 23, 59, 59, tzinfo=datetime.timezone.utc)

    pk_priv = cser.load_pem_private_key(pk_key.read_bytes(), password=None)
    kek_priv = cser.load_pem_private_key(kek_key.read_bytes(), password=None)

    pk_name = cx509.Name([
        cx509.NameAttribute(NameOID.COMMON_NAME, "NP05J Production Root Platform Key"),
    ])
    kek_name = cx509.Name([
        cx509.NameAttribute(NameOID.COMMON_NAME, "NP05J Production KEK Secure Boot"),
    ])

    if force_reissue_certs or not pk_crt.exists():
        print("[PKI] Issuing NP05J PK cert (2020-01-01..2045-12-31, Silicium-compatible CA:TRUE)...")
        cert_pk = (
            cx509.CertificateBuilder()
            .subject_name(pk_name)
            .issuer_name(pk_name)
            .public_key(pk_priv.public_key())
            .serial_number(0x4E5030354A504B01)
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(cx509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(pk_priv, chashes.SHA256())
        )
        pk_crt.write_bytes(cert_pk.public_bytes(cser.Encoding.PEM))

    if force_reissue_certs or not kek_crt.exists():
        print("[PKI] Issuing NP05J KEK cert (2020-01-01..2045-12-31, Silicium-compatible unrestricted EKU)...")
        cert_kek = (
            cx509.CertificateBuilder()
            .subject_name(kek_name)
            .issuer_name(pk_name)
            .public_key(kek_priv.public_key())
            .serial_number(0x4E5030354A4B454B01)
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(cx509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(pk_priv, chashes.SHA256())
        )
        kek_crt.write_bytes(cert_kek.public_bytes(cser.Encoding.PEM))

    # Verify KEK verifies against PK
    run(["openssl", "verify", "-CAfile", str(pk_crt), str(kek_crt)])
    print("[PKI] Verified NP05J KEK -> NP05J PK chain PASS!")
    return pk_key, pk_crt, kek_key, kek_crt


def extract_digicert_g4_tbs() -> list[tuple[str, bytes]]:
    """Extract DigiCert Trusted Root G4 & DigiCert Trusted G4 Code Signing CA1 TBS SHA-256 from qcgpio.sys."""
    qcgpio = ROOT / "out/np05j_desktop_driver_pack_work/components/QC8750/Drivers/SOC/GPIO/qcgpio.sys"
    tmp_p7 = Path("/tmp/_np05j_qcgpio.p7")
    if tmp_p7.exists():
        tmp_p7.unlink()
    run(["osslsigncode", "extract-signature", "-in", str(qcgpio), "-out", str(tmp_p7)])
    pems = run(["openssl", "pkcs7", "-inform", "DER", "-in", str(tmp_p7), "-print_certs"]).stdout.decode("utf-8", errors="ignore")
    tmp_p7.unlink()
    certs = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pems, flags=re.S)
    out = []
    seen = set()
    for c in certs:
        der = subprocess.run(["openssl", "x509", "-outform", "DER"], input=c.encode(), capture_output=True, check=True).stdout
        sub = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout", "-subject"], input=der, capture_output=True, check=True).stdout.decode().strip()
        if "DigiCert Trusted G4 Code Signing" in sub or "DigiCert Trusted Root G4" in sub:
            tbs = tbs_sha256_from_der(der)
            if tbs not in seen:
                seen.add(tbs)
                out.append((sub, tbs))
    return out


class WdacV8Policy:
    """Bit-exact parser/serializer for Windows 10/11 WDAC Format Version 8 binary SiPolicy."""

    def __init__(self, data: bytes):
        self.raw_len = len(data)
        pos = 0

        def u32():
            nonlocal pos
            v = struct.unpack_from("<I", data, pos)[0]
            pos += 4
            return v

        def rbytes():
            nonlocal pos
            n = u32()
            b = data[pos : pos + n]
            pos += n
            pos += (4 - (n % 4)) % 4
            return b

        def rwstr():
            nonlocal pos
            n = u32()
            b = data[pos : pos + n]
            pos += n
            pos += (4 - (n % 4)) % 4
            z = u32()
            assert z == 0, f"Expected 0 string terminator at {pos-4:#x}"
            return b.decode("utf-16-le") if n else ""

        self.ver = u32()
        assert self.ver == 8, f"Expected WDAC v8, got {self.ver}"
        self.pol_guid = data[pos : pos + 16]; pos += 16
        self.plat_guid = data[pos : pos + 16]; pos += 16
        self.options = u32()
        eku_cnt, frule_cnt, signer_cnt, scen_cnt = u32(), u32(), u32(), u32()
        self.ver_lo, self.ver_hi = u32(), u32()
        self.hdr_len = u32()

        self.ekus = [rbytes() for _ in range(eku_cnt)]
        self.frules = []
        for _ in range(frule_cnt):
            self.frules.append((u32(), rwstr(), u32(), u32(), rbytes()))

        self.signers = []
        for _ in range(signer_cnt):
            ct = u32()
            root = rbytes() if ct == 0 else u32()
            ekus = [u32() for _ in range(u32())]
            issuer = rwstr()
            pub = rwstr()
            oem = rwstr()
            fattrs = [u32() for _ in range(u32())]
            self.signers.append({
                "cert_type": ct, "cert_root": root, "ekus": ekus,
                "issuer": issuer, "pub": pub, "oem": oem, "fattrs": fattrs,
            })

        self.upd_signers = [u32() for _ in range(u32())]
        self.ci_signers = [u32() for _ in range(u32())]

        self.scenarios = []
        for _ in range(scen_cnt):
            sid = u32()
            inh = [u32() for _ in range(u32())]
            min_alg = u32()
            blocks = []
            for _ in range(3):  # Product, Test, TestSigning
                allow = [(u32(), [u32() for _ in range(u32())]) for _ in range(u32())]
                deny = [(u32(), [u32() for _ in range(u32())]) for _ in range(u32())]
                frefs = [u32() for _ in range(u32())]
                blocks.append({"allow": allow, "deny": deny, "frefs": frefs})
            self.scenarios.append({"id": sid, "inherited": inh, "min_alg": min_alg, "blocks": blocks})

        self.hvci = u32()
        self.secure_settings = []
        for _ in range(u32()):
            prov, key, vname, vtype = rwstr(), rwstr(), rwstr(), u32()
            if vtype in (0, 1):
                val = u32()
            elif vtype == 2:
                val = rbytes()
            elif vtype == 3:
                val = rwstr()
            else:
                raise ValueError(f"Unknown SecureSetting type {vtype}")
            self.secure_settings.append({"prov": prov, "key": key, "vname": vname, "vtype": vtype, "val": val})

        # Ext v3..v8
        assert u32() == 3
        self.v3_frules = [(u32(), u32(), u32()) for _ in range(frule_cnt)]
        self.v3_signers = [(u32(), u32()) for _ in range(signer_cnt)]
        assert u32() == 4
        self.v4_tail = data[pos : pos + frule_cnt * 24]; pos += frule_cnt * 24
        assert u32() == 5
        self.v5_tail = data[pos : pos + frule_cnt * 16]; pos += frule_cnt * 16
        assert u32() == 6
        self.v6_policy_id = data[pos : pos + 16]; pos += 16
        self.v6_base_id = data[pos : pos + 16]; pos += 16
        self.v6_supp_signers = [u32() for _ in range(u32())]
        assert u32() == 7
        self.v7_tail = data[pos : pos + frule_cnt * 8]; pos += frule_cnt * 8
        assert u32() == 8
        self.v8_app_settings_cnt = u32()
        assert self.v8_app_settings_cnt == 0
        self.end_sentinel = u32()
        assert self.end_sentinel == 9
        assert pos == len(data), f"Trailing bytes: {pos} != {len(data)}"

    def serialize(self) -> bytes:
        out = bytearray()

        def wu32(v: int):
            out.extend(struct.pack("<I", v))

        def wbytes(b: bytes):
            wu32(len(b))
            out.extend(b)
            pad = (4 - (len(b) % 4)) % 4
            if pad:
                out.extend(b"\x00" * pad)

        def wwstr(s: str):
            b = s.encode("utf-16-le") if s else b""
            wu32(len(b))
            out.extend(b)
            pad = (4 - (len(b) % 4)) % 4
            if pad:
                out.extend(b"\x00" * pad)
            wu32(0)

        wu32(self.ver)
        out.extend(self.pol_guid)
        out.extend(self.plat_guid)
        wu32(self.options)
        wu32(len(self.ekus))
        wu32(len(self.frules))
        wu32(len(self.signers))
        wu32(len(self.scenarios))
        wu32(self.ver_lo)
        wu32(self.ver_hi)
        wu32(self.hdr_len)

        for e in self.ekus:
            wbytes(e)
        for rtype, fname, min_lo, min_hi, fhash in self.frules:
            wu32(rtype); wwstr(fname); wu32(min_lo); wu32(min_hi); wbytes(fhash)
        for s in self.signers:
            wu32(s["cert_type"])
            if s["cert_type"] == 0:
                wbytes(s["cert_root"])
            else:
                wu32(s["cert_root"])
            wu32(len(s["ekus"]))
            for idx in s["ekus"]:
                wu32(idx)
            wwstr(s["issuer"]); wwstr(s["pub"]); wwstr(s["oem"])
            wu32(len(s["fattrs"]))
            for fa in s["fattrs"]:
                wu32(fa)

        wu32(len(self.upd_signers))
        for idx in self.upd_signers:
            wu32(idx)
        wu32(len(self.ci_signers))
        for idx in self.ci_signers:
            wu32(idx)

        for sc in self.scenarios:
            wu32(sc["id"])
            wu32(len(sc["inherited"]))
            for x in sc["inherited"]:
                wu32(x)
            wu32(sc["min_alg"])
            for blk in sc["blocks"]:
                wu32(len(blk["allow"]))
                for sidx, exs in blk["allow"]:
                    wu32(sidx); wu32(len(exs))
                    for ex in exs:
                        wu32(ex)
                wu32(len(blk["deny"]))
                for sidx, exs in blk["deny"]:
                    wu32(sidx); wu32(len(exs))
                    for ex in exs:
                        wu32(ex)
                wu32(len(blk["frefs"]))
                for fr in blk["frefs"]:
                    wu32(fr)

        wu32(self.hvci)
        wu32(len(self.secure_settings))
        for ss in self.secure_settings:
            wwstr(ss["prov"]); wwstr(ss["key"]); wwstr(ss["vname"]); wu32(ss["vtype"])
            if ss["vtype"] in (0, 1):
                wu32(ss["val"])
            elif ss["vtype"] == 2:
                wbytes(ss["val"])
            elif ss["vtype"] == 3:
                wwstr(ss["val"])

        wu32(3)
        for a, b, c in self.v3_frules:
            wu32(a); wu32(b); wu32(c)
        for a, b in self.v3_signers:
            wu32(a); wu32(b)
        wu32(4); out.extend(self.v4_tail)
        wu32(5); out.extend(self.v5_tail)
        wu32(6); out.extend(self.v6_policy_id); out.extend(self.v6_base_id)
        wu32(len(self.v6_supp_signers))
        for x in self.v6_supp_signers:
            wu32(x)
        wu32(7); out.extend(self.v7_tail)
        wu32(8); wu32(self.v8_app_settings_cnt)
        wu32(self.end_sentinel)
        return bytes(out)

    def add_tbs_signer(self, tbs_sha256: bytes, add_to_ci: bool = True, add_to_kmci: bool = True, add_to_umci: bool = True) -> int:
        idx = len(self.signers)
        self.signers.append({
            "cert_type": 0, "cert_root": tbs_sha256, "ekus": [],
            "issuer": "", "pub": "", "oem": "", "fattrs": [],
        })
        self.v3_signers.append((0, 0))
        if add_to_ci and idx not in self.ci_signers:
            self.ci_signers.append(idx)
        for sc in self.scenarios:
            if (sc["id"] == 131 and add_to_kmci) or (sc["id"] == 12 and add_to_umci):
                sc["blocks"][0]["allow"].append((idx, []))
        return idx


def main():
    pk_key, pk_crt, kek_key, kek_crt = ensure_sb_pki()
    pk_der = cert_der_from_pem(pk_crt)
    kek_der = cert_der_from_pem(kek_crt)
    ts_root_der = cert_der_from_pem(CERT_DIR / "np05j_testsign.crt")
    ts_leaf_der = cert_der_from_pem(CERT_DIR / "np05j_leaf.crt")

    # 1. Build np05jPkg/Include/SecureBoot-Keys.inc (keep MS KEK 2011/2023 + MS DB 2011/2023 + MS DBX, replace Silicium PK/KEK with NP05J PK/KEK!)
    sil_inc = SILICIUM_KEYS_INC.read_text(encoding="utf-8")
    sil_db = parse_pcd_bytes(sil_inc, "gMsCorePkgTokenSpaceGuid.PcdDefaultDb")
    sil_dbx = parse_pcd_bytes(sil_inc, "gMsCorePkgTokenSpaceGuid.PcdDefaultDbx")
    sil_kek = parse_pcd_bytes(sil_inc, "gMsCorePkgTokenSpaceGuid.PcdDefaultKek")

    ms_keks = []
    for esl in split_esls(sil_kek):
        sub = esl_cert_subject(esl)
        print(f"  [Silicium KEK] {sub} ({len(esl)} B)")
        if "Microsoft" in sub:
            ms_keks.append(esl)
    assert len(ms_keks) >= 2, f"Expected MS KEK 2011+2023, got {len(ms_keks)}"

    for esl in split_esls(sil_db):
        print(f"  [Silicium DB ] {esl_cert_subject(esl)} ({len(esl)} B)")

    np05j_pk_esl = make_x509_esl(pk_der, NP05J_OWNER_GUID)
    np05j_kek_esl = make_x509_esl(kek_der, NP05J_OWNER_GUID)
    combined_kek = b"".join(ms_keks) + np05j_kek_esl

    keys_inc_content = (
        "[PcdsFixedAtBuild]\n"
        "!if $(ENABLE_SECUREBOOT) == 1\n"
        "  #\n"
        "  # NP05J Production Secure Boot Keys\n"
        "  # PK : NP05J Production Root Platform Key (RSA-4096)\n"
        "  # KEK: Microsoft KEK 2011 + Microsoft KEK 2K CA 2023 + NP05J Production KEK\n"
        "  # DB : Microsoft Windows Production PCA 2011 + Windows UEFI CA 2023\n"
        "  # DBX: Microsoft ARM64 Revocation List\n"
        "  #\n"
        f"  gMsCorePkgTokenSpaceGuid.PcdDefaultPk|{format_pcd_array(np05j_pk_esl)}\n"
        f"  gMsCorePkgTokenSpaceGuid.PcdDefaultDb|{format_pcd_array(sil_db)}\n"
        f"  gMsCorePkgTokenSpaceGuid.PcdDefaultDbx|{format_pcd_array(sil_dbx)}\n"
        f"  gMsCorePkgTokenSpaceGuid.PcdDefaultKek|{format_pcd_array(combined_kek)}\n"
        "!endif\n"
    )
    NP05J_KEYS_INC.write_text(keys_inc_content, encoding="utf-8")
    print(f"[PASS] Wrote {NP05J_KEYS_INC} (PK={len(np05j_pk_esl)}B, KEK={len(combined_kek)}B, DB={len(sil_db)}B, DBX={len(sil_dbx)}B)")

    # 2. Parse Silicium SiPolicy.p7b & prove 100% BIT-EXACT round-trip!
    inner_orig = Path("/tmp/_silicium_inner.bin")
    run(["openssl", "cms", "-verify", "-noverify", "-inform", "DER", "-in", str(SILICIUM_SIPOLICY), "-out", str(inner_orig)])
    orig_bytes = inner_orig.read_bytes()
    pol = WdacV8Policy(orig_bytes)
    assert pol.serialize() == orig_bytes, "WDAC v8 round-trip mismatch!"
    print(f"[PASS] WDAC v8 parser/serializer 100% BIT-EXACT round-trip ({len(orig_bytes)} B)!")

    # 3. Customize WDAC v8 Policy for NP05J Production Enforced KMCI
    # Keep Options = 0x91840400 (Enforced KMCI, UMCI=OFF, Required:WHQL=OFF, AuditMode=OFF, SupplementalPolicies=ON, UpdatePolicyNoReboot)
    pol.pol_guid = NP05J_POLICY_GUID
    pol.v6_policy_id = NP05J_POLICY_GUID
    pol.v6_base_id = NP05J_POLICY_GUID
    # Bump policy version -> 10.0.4.0
    pol.ver_hi = (10 << 16) | 0
    pol.ver_lo = (4 << 16) | 0

    # Replace Signer #33 (UpdatePolicySigner + SupplementalPolicySigner + CISigner) with NP05J KEK TBS!
    kek_tbs = tbs_sha256_from_der(kek_der)
    pk_tbs = tbs_sha256_from_der(pk_der)
    ts_root_tbs = tbs_sha256_from_der(ts_root_der)
    ts_leaf_tbs = tbs_sha256_from_der(ts_leaf_der)

    assert pol.upd_signers == [33] and pol.v6_supp_signers == [33]
    pol.signers[33]["cert_root"] = kek_tbs
    print(f"  [WDAC] Signer[33] (UpdatePolicy/Supplemental/CI) -> NP05J KEK TBS = {kek_tbs.hex()}")

    # Add NP05J Kernel Signing Root CA + Leaf Signer + NP05J PK + DigiCert G4 Code Signing CA1 & Root G4!
    idx_root = pol.add_tbs_signer(ts_root_tbs, add_to_ci=True, add_to_kmci=True, add_to_umci=True)
    idx_leaf = pol.add_tbs_signer(ts_leaf_tbs, add_to_ci=True, add_to_kmci=True, add_to_umci=True)
    idx_pk   = pol.add_tbs_signer(pk_tbs,      add_to_ci=True, add_to_kmci=True, add_to_umci=True)
    print(f"  [WDAC] Signer[{idx_root}] NP05J Root CA TBS   = {ts_root_tbs.hex()}")
    print(f"  [WDAC] Signer[{idx_leaf}] NP05J Leaf Signer   = {ts_leaf_tbs.hex()}")
    print(f"  [WDAC] Signer[{idx_pk}] NP05J PK TBS        = {pk_tbs.hex()}")

    for sub, dtbs in extract_digicert_g4_tbs():
        idx_dc = pol.add_tbs_signer(dtbs, add_to_ci=True, add_to_kmci=True, add_to_umci=True)
        print(f"  [WDAC] Signer[{idx_dc}] {sub} TBS = {dtbs.hex()}")

    # Update SecureSettings PolicyInfo
    for ss in pol.secure_settings:
        if ss["vname"] == "Id":
            ss["val"] = "261217"
        elif ss["vname"] == "Name":
            ss["val"] = "Np05jProductionEnforced"

    new_inner = pol.serialize()
    # Re-parse our serialized policy to verify zero structural defects!
    pol_check = WdacV8Policy(new_inner)
    assert pol_check.serialize() == new_inner
    assert pol_check.signers[33]["cert_root"] == kek_tbs
    assert any(s["cert_root"] == ts_root_tbs for s in pol_check.signers)
    assert any(s["cert_root"] == ts_leaf_tbs for s in pol_check.signers)

    inner_new_path = SB_DIR / "Np05jSiPolicy.bin"
    inner_new_path.write_bytes(new_inner)

    # 4. Sign with exact Windows signtool /p7 PKCS#7 v1 SignedData format
    #    (SignedData.version=1, eContentType=1.3.6.1.4.1.311.79.1,
    #     signedAttrs={contentType, messageDigest}, rsaEncryption SHA-256)
    #    matching Microsoft & Silicium SiPolicy.p7b byte-structure 100%!
    from cryptography import x509 as cx509
    from cryptography.hazmat.primitives import hashes as chashes, serialization as cser
    from cryptography.hazmat.primitives.asymmetric import padding as cpad

    def der_len(n: int) -> bytes:
        if n < 0x80:
            return bytes([n])
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([0x80 | len(b)]) + b

    def der_tlv(tag: int, body: bytes) -> bytes:
        return bytes([tag]) + der_len(len(body)) + body

    def der_oid(oid_str: str) -> bytes:
        parts = [int(x) for x in oid_str.split(".")]
        out = bytearray([parts[0] * 40 + parts[1]])
        for v in parts[2:]:
            if v == 0:
                out.append(0)
            else:
                chunks = []
                while v:
                    chunks.append(v & 0x7F)
                    v >>= 7
                chunks.reverse()
                for i, c in enumerate(chunks):
                    out.append(c | (0x80 if i < len(chunks) - 1 else 0))
        return der_tlv(0x06, bytes(out))

    def der_int(v: int) -> bytes:
        if v == 0:
            return der_tlv(0x02, b"\x00")
        b = v.to_bytes((v.bit_length() + 8) // 8, "big", signed=False)
        if b[0] & 0x80:
            b = b"\x00" + b
        return der_tlv(0x02, b)

    def build_ms_p7b(policy_bytes: bytes, cert_der: bytes, key_pem_path: Path) -> bytes:
        cert = cx509.load_der_x509_certificate(cert_der)
        priv = cser.load_pem_private_key(key_pem_path.read_bytes(), password=None)
        issuer_der = cert.issuer.public_bytes()
        serial_der = der_int(cert.serial_number)

        oid_signed_data = der_oid("1.2.840.113549.1.7.2")
        oid_sha256      = der_oid("2.16.840.1.101.3.4.2.1")
        oid_sipolicy    = der_oid("1.3.6.1.4.1.311.79.1")
        oid_ct          = der_oid("1.2.840.113549.1.9.3")
        oid_md          = der_oid("1.2.840.113549.1.9.4")
        oid_rsa         = der_oid("1.2.840.113549.1.1.1")
        der_null        = b"\x05\x00"

        alg_sha256 = der_tlv(0x30, oid_sha256 + der_null)
        alg_rsa    = der_tlv(0x30, oid_rsa + der_null)

        digest = hashlib.sha256(policy_bytes).digest()
        attr_ct = der_tlv(0x30, oid_ct + der_tlv(0x31, oid_sipolicy))
        attr_md = der_tlv(0x30, oid_md + der_tlv(0x31, der_tlv(0x04, digest)))
        # DER SET OF sorts attributes lexicographically by encoded bytes (attr_ct < attr_md)
        attrs_sorted = b"".join(sorted([attr_ct, attr_md]))
        signed_attrs_for_sig = der_tlv(0x31, attrs_sorted)  # EXPLICIT SET for digesting
        signed_attrs_field   = der_tlv(0xA0, attrs_sorted)  # [0] IMPLICIT in SignerInfo

        sig = priv.sign(signed_attrs_for_sig, cpad.PKCS1v15(), chashes.SHA256())

        signer_info = der_tlv(
            0x30,
            der_int(1)
            + der_tlv(0x30, issuer_der + serial_der)
            + alg_sha256
            + signed_attrs_field
            + alg_rsa
            + der_tlv(0x04, sig),
        )
        encap_ci = der_tlv(
            0x30,
            oid_sipolicy + der_tlv(0xA0, der_tlv(0x04, policy_bytes)),
        )
        signed_data = der_tlv(
            0x30,
            der_int(1)
            + der_tlv(0x31, alg_sha256)
            + encap_ci
            + der_tlv(0xA0, cert_der)
            + der_tlv(0x31, signer_info),
        )
        return der_tlv(0x30, oid_signed_data + der_tlv(0xA0, signed_data))

    NP05J_SIPOLICY.parent.mkdir(parents=True, exist_ok=True)
    p7b_bytes = build_ms_p7b(new_inner, kek_der, kek_key)
    NP05J_SIPOLICY.write_bytes(p7b_bytes)

    # Verify CMS signature cryptographically against NP05J PK!
    verified_bin = Path("/tmp/_np05j_verified_sipolicy.bin")
    run([
        "openssl", "cms", "-verify",
        "-inform", "DER",
        "-CAfile", str(pk_crt),
        "-purpose", "any",
        "-in", str(NP05J_SIPOLICY),
        "-out", str(verified_bin),
    ])
    assert verified_bin.read_bytes() == new_inner, "CMS verified payload mismatch!"
    verified_bin.unlink()
    inner_orig.unlink()

    sb_copy = SB_DIR / "Np05jSiPolicy.p7b"
    sb_copy.write_bytes(NP05J_SIPOLICY.read_bytes())
    print(
        f"[PASS] Built & cryptographically verified {NP05J_SIPOLICY} ({NP05J_SIPOLICY.stat().st_size:,} B, "
        f"inner={len(new_inner):,} B, signers={len(pol_check.signers)}, "
        f"KMCI_allow={len(pol_check.scenarios[0]['blocks'][0]['allow'])})"
    )


if __name__ == "__main__":
    main()
