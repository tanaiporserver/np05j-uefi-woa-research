#!/usr/bin/env python3
"""Generate authentic Microsoft CatalogVersion 2.0 (.cat) files signed with PKCS#7.

Matches Windows 11 ARM64 Inf2Cat / CatalogVersion 2.0 (szOID_CATALOG_LIST_MEMBER2,
OID 1.3.6.1.4.1.311.12.1.3) with SHA-256 Authenticode hashes for PE files and
SHA-256 flat file hashes for non-PE files, verified by osslsigncode -catalog.
"""

import hashlib
import os
import struct
import subprocess
import tempfile
import uuid
import pefile


# --- Minimal DER encoder ---
def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + der_len(len(val)) + val


def der_seq(*items: bytes) -> bytes:
    return der_tlv(0x30, b"".join(items))


def der_set(*items: bytes) -> bytes:
    # DER SET requires lexicographical sorting by encoded bytes
    return der_tlv(0x31, b"".join(sorted(items)))


def der_octet(b: bytes) -> bytes:
    return der_tlv(0x04, b)


def der_null() -> bytes:
    return b"\x05\x00"


def der_int(n: int) -> bytes:
    if n == 0:
        return der_tlv(0x02, b"\x00")
    blen = (n.bit_length() + 8) // 8
    return der_tlv(0x02, n.to_bytes(blen, "big", signed=True))


def der_bitstring(b: bytes, unused_bits: int = 0) -> bytes:
    return der_tlv(0x03, bytes([unused_bits]) + b)


def der_utctime(s: str) -> bytes:
    return der_tlv(0x17, s.encode("ascii"))


def der_bmpstring(s: str) -> bytes:
    return der_tlv(0x1E, s.encode("utf-16be"))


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


OID_CTL = "1.3.6.1.4.1.311.10.1"
OID_CATALOG_LIST = "1.3.6.1.4.1.311.12.1.1"
OID_CATALOG_LIST_MEMBER2 = "1.3.6.1.4.1.311.12.1.3"
OID_CAT_NAMEVALUE = "1.3.6.1.4.1.311.12.2.1"
OID_CAT_MEMBERINFO2 = "1.3.6.1.4.1.311.12.2.3"
OID_SPC_INDIRECT_DATA = "1.3.6.1.4.1.311.2.1.4"
OID_SPC_PE_IMAGE_DATA = "1.3.6.1.4.1.311.2.1.15"
OID_SPC_SIPINFO = "1.3.6.1.4.1.311.2.1.25"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"


def is_pe_file(path: str) -> bool:
    with open(path, "rb") as f:
        hdr = f.read(0x40)
        if len(hdr) < 0x40 or hdr[:2] != b"MZ":
            return False
        pe_off = struct.unpack_from("<I", hdr, 0x3C)[0]
        f.seek(pe_off)
        return f.read(4) == b"PE\x00\x00"


def pe_authenticode_hash(path: str, algo: str = "sha256") -> bytes:
    """Compute exact Microsoft PE Authenticode digest (sha256 or sha1)."""
    data = open(path, "rb").read()
    pe = pefile.PE(data=data, fast_load=True)
    opt_off = pe.OPTIONAL_HEADER.get_file_offset()
    checksum_off = opt_off + 64  # CheckSum field offset in both PE32 and PE32+
    magic = pe.OPTIONAL_HEADER.Magic
    # DataDirectory[4] (SECURITY): offset from OptionalHeader start
    dd_off = opt_off + (96 if magic == 0x10B else 112)
    sec_dir_off = dd_off + 4 * 8
    sec_va, sec_sz = struct.unpack_from("<II", data, sec_dir_off)
    hdr_size = pe.OPTIONAL_HEADER.SizeOfHeaders

    h = hashlib.new(algo)
    h.update(data[0:checksum_off])
    h.update(data[checksum_off + 4 : sec_dir_off])
    h.update(data[sec_dir_off + 8 : hdr_size])

    sections = sorted(
        [s for s in pe.sections if s.SizeOfRawData > 0],
        key=lambda s: s.PointerToRawData,
    )
    sum_bytes = hdr_size
    for s in sections:
        h.update(data[s.PointerToRawData : s.PointerToRawData + s.SizeOfRawData])
        sum_bytes += s.SizeOfRawData

    # Trailing overlay data before Authenticode certificate table
    end_off = len(data) - sec_sz if (sec_va and sec_sz) else len(data)
    if end_off > sum_bytes:
        h.update(data[sum_bytes:end_off])
    return h.digest()


def pe_authenticode_sha256(path: str) -> bytes:
    return pe_authenticode_hash(path, "sha256")


def pe_authenticode_sha1(path: str) -> bytes:
    return pe_authenticode_hash(path, "sha1")


def flat_hash(path: str, algo: str = "sha256") -> bytes:
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.digest()


def flat_sha256(path: str) -> bytes:
    return flat_hash(path, "sha256")


def flat_sha1(path: str) -> bytes:
    return flat_hash(path, "sha1")


def cat_namevalue_attr(name: str, val_str: str, flags: int = 0x10010001) -> bytes:
    val_bytes = (val_str + "\x00").encode("utf-16le")
    inner = der_seq(der_bmpstring(name), der_int(flags), der_octet(val_bytes))
    return der_seq(der_oid(OID_CAT_NAMEVALUE), der_set(inner))


def cat_ext_namevalue(name: str, val_str: str, flags: int = 0x10010001) -> bytes:
    val_bytes = (val_str + "\x00").encode("utf-16le")
    inner = der_seq(der_bmpstring(name), der_int(flags), der_octet(val_bytes))
    return der_seq(der_oid(OID_CAT_NAMEVALUE), der_octet(inner))


def build_member_v2_pair(filename: str, path: str, pe_trust: bool = False) -> list[bytes]:
    """Build exact Microsoft Inf2Cat CatalogVersion 2.0 dual (SHA-256 + SHA-1) member entries.

    Windows 11 SetupAPI (DRIVERSTORE IMPORT VALIDATE) looks up the INF/file hash using
    SHA-1 (20-byte subjectIdentifier, MemberInfo2 + OSAttr + File) alongside the SHA-256
    entry (32-byte subjectIdentifier, MemberInfo2 + OSAttr + File + SPC_INDIRECT_DATA).
    """
    is_pe = is_pe_file(path)
    digest256 = pe_authenticode_sha256(path) if is_pe else flat_sha256(path)
    digest1 = pe_authenticode_sha1(path) if is_pe else flat_sha1(path)

    # MemberInfo2 (1.3.6.1.4.1.311.12.2.3): [0] for PE, [2] for non-PE
    mi2_val = der_tlv(0x80 if is_pe else 0x82, b"")
    attr_mi2 = der_seq(der_oid(OID_CAT_MEMBERINFO2), der_set(mi2_val))
    attr_os = cat_namevalue_attr("OSAttr", "2:10.0")
    attr_file = cat_namevalue_attr("File", filename.lower())

    # SPC_INDIRECT_DATA (SHA-256 entry)
    digest_info = der_seq(
        der_seq(der_oid(OID_SHA256), der_null()),
        der_octet(digest256),
    )
    if is_pe:
        spc_data = der_seq(
            der_oid(OID_SPC_PE_IMAGE_DATA),
            der_seq(
                der_bitstring(b"\x00", 0),
                der_tlv(0xA0, der_tlv(0xA2, der_tlv(0x80, b""))),
            ),
        )
    else:
        spc_data = der_seq(
            der_oid(OID_SPC_SIPINFO),
            der_tlv(0xA2, der_tlv(0x80, b"")),
        )
    attr_spc = der_seq(
        der_oid(OID_SPC_INDIRECT_DATA),
        der_set(der_seq(spc_data, digest_info)),
    )

    attrs_256 = [attr_mi2, attr_os, attr_file, attr_spc]
    attrs_1 = [attr_mi2, attr_os, attr_file]
    if pe_trust:
        pt_attr = cat_namevalue_attr("PETrust", "true")
        attrs_256.append(pt_attr)
        attrs_1.append(pt_attr)

    return [
        der_seq(der_octet(digest256), der_set(*attrs_256)),
        der_seq(der_octet(digest1), der_set(*attrs_1)),
    ]


def build_member_v2(filename: str, path: str, pe_trust: bool = False) -> bytes:
    return build_member_v2_pair(filename, path, pe_trust)[0]


def _extract_subject_id(member_seq: bytes) -> bytes:
    """Extract raw SubjectIdentifier OCTET STRING bytes from a DER CTL member SEQUENCE."""
    # member_seq = 0x30 <len> 0x04 <len> <digest> ...
    assert member_seq[0] == 0x30
    pos = 1
    if member_seq[pos] & 0x80:
        pos += 1 + (member_seq[pos] & 0x7F)
    else:
        pos += 1
    assert member_seq[pos] == 0x04
    pos += 1
    if member_seq[pos] & 0x80:
        nlen = member_seq[pos] & 0x7F
        dlen = int.from_bytes(member_seq[pos + 1 : pos + 1 + nlen], "big")
        pos += 1 + nlen
    else:
        dlen = member_seq[pos]
        pos += 1
    return member_seq[pos : pos + dlen]


def build_signed_cat_v2(
    entries: list[tuple[str, str, bool]],
    hwids: list[str],
    out_cat: str,
    leaf_cert: str,
    leaf_key: str,
    ca_cert: str,
    effective_utc: str = "240101000000Z",
) -> None:
    """Build and PKCS#7-sign a Microsoft CatalogVersion 2.0 .cat file."""
    members: list[bytes] = []
    for fn, p, pt in entries:
        members.extend(build_member_v2_pair(fn, p, pt))
    # Windows crypt32!CertFindSubjectInSortedCTL binary-searches CTL trustedSubjects
    # in ascending lexicographical memcmp() order of raw SubjectIdentifier bytes
    # (mixing 20-byte SHA-1 and 32-byte SHA-256 entries identically to Inf2Cat).
    members.sort(key=lambda m: (_extract_subject_id(m), m))
    exts = [
        cat_ext_namevalue("OS", "10_ARM64"),
        cat_ext_namevalue("CatalogVersion", "2"),
    ]
    for idx, hwid in enumerate(hwids, 1):
        exts.append(cat_ext_namevalue(f"HWID{idx}", hwid.lower()))

    ctl_body = der_seq(
        der_seq(der_oid(OID_CATALOG_LIST)),
        der_octet(uuid.uuid5(uuid.NAMESPACE_DNS, os.path.basename(out_cat)).bytes),
        der_utctime(effective_utc),
        der_seq(der_oid(OID_CATALOG_LIST_MEMBER2), der_null()),
        der_seq(*members),
        der_tlv(0xA0, der_seq(*exts)),
    )

    # Wrap ctl_body as an unsigned Microsoft PKCS#7 SignedData CTL (direct [0] EXPLICIT
    # ctl_body — NOT OCTET STRING!) and sign directly with osslsigncode -st 1704067200.
    OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
    unsigned_pkcs7 = der_seq(
        der_oid(OID_SIGNED_DATA),
        der_tlv(
            0xA0,
            der_seq(
                der_int(1),
                der_set(),  # digestAlgorithms
                der_seq(der_oid(OID_CTL), der_tlv(0xA0, ctl_body)),
                der_set(),  # signerInfos
            ),
        ),
    )

    if os.path.exists(out_cat):
        os.remove(out_cat)

    with tempfile.TemporaryDirectory() as td:
        unsigned_cat = os.path.join(td, "unsigned.cat")
        open(unsigned_cat, "wb").write(unsigned_pkcs7)
        res = subprocess.run(
            [
                "osslsigncode", "sign",
                "-certs", os.path.join(os.path.dirname(leaf_cert), "np05j_leaf_chain.pem"),
                "-key", leaf_key,
                "-h", "sha256",
                "-st", "1704067200",
                "-in", unsigned_cat,
                "-out", out_cat,
            ],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"osslsigncode sign failed (rc={res.returncode}): {res.stdout}\n{res.stderr}")


if __name__ == "__main__":
    # Self-test against original WHQL qciommu8480 files + verify with osslsigncode -catalog!
    base = "/home/antigravity/np05j-woa/extracted/hp_sc8480/unpacked/sp171771/src/Driver/qciommu8480_WHQL"
    h_sys = pe_authenticode_sha256(os.path.join(base, "qciommu8480.sys")).hex().upper()
    h_inf = flat_sha256(os.path.join(base, "qciommu8480.inf")).hex().upper()
    print("qciommu8480.sys Authenticode SHA256:", h_sys)
    print("qciommu8480.inf Flat SHA256:        ", h_inf)
    assert h_sys == "FEB2BE1125CB056D74FA594CA1ED5209EA1453AB5D973DB6147B339E7D0CFB4E", "PE hash mismatch!"
    assert h_inf == "C54609311B8F13150E939CE293BF575FF5D1BB52BCDBD61090E9A211E8AC0AC2", "INF hash mismatch!"
    print("EXACT BIT-FOR-BIT MATCH WITH MICROSOFT WHQL CATALOG HASHES!")

    cert_dir = "/home/antigravity/np05j-woa/out/testsign_certs"
    tmp_cat = "/tmp/test_v2.cat"
    build_signed_cat_v2(
        [
            ("qciommu8480.sys", os.path.join(base, "qciommu8480.sys"), False),
            ("qciommu8480.inf", os.path.join(base, "qciommu8480.inf"), False),
        ],
        ["acpi\\qcom0ff9"],
        tmp_cat,
        os.path.join(cert_dir, "np05j_leaf.crt"),
        os.path.join(cert_dir, "np05j_leaf.key"),
        os.path.join(cert_dir, "np05j_testsign.crt"),
    )
    for fn in ("qciommu8480.sys", "qciommu8480.inf"):
        r = subprocess.run(
            [
                "osslsigncode", "verify",
                "-CAfile", os.path.join(cert_dir, "np05j_testsign.crt"),
                "-catalog", tmp_cat,
                "-in", os.path.join(base, fn),
            ],
            capture_output=True,
            text=True,
        )
        print(f"osslsigncode verify -catalog {fn}: rc={r.returncode}")
        if r.returncode != 0:
            print(r.stdout, r.stderr)
    os.remove(tmp_cat)
