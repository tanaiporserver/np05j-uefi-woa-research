#!/usr/bin/env python3
"""Comprehensive end-to-end verification suite for np05j-woa-re-kit."""
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

PLUGIN_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WS_ROOT = "/Users/porserver/Documents/Decompile_Org_8480"

QCDX_SYS = os.path.join(WS_ROOT, "src_8480/Driver/qcdx8480_5000/qcdxkm8480.sys")
QCPEP_SYS = os.path.join(WS_ROOT, "np05j_pack21_whea124_fix_20261215/01_qcpep8750_patched_signed/qcpep8750.sys")
RESET_EFI = os.path.join(WS_ROOT, "NP05J_SM8750_Round2_ACPI_UEFI_BootShell_Fix_20261214/uefi/ResetSystemRuntimeDxe/ResetSystemRuntimeDxe_NP05J_v12.efi")
DSDT_LIVE = os.path.join(WS_ROOT, "usb_ramdump_live_20261218_183515/tables/acpi_live/DSDT_cfc87018.dsl")
RAMDUMP_LIVE = os.path.join(WS_ROOT, "usb_ramdump_live_20261218_183515")
DTS_SILICON = "/Users/porserver/Downloads/vendor_boot_5.dts"


def run_hook(script_rel: str, payload: dict, extra_env: dict = None) -> dict:
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        [sys.executable, os.path.join(PLUGIN_ROOT, script_rel)],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        cwd=PLUGIN_ROOT,
        env=env,
        timeout=10,
    )
    assert proc.returncode == 0, f"{script_rel} exited {proc.returncode}: stderr={proc.stderr}"
    return json.loads(proc.stdout.strip())


def test_manifests_rules_and_skills() -> None:
    # 1. plugin.json
    pj = json.load(open(os.path.join(PLUGIN_ROOT, "plugin.json")))
    allowed_keys = {
        "name", "displayName", "version", "description", "logo",
        "suggestedPrompts", "author", "homepage", "repository", "disabled",
    }
    assert set(pj.keys()).issubset(allowed_keys), f"Unknown plugin.json keys: {set(pj.keys()) - allowed_keys}"
    assert pj["name"] == "np05j-woa-re-kit"
    assert len(pj["suggestedPrompts"]) == 3

    # 2. rules/AGENTS.md < 4 KB and no YAML frontmatter
    rules_txt = open(os.path.join(PLUGIN_ROOT, "rules/AGENTS.md"), "rb").read()
    assert len(rules_txt) < 4096, f"AGENTS.md exceeds 4 KB: {len(rules_txt)}"
    assert not rules_txt.startswith(b"---"), "Plugin rules/AGENTS.md must not have frontmatter"

    # 3. hooks.json schema check (PreToolUse/PostToolUse grouped, Stop FLAT!)
    hj = json.load(open(os.path.join(PLUGIN_ROOT, "hooks.json")))
    assert len(hj) == 4
    for hname, hdef in hj.items():
        if "PreToolUse" in hdef:
            for grp in hdef["PreToolUse"]:
                assert "matcher" in grp and "hooks" in grp, f"PreToolUse {hname} must be grouped"
        if "PostToolUse" in hdef:
            for grp in hdef["PostToolUse"]:
                assert "matcher" in grp and "hooks" in grp, f"PostToolUse {hname} must be grouped"
        if "Stop" in hdef:
            for item in hdef["Stop"]:
                assert "command" in item and "hooks" not in item, f"Stop {hname} MUST be flat handler array!"

    # 4. mcp_config.json
    mj = json.load(open(os.path.join(PLUGIN_ROOT, "mcp_config.json")))
    assert "re" in mj["mcpServers"]
    assert mj["mcpServers"]["re"]["command"] == "python3"
    assert "type" not in mj["mcpServers"]["re"]

    # 5. All 7 skills
    expected_skills = [
        "np05j-re-triage-router",
        "np05j-re-qcom-windows-kmd",
        "np05j-re-uefi-firmware",
        "np05j-re-linux-dt-parity",
        "np05j-re-live-mcp-forensics",
        "np05j-re-ghidra-deep-dive",
        "np05j-re-sahara-gunyah-el2",
    ]
    for sk in expected_skills:
        p = os.path.join(PLUGIN_ROOT, "skills", sk, "SKILL.md")
        assert os.path.isfile(p), f"Missing {p}"
        txt = open(p).read()
        assert txt.startswith("---\n") and f"name: {sk}" in txt, f"Invalid frontmatter in {sk}"
    print("[PASS] Manifests, AGENTS.md (<4KB), hooks.json schema (Stop=flat), mcp_config.json, 7 SKILL.md files")


def test_hooks() -> None:
    # Hook 1: guard_pristine_and_secrets.py
    r = run_hook("hooks/guard_pristine_and_secrets.py", {
        "toolCall": {"name": "edit_file", "args": {"Path": "/home/antigravity/np05j-woa/extracted/boot.img", "Replacement": "x"}},
        "cwd": "/home/antigravity/np05j-woa",
    })
    assert r["decision"] == "deny", r

    r = run_hook("hooks/guard_pristine_and_secrets.py", {
        "toolCall": {"name": "write_file", "args": {"Path": "/Users/porserver/Downloads/foo.bin", "Content": "x"}},
        "cwd": WS_ROOT,
    })
    assert r["decision"] == "deny", r

    r = run_hook("hooks/guard_pristine_and_secrets.py", {
        "toolCall": {"name": "write_file", "args": {"Path": "/tmp/test.txt", "Content": "-----BEGIN RSA PRIVATE KEY-----\nabc"}},
        "cwd": WS_ROOT,
    })
    assert r["decision"] == "deny", r

    r = run_hook("hooks/guard_pristine_and_secrets.py", {
        "toolCall": {"name": "run_command", "args": {"CommandLine": "fastboot flash boot_a boot.img"}},
        "cwd": WS_ROOT,
    })
    assert r["decision"] == "force_ask", r

    r = run_hook("hooks/guard_pristine_and_secrets.py", {
        "toolCall": {"name": "run_command", "args": {"CommandLine": "python3 pull.py --SAHARA_RESET"}},
        "cwd": WS_ROOT,
    })
    assert r["decision"] == "force_ask", r

    r = run_hook("hooks/guard_pristine_and_secrets.py", {
        "toolCall": {"name": "run_command", "args": {"CommandLine": "ls -la out/"}},
        "cwd": WS_ROOT,
    })
    assert r["decision"] == "allow", r

    # Fail-closed check on invalid JSON stdin
    proc = subprocess.run(
        [sys.executable, os.path.join(PLUGIN_ROOT, "hooks/guard_pristine_and_secrets.py")],
        input="{not-valid-json",
        text=True,
        capture_output=True,
        cwd=PLUGIN_ROOT,
        timeout=5,
    )
    assert proc.returncode == 0
    fc = json.loads(proc.stdout.strip())
    assert fc["decision"] == "deny", fc

    # Hook 2: enforce_rea_cli_env.py
    fake_env = json.dumps({
        "JAVA_HOME": "/home/antigravity/.local/opt/jdk-25",
        "GHIDRA_INSTALL_DIR": "/home/antigravity/.local/opt/ghidra_12.2_PUBLIC",
        "REA_KUNA_COMMAND": "/home/antigravity/.local/bin/kuna",
    })
    r = run_hook(
        "hooks/enforce_rea_cli_env.py",
        {"toolCall": {"name": "run_command", "args": {"CommandLine": "rea inspect foo.sys"}}},
        extra_env={"NP05J_RE_TEST_FORCE_ENV_JSON": fake_env},
    )
    assert r["decision"] == "allow" and "overwrite" in r
    assert "JAVA_HOME=/home/antigravity/.local/opt/jdk-25" in r["overwrite"]["CommandLine"]

    r = run_hook(
        "hooks/enforce_rea_cli_env.py",
        {"toolCall": {"name": "run_command", "args": {"CommandLine": "JAVA_HOME=/custom rea inspect foo.sys"}}},
        extra_env={"NP05J_RE_TEST_FORCE_ENV_JSON": fake_env},
    )
    assert "overwrite" not in r

    # Hook 3: verify_pe_patch_post.py (PASS -> {}, corrupted CheckSum -> overwriteResult)
    if os.path.isfile(RESET_EFI):
        r = run_hook("hooks/verify_pe_patch_post.py", {
            "toolCall": {"name": "run_command", "args": {"CommandLine": f"python3 tools/patch_test.py {RESET_EFI}"}},
            "cwd": WS_ROOT,
        })
        assert r == {}, f"Expected empty dict on valid PE, got {r}"

        with tempfile.TemporaryDirectory() as td:
            bad_pe = os.path.join(td, "bad.efi")
            buf = bytearray(open(RESET_EFI, "rb").read())
            e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
            struct.pack_into("<I", buf, e_lfanew + 24 + 64, 0xDEADBEEF)
            open(bad_pe, "wb").write(buf)
            r = run_hook("hooks/verify_pe_patch_post.py", {
                "toolCall": {"name": "run_command", "args": {"CommandLine": f"python3 tools/patch_test.py {bad_pe}"}},
                "cwd": td,
            })
            assert "overwriteResult" in r and "CheckSum mismatch" in r["overwriteResult"], r

    # Hook 4: check_disk_and_session_stop.py
    r = run_hook("hooks/check_disk_and_session_stop.py", {
        "continuationActive": False,
        "terminationReason": "NO_TOOL_CALL",
    }, extra_env={"NP05J_RE_TEST_FREE_BYTES": str(10 * 1024**3), "NP05J_RE_TEST_SKIP_PS": "1"})
    assert r["decision"] == "allow", r

    r = run_hook("hooks/check_disk_and_session_stop.py", {
        "continuationActive": False,
        "terminationReason": "NO_TOOL_CALL",
    }, extra_env={"NP05J_RE_TEST_FREE_BYTES": str(512 * 1024**2), "NP05J_RE_TEST_SKIP_PS": "1"})
    assert r["decision"] == "continue" and "GiB free" in r["reason"], r

    r = run_hook("hooks/check_disk_and_session_stop.py", {
        "continuationActive": True,
        "terminationReason": "NO_TOOL_CALL",
    }, extra_env={"NP05J_RE_TEST_FREE_BYTES": str(512 * 1024**2), "NP05J_RE_TEST_SKIP_PS": "1"})
    assert r["decision"] == "allow", "Loop guard failed when continuationActive=True!"
    print("[PASS] All 4 lifecycle hooks verified (fail-closed, force_ask, overwrite, PE postcheck, Stop anti-loop)")


def make_synthetic_mbn_split(td: str) -> str:
    """Create a valid ELF64 split MBN (.mdt + .b02) with PAC/BTI/SB opcodes."""
    mdt = os.path.join(td, "sample_ta.mdt")
    b02 = os.path.join(td, "sample_ta.b02")
    code = struct.pack("<6I", 0xD503245F, 0xD503233F, 0xD50330FF, 0xD2800000, 0xD50323BF, 0xD65F03C0)
    open(b02, "wb").write(code)
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELF64
    ehdr[5] = 1  # LE
    ehdr[6] = 1
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16, 2, 183, 1, 0x80000000, 64, 0, 0, 64, 56, 3, 0, 0, 0)
    ph0 = struct.pack("<IIQQQQQQ", 0, 0, 0, 0, 0, 0, 0, 0x1000)
    ph1 = struct.pack("<IIQQQQQQ", 0, 0x02200000, 0, 0, 0, 0, 0, 0x1000)
    ph2 = struct.pack("<IIQQQQQQ", 1, 5, 0x1000, 0x80000000, 0x80000000, len(code), len(code), 0x1000)
    open(mdt, "wb").write(bytes(ehdr) + ph0 + ph1 + ph2)
    return mdt


def test_mcp_server() -> None:
    srv = os.path.join(PLUGIN_ROOT, "mcp_server/np05j_re_mcp.py")
    proc = subprocess.Popen(
        [sys.executable, srv],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=PLUGIN_ROOT,
    )
    req_id = 0

    def call(method: str, params: dict = None) -> dict:
        nonlocal req_id
        req_id += 1
        msg = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
        proc.stdin.flush()
        line = proc.stdout.readline()
        assert line, f"EOF from MCP server (stderr={proc.stderr.read().decode()})"
        return json.loads(line.decode("utf-8"))

    def call_tool(name: str, args: dict) -> dict:
        resp = call("tools/call", {"name": name, "arguments": args})
        assert "result" in resp and not resp["result"].get("isError"), f"{name} failed: {resp}"
        return json.loads(resp["result"]["content"][0]["text"])

    try:
        init = call("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}})
        assert init["result"]["serverInfo"]["name"] == "np05j-re-mcp"

        tools = call("tools/list")["result"]["tools"]
        names = [t["name"] for t in tools]
        assert len(names) == 8, f"Expected 8 tools, got {names}"

        # 1. qcom_kmd_xml_dump on real qcdxkm8480.sys
        if os.path.isfile(QCDX_SYS):
            r1 = call_tool("qcom_kmd_xml_dump", {"sys_path": QCDX_SYS, "filter": "DSI", "max_results": 10})
            assert r1["count"] > 0, r1
            print(f"  [OK] qcom_kmd_xml_dump(qcdxkm8480.sys): {r1['count']} DSI tags (first={r1['entries'][0]['tag']})")

        # 2. arm64_find_xrefs on real qcpep8750.sys (EnableAmuFeedback) & qcdxkm8480.sys
        if os.path.isfile(QCPEP_SYS):
            r2p = call_tool("arm64_find_xrefs", {"path": QCPEP_SYS, "query": "EnableAmuFeedback", "max_results": 10})
            assert r2p["xref_count"] > 0, f"Expected real ADRP+ADD xref in qcpep8750.sys, got {r2p}"
            print(f"  [OK] arm64_find_xrefs(qcpep8750.sys, EnableAmuFeedback): xrefs={r2p['xref_count']} (first={r2p['xrefs'][0]['kind']} @ {r2p['xrefs'][0]['rva']})")
        if os.path.isfile(QCDX_SYS):
            r2 = call_tool("arm64_find_xrefs", {"path": QCDX_SYS, "query": "DSIDynamicRefreshRates", "max_results": 10})
            assert len(r2["targets_matched"]) > 0, r2
            print(f"  [OK] arm64_find_xrefs(qcdxkm8480.sys, DSIDynamicRefreshRates): targets={len(r2['targets_matched'])}, xrefs={r2['xref_count']}")

        # 3. pe_disasm_arm64 on real ResetSystemRuntimeDxe_NP05J_v12.efi (.text @ 0x10000)
        if os.path.isfile(RESET_EFI):
            r3 = call_tool("pe_disasm_arm64", {"path": RESET_EFI, "address": "0x10000", "count": 8})
            assert len(r3["instructions"]) == 8, r3
            print(f"  [OK] pe_disasm_arm64(ResetSystemRuntimeDxe @ 0x10000): first={r3['instructions'][0]['mnemonic']} {r3['instructions'][0]['op_str']}")

        # 4. patch_preflight_audit on real qcpep8750.sys
        if os.path.isfile(QCPEP_SYS):
            r4 = call_tool("patch_preflight_audit", {"pe_path": QCPEP_SYS, "rva": "0x2de4", "byte_len": 4})
            assert r4["safe_for_patch"] is True, r4
            print(f"  [OK] patch_preflight_audit(qcpep8750.sys @ 0x2de4): before={r4['before_hex']}, safe={r4['safe_for_patch']}, csum_ok={r4['checksum_currently_valid']}")

        # 5. mbn_inspect_split on synthetic ELF64 split MBN
        with tempfile.TemporaryDirectory() as td:
            mdt = make_synthetic_mbn_split(td)
            r5 = call_tool("mbn_inspect_split", {"mdt_path": mdt})
            assert r5["mitigations"]["pac_insns"] >= 1 and r5["mitigations"]["bti_insns"] >= 1 and r5["mitigations"]["sb_insns"] >= 1, r5
            print(f"  [OK] mbn_inspect_split: phdrs={r5['phdr_count']}, mitigations={r5['mitigations']}")

        # 6. dtbo_acpi_lookup on live DSDT + silicon DTS
        roots = [p for p in (DSDT_LIVE, DTS_SILICON) if os.path.isfile(p)]
        if roots:
            r6 = call_tool("dtbo_acpi_lookup", {"query": "0x0098C000", "search_roots": roots, "max_results": 10})
            assert r6["match_count"] > 0, r6
            print(f"  [OK] dtbo_acpi_lookup(0x0098C000): {r6['match_count']} hits")

        # 7. ramdump_triage on real usb_ramdump_live_20261218_183515
        if os.path.isdir(RAMDUMP_LIVE):
            r7 = call_tool("ramdump_triage", {"dump_dir": RAMDUMP_LIVE})
            assert r7["mailbox"]["grmh"]["magic"] == "GRMH"
            assert any("vgic_list_irq" in l for l in r7["hyp_log"]["assert_lines"]), r7
            assert r7["manifest"]["below_0x80000000_count"] == 31, r7
            print(f"  [OK] ramdump_triage(183515): GRMH={r7['mailbox']['grmh']['flags']}, asserts={len(r7['hyp_log']['assert_lines'])}, below_0x80000000={r7['manifest']['below_0x80000000_count']}")

        # 8. arm64_gic_irq_map on INTID 499 + reserved SPI 961
        r8 = call_tool("arm64_gic_irq_map", {
            "irq": "499",
            "dts_path": DTS_SILICON if os.path.isfile(DTS_SILICON) else None,
            "dsdt_path": DSDT_LIVE if os.path.isfile(DSDT_LIVE) else None,
        })
        assert r8["gic_spi_dec"] == 467 and r8["gicd_irouter_pa"] == "0x16006f98", r8
        r8_res = call_tool("arm64_gic_irq_map", {"irq": "961", "is_spi": True})
        assert r8_res["intid_dec"] == 993 and r8_res["gunyah_reserved_warning"] is not None, r8_res
        print(f"  [OK] arm64_gic_irq_map(499): SPI={r8['gic_spi_dec']}, IROUTER={r8['gicd_irouter_pa']}, reserved(961)={r8_res['gunyah_reserved_warning']}")
    finally:
        proc.stdin.close()
        proc.wait(timeout=5)

    # Also verify Content-Length (LSP) framing works
    proc2 = subprocess.Popen([sys.executable, srv], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8")
        proc2.stdin.write(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body)
        proc2.stdin.flush()
        hdr = proc2.stdout.readline().decode("ascii")
        assert hdr.lower().startswith("content-length:"), hdr
        ln = int(hdr.split(":", 1)[1].strip())
        _ = proc2.stdout.readline()
        resp = json.loads(proc2.stdout.read(ln).decode("utf-8"))
        assert resp["id"] == 1 and resp["result"] == {}
    finally:
        proc2.stdin.close()
        proc2.wait(timeout=5)
    print("[PASS] Live stdio MCP server verified (all 8 tools on real NP05J artifacts + NDJSON & Content-Length framing)")


def test_skill_scripts() -> None:
    if os.path.isfile(QCPEP_SYS):
        p = subprocess.run([sys.executable, os.path.join(PLUGIN_ROOT, "skills/np05j-re-qcom-windows-kmd/scripts/scan_qcom_sys.py"), QCPEP_SYS], capture_output=True, text=True, check=True)
        d = json.loads(p.stdout)
        assert d["is_arm64"] is True and d["has_pdata"] is True
    if os.path.isdir(RAMDUMP_LIVE):
        p = subprocess.run([sys.executable, os.path.join(PLUGIN_ROOT, "skills/np05j-re-sahara-gunyah-el2/scripts/sahara_el2_triage.py"), RAMDUMP_LIVE], capture_output=True, text=True, check=True)
        d = json.loads(p.stdout)
        assert d["mailbox"]["grmh"]["magic"] == "GRMH"
    # Verify mcp_live_probe.py read-only guard blocks mutating PowerShell
    p = subprocess.run([sys.executable, os.path.join(PLUGIN_ROOT, "skills/np05j-re-live-mcp-forensics/scripts/mcp_live_probe.py"), "--url", "http://127.0.0.1:1/mcp", "--ps", "Set-ItemProperty HKLM:\\Foo Bar 1"], capture_output=True, text=True)
    assert p.returncode == 2 and "Blocked" in p.stdout
    print("[PASS] All skill helper CLI scripts verified")


if __name__ == "__main__":
    test_manifests_rules_and_skills()
    test_hooks()
    test_mcp_server()
    test_skill_scripts()
    print("\nALL TESTS PASSED (0 failures)")
