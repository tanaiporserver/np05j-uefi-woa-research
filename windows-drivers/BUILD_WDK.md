# Building the 4 Custom NP05J ARM64 KMDF 1.33 Drivers (Linux Native OR Windows EWDK)

All 4 custom NP05J SM8750 EL1 WDF drivers are **already pre-compiled, verified, and SHA-256 test-signed** (`np05j_testsign.crt`, valid `2015–2045`) inside `windows-drivers/<Driver>/<Driver>.sys` and staged into `out/np05j_driver_staging/`.

## Method 1 (Recommended — Native Linux, ZERO Wine, ZERO Windows, ~4 Seconds)

Uses **LLVM `clang-cl` + `lld-link`** directly on Ubuntu/Debian Linux against Microsoft's official NuGet packages (`Microsoft.Windows.WDK.ARM64` + `Microsoft.Windows.SDK.CPP` `10.0.28000.3231` — ~210 MB total vs 14 GB EWDK ISO!) with a case-insensitive Clang VFS overlay and bit-exact MSVC WDK section flags:

```bash
# Prerequisites on Ubuntu 24.04:
#   sudo apt-get install -y clang-18 lld-18 osslsigncode python3-pefile

python3 /home/antigravity/np05j-woa/tools/build_custom_wdf_linux.py
```

### Critical Linux Cross-Compile Technical Rules (Solved in `build_custom_wdf_linux.py`)
1. **Case-Insensitive VFS Overlay (`-Xclang -ivfsoverlay`)**: WDK `wdf.h` includes mixed-case headers (e.g. `WdfQueryInterface.h` on disk as `wdfqueryinterface.h`); Clang's JSON VFS overlay (`"case-sensitive": false`) solves this cleanly without mutating headers.
2. **KMDF Context Section Placement (`-DWDF_TYPE_DEFAULT_SECTION_NAME=".rdata"`)**: Prevents `clang-cl` from emitting a duplicate Read-Only `.data` section separate from RW `.data`.
3. **ARM64 Static Helper Lib (`libcntpr.lib`)**: Required by `vhfkm.lib` (`SynapticsTcmSpi.sys`) for `_Interlocked*` and `__security_push_cookie`/`__security_pop_cookie`.
4. **Bit-Exact MSVC WDK PE Section Flags in `lld-link`**:
   - `/SECTION:INIT,ERD` (`0x62000020`, Execute|Read|Discardable) — **CRITICAL**: `/SECTION:INIT,d` alone strips `ER` in `lld-link`, causing instant BSOD `0xFC` when `FxDriverEntry` calls `__security_init_cookie` inside `INIT`!
   - `/SECTION:.text,ERP` (`0x68000020`), `/SECTION:.rdata,RP` (`0x48000040`), `/SECTION:.data,RWP` (`0xC8000040`), `/SECTION:.pdata,RP` (`0x48000040`) — marks kernel sections `NOT_PAGED` (`0x08000000`).
   - `/MERGE:.impcall=.rdata` — eliminates `Flags=0x00000000` `.impcall` metadata emitted by MSVC-built `wdfdriverentry.lib`.
   - `/RELEASE /INTEGRITYCHECK /GUARD:CF /TSAWARE:NO` — computes valid PE CheckSum (required by `ci.dll` / `MmLoadSystemImage`) and enables ARM64 CFG.
5. **Test-Signing on Linux**: `osslsigncode sign -h sha256` with our backdated `2015–2045` CA (`out/testsign_certs/np05j_testsign.{crt,key}`).

---

## Method 2 (Alternative — Windows EWDK / Visual Studio ARM64)

Launch `LaunchBuildEnv.cmd` from Microsoft EWDK (`10.0.26100` or `10.0.28000`) targeting `ARM64` and compile each driver with `cl.exe /kernel` + `link.exe /MACHINE:ARM64 /SUBSYSTEM:NATIVE /DRIVER /ENTRY:FxDriverEntry` against `wdfdriverentry.lib wdfldr.lib ntoskrnl.lib hal.lib bufferoverflowfastfailk.lib libcntpr.lib` (+ `vhfkm.lib` for `SynapticsTcmSpi`).
