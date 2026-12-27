// SPDX-License-Identifier: BSD-2-Clause-Patent
// Native Windows on ARM64. No driver, service, persistent state or CRT.
// Only reads ACPI tables through Kernel32. All output goes to stdout.
typedef unsigned char U8;
typedef unsigned int U32;
typedef void *HANDLE;
#define API __declspec(dllimport)
API U32 EnumSystemFirmwareTables(U32, void *, U32);
API U32 GetSystemFirmwareTable(U32, U32, void *, U32);
API U32 GetLastError(void);
API HANDLE GetStdHandle(U32);
API int WriteFile(HANDLE, const void *, U32, U32 *, void *);
API __declspec(noreturn) void ExitProcess(U32);

#define ACPI_PROVIDER 0x41435049u
#define TABLE(a,b,c,d) ((U32)(a) | ((U32)(b)<<8) | ((U32)(c)<<16) | ((U32)(d)<<24))
#define OEM8 TABLE('O','E','M','8')
#define DSDT TABLE('D','S','D','T')
#define IORT TABLE('I','O','R','T')

static U32 ids[1024], count;
static U8 data[960], aux[65536];
static char output[16384];
static U32 used;
static HANDLE stream;
static const char digits[] = "0123456789ABCDEF";
static const U32 src[] = {36,71,72,73,74,144,108,107};
static const char *const names[] = {
    "S036 CmdDb", "S071 PilProxy", "S072 Pil", "S073 Gpi",
    "S074 I2c", "S144 Spi", "S108 WinAcpiUpdate", "S107 AcpiPlatform"
};
static const char *const fields[] = {
    "hit/count/miss/zeroAddress",
    "ready/missing",
    "loaded/matched/slots/pairs",
    "provider/wrap1/wrap2/enabled/GPOK/clock/id/read/on",
    "provider/routes/enabled/hub/converted",
    "provider/TP00/base/irq/pin/enabled/modes/bind",
    "chip/valid/mask/probe/publish/DPBM",
    "tables/checksums/register/set/before/after/seen/calls/pre/post/count/end"
};
static const U8 valueCount[] = {4,2,4,9,5,8,6,12};

static U32 get(const U8 *p) {
    return TABLE(p[0],p[1],p[2],p[3]);
}
static void put(char c) {
    if (used == sizeof output) ExitProcess(10);
    output[used++] = c;
}
static void line(void) { put('\r'); put('\n'); }
static void text(const char *p) { while (*p) put(*p++); }
static void hex(U32 v, U32 n) {
    while (n) put(digits[(v >> (4 * --n)) & 15]);
}
static void item(const char *label, U32 value) {
    text(label); text("=0x"); hex(value,8);
}
static void flush(void) {
    for (U32 pos=0; pos<used;) {
        U32 done=0;
        if (!WriteFile(stream,output+pos,used-pos,&done,0) || !done || done>used-pos)
            ExitProcess(10);
        pos += done;
    }
    used=0;
}
static U32 same(const U8 *a, const char *b, U32 n) {
    for (U32 i=0; i<n; i++) if (a[i]!=(U8)b[i]) return 0;
    return 1;
}
static U32 crc(const U8 *p, U32 n) {
    U32 c=~0u;
    for (U32 i=0; i<n; i++) {
        c ^= p[i];
        for (int j=0; j<8; j++) c=(c>>1) ^ ((c&1) ? 0xedb88320u : 0);
    }
    return ~c;
}
static U32 matches(U32 id) {
    U32 n=0;
    for (U32 i=0; i<count; i++) if (ids[i]==id) n++;
    return n;
}
static U32 valid(const U8 *p,U32 id,U32 n) {
    if (n<36 || get(p)!=id || get(p+4)!=n) return 0;
    U32 sum=0;
    for (U32 i=0; i<n; i++) sum+=p[i];
    return !(sum&255);
}
static U32 schema(void) {
    if (!valid(data,OEM8,960) || data[8]!=1 ||
        !same(data+10,"NUBIA NP05JSC8",14) || get(data+24)!=1 ||
        !same(data+28,"MUS8",4) || get(data+32)!=0x10000 ||
        get(data+36)!=0x10000 || get(data+40)<1 || get(data+40)>3) return 0;
    U32 run=0, ok=0, abi=0, aml=0;
    for (U32 i=0; i<8; i++) {
        const U8 *r=data+64+64*i;
        U32 f=get(r+8);
        if (get(r)!=src[i] || f>255) return 0;
        if (f&1) run |= 1u<<i;
        if (!get(r+4)) ok |= 1u<<i;
        if (f&2) abi |= 1u<<i;
        if (f&8) aml |= 1u<<i;
    }
    return run==get(data+44) && ok==get(data+48) && abi==get(data+52) && aml==get(data+56);
}
static U32 showAux(U32 id, U32 compare) {
    text(id==DSDT ? "DSDT " : "IORT ");
    U32 hits=matches(id);
    if (hits!=1) { item("entries",hits); text(" (not compared)"); line(); return 0; }
    U32 n=GetSystemFirmwareTable(ACPI_PROVIDER,id,aux,sizeof aux);
    if (n>sizeof aux || !valid(aux,id,n)) {
        item("unverified_length",n); line(); return 0;
    }
    U32 c=crc(aux,n);
    item("crc32",c);
    U32 mismatch=0;
    if (id==IORT) {
        if (n==500 && c==0x1711d7e0u) text(" matches checksummed v5 IORT");
        else { text(" differs from checksummed v5 IORT"); mismatch=1; }
    } else if (n==25952 && same(aux+16,"NP05J875",8) &&
               same(aux+0xbe,"\010DPBM\014",6) && same(aux+0x5b93,"\010GPOK\012",6)) {
        item(" DPBM",get(aux+0xc4)); item(" GPOK",aux[0x5b99]);
        if (compare) {
            if ((get(data+64+6*64+8)&1) && get(aux+0xc4)!=get(data+64+6*64+16+20)) mismatch=1;
            if ((get(data+64+3*64+8)&8) && aux[0x5b99]!=get(data+64+3*64+16+16)) mismatch=1;
            if (mismatch) text(" differs from OEM8");
        }
    } else { text(" unexpected v5 AML layout"); mismatch=1; }
    line();
    return mismatch;
}
static const char *const stages[] = {
    "none","validate","chip","provider","clock","GSI-ready","busy","serial",
    "page","space","map","configure","attach","flush","event-ring","tx-alloc",
    "rx-alloc","tx-start","rx-start","post","wait","event-data","check",
    "stop","detach","unmap","restore","done"
};
static const char *const reasons[] = {
    "unknown","clock-unavailable","SE-busy","already-DMA","wrong-protocol",
    "DMA-interface-off","SE-changed","clock-rate-unknown","divider-out-of-range"
};
static U32 rec(U32 index, U32 word) { return get(data+64+index*64+word*4); }
static void showProbe(U32 spi) {
    U32 row=spi ? 5 : 3, flags=rec(row,2);
    U32 status=rec(row,spi ? 12 : 1);
    U32 packed=rec(row,spi ? 13 : 14), detail=rec(row,spi ? 14 : 15);
    U32 counts=spi ? rec(row,15) : 0;
    U32 stage=(packed>>16)&255, slot=(packed>>24)&15;
    U32 ran=get(data+40)==2 && (flags&9)==9 && packed;
    U32 complete=ran && !(flags&64) && !status && slot>=1 && slot<=4 &&
                 rec(3,4)==0x8000000eu && rec(3,5)==30 && rec(3,6)==30;
    U32 nop=complete && (packed&0xf0ffffffu)==0x401b737fu && !counts &&
            (spi ? (flags&0xb0)==0x30 && (detail>>16)>=1 && (detail>>16)<=8 :
                   (flags&0x90)==0x80 && detail==0x04220000u);
    U32 loop=complete && spi && (flags&0xb0)==0x80 && counts==0x00200020u &&
             (packed&0xf0ffffffu)==0x201b3fffu && detail==0x02220000u;
    text(spi ? "GPI2/SPI " : "GPI1 ");
    if (!ran) text("NO_PROBE");
    else if (packed&0x8000u) text("QUARANTINED");
    else if (status) text("FAILED");
    else if (loop) text("LOOPBACK_OK");
    else if (nop) text("NOP_OK");
    else text("INCONSISTENT");
    item(" status",status);
    text(" stage="); text(stage<28 ? stages[stage] : "unknown");
    item(" slot",slot); item(" packed",packed); item(" detail",detail);
    if (spi) {
        item(" tx",counts&65535); item(" rx",counts>>16);
        if (nop) {
            text(" skip="); text(reasons[detail>>16]); item(" SE_FW",detail&65535);
        }
    }
    line();
}
static void showDma(void) {
    if (rec(3,13)!=TABLE('D','M','A','1')) {
        text("No DMA1 record in this snapshot."); line(); return;
    }
    text("DMA1 Boot Services results. NOP_OK verifies a fetch and event only."); line();
    showProbe(0);
    showProbe(1);
    text("I2C external transfer not run. GPI1 record ");
    if (get(data+40)!=2 || !rec(3,14) || (rec(4,2)&9)!=9) text("unavailable");
    else text((rec(4,14)==rec(3,14) && rec(4,15)==rec(3,1)) ? "matches" : "differs");
    text(". No external SPI target tested."); line();
}
static void show(void) {
    text("OEM8 valid NP05JSC8 v1"); line();
    item("phase",get(data+40)); item(" started",get(data+44)); item(" success",get(data+48));
    item(" native",get(data+52)); item(" aml",get(data+56)); item(" tables",get(data+60)); line();
    text("Masks use row order below, bit 0 first. Success refers to the recorded check."); line();
    for (U32 i=0; i<8; i++) {
        const U8 *r=data+64+64*i;
        text(names[i]); item(" status",get(r+4)); item(" flags",get(r+8)); item(" rev",get(r+12));
        if (!(get(r+8)&1)) text(" not collected");
        else if (i==3 && get(r+4)==0x8000000eu && get(r+16)==0x8000000eu && (get(r+8)&8) && !rec(3,14))
            text(" no native GPI provider (expected on v5)");
        else if (get(r+4)) text(" review");
        if (get(r+8)&16) text(" deferred");
        if (get(r+8)&32) text(" partial");
        if (get(r+8)&64) text(" conflict");
        line(); text("  "); text(fields[i]); text("  ");
        for (U32 j=0; j<valueCount[i]; j++) {
            if (j) put('/');
            hex(get(r+16+4*j),8);
        }
        line();
    }
    showDma();
    text("CMD DB resource addresses and attributes, driver 0"); line();
    for (U32 i=0; i<16; i++) {
        const U8 *p=data+576+i*24;
        text("  ");
        for (U32 j=0; j<8; j++) put(p[j]>=33 && p[j]<=126 ? (char)p[j] : ' ');
        item(" status",get(p+20)); item(" addr",get(p+8));
        text(" version="); hex(get(p+12)&65535,4);
        text(" slave="); hex(p[14],2); text(" length="); hex(p[15],2);
        text(" priority="); hex(get(p+16),8); line();
    }
    text("OEM8.hex=");
    for (U32 i=0; i<sizeof data; i++) hex(data[i],2);
    line();
}
static U32 inspect(void) {
    text("NP05J native fullchain v5 | SC8 DMA | read-only ACPI snapshot"); line();
    U32 n=EnumSystemFirmwareTables(ACPI_PROVIDER,ids,sizeof ids);
    if (!n) { item("ACPI enumeration failed, Win32",GetLastError()); line(); return 2; }
    if (n>sizeof ids || n%4) { item("unexpected ACPI ID list size",n); line(); return 2; }
    count=n/4;
    U32 hits=matches(OEM8),code=0;
    if (!hits) { text("OEM8 absent. No SC8 snapshot was visible in this boot."); line(); code=3; }
    else if (hits!=1) { item("duplicate OEM8 entries",hits); line(); code=4; }
    else {
        U32 got=GetSystemFirmwareTable(ACPI_PROVIDER,OEM8,data,sizeof data);
        if (!got) { item("OEM8 read failed, Win32",GetLastError()); line(); code=5; }
        else if (got!=sizeof data || !schema()) {
            item("invalid OEM8 checksum, length, schema or record masks, size",got); line(); code=6;
        } else show();
    }
    U32 difference=showAux(DSDT,!code);
    difference |= showAux(IORT,0);
    return code ? code : (difference ? 7 : 0);
}
void entry(void) {
    stream=GetStdHandle((U32)-11);
    U32 code=inspect();
    item("ReadSc8 return code",code); line();
    flush();
    ExitProcess(code);
}
