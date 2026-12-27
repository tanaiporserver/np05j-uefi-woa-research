/*
 * Np05jUsbFnFilter.c — nubia REDMAGIC Astra (NP05J, SM8750 EL1)
 * Unified USB 3.2 Gen 2 Host + Function Lower Filter Driver v2.2.1.0
 *
 * KMDF 1.33 Lower Filter under:
 *   - Host mode:     usbxhci.sys (URS\VEN_PNP&DEV_0CA1&HOST / URS\PNP0CA1&HOST / URS\QCOMFFE1&HOST)
 *   - Function mode: ufxsynopsys.sys (URS\VEN_PNP&DEV_0CA1&FUNCTION / URS\PNP0CA1&FUNCTION / URS\QCOMFFE1&FUNCTION)
 *
 * Restores silicon-verified SM8750 USB hardware state safely at EL1 without any SMC/HVC calls:
 *   1. PMIH0108 eusb2-repeater@fd00 (EE0-guarded SPMI v7): EN_CTL1=0x80, IUSB2=0x0A, HSDISC=0x02,
 *      FORCE_EN_5/FORCE_VAL_5 BIT6 = 1 (Host) / 0 (Function).
 *   2. SM8750 QMP USB3/DP Combo PHY (0x088E8000, GCC CBCR 0x00139068 guarded): replays full 166-pair
 *      SERDES/TX/RX/PCS init sequence from vendor_boot_5.dts whenever PCS_STATUS1.BIT6 != 0 or
 *      Type-C CC orientation (TLMM GPIO 61) changed.
 *   3. SM8750 DWC3 + QSCRATCH: Host mode enforces GUCTL1, GUCTL3, GSBUSCFG1, GRXTHRCFG, LU3LFPSRXTIM,
 *      LLUCTL (10 Gbps Gen 2), U1/U2-off, and PCS-gated GCFG; Function mode enforces Gen 2 DCFG.DEVSPD=5
 *      + QSCRATCH VBUS/Lane0 overrides.
 */

#include <ntddk.h>
#include <wdf.h>
#include "../Common/Np05jHwBus.h"
#include "core/UsbFnGen2Core.h"
#include "core/Sm8750QmpInitSeq.h"

#define NP05J_USBFN_PARAMS_REGPATH \
    L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\Np05jUsbFnFilter\\Parameters"

#define NP05J_SPMI_APID_MAP_PA   0x0C402000LL
#define NP05J_SPMI_APID_MAP_LEN  0x00001000U
#define NP05J_SPMI_CNFG_PA       0x0C42D000LL
#define NP05J_SPMI_CNFG_LEN      0x00002000U
#define NP05J_SPMI_OBSRVR_PA     0x0C440000LL
#define NP05J_SPMI_OBSRVR_LEN    0x00008000U
#define NP05J_SPMI_CHNLS_PA      0x0C500000LL
#define NP05J_SPMI_CHNLS_LEN     0x00400000U

/* Shared across Host/Function instances to track which QMP Type-C orientation was last full-initialized */
static volatile LONG g_LastQmpInitTypeC = 0;

typedef struct _USBFN_FLT_CTX {
    WDFDEVICE           Device;
    WDFTIMER            PostResetTimer;
    WDFWORKITEM         DiagWorkItem;
    KSPIN_LOCK          Lock;
    NP05J_FILTER_ROLE   Role;
    PVOID               Dwc3Base;
    SIZE_T              Dwc3Len;
    PVOID               QmpBase;
    SIZE_T              QmpLen;
    PVOID               GccQmpBase;
    SIZE_T              GccQmpLen;
    PVOID               Gpio61Base;
    SIZE_T              Gpio61Len;
    NP05J_SPMI_V7       Spmi;
    LONG                Eusb2Apid;
    BOOLEAN             Eusb2OwnedByEe0;
    BOOLEAN             RepeaterSaved;
    UCHAR               OrigForceEn5;
    UCHAR               OrigForceVal5;
    UCHAR               LastEusb2Status;
    UCHAR               LastEusb2EnCtl1;
    UCHAR               LastEusb2ForceEn5;
    UCHAR               LastEusb2ForceVal5;
    USBFN_GEN2_POLICY   Policy;
    BOOLEAN             ManageRepeater;
    BOOLEAN             ManageQmpPhy;
    BOOLEAN             InD0;
    ULONG               StepIndex;
    ULONG               ReapplyCount;
    ULONG               QmpReinitCount;
    ULONG               LastPcsStatus1;
    ULONG               LastQmpTypeCCtrl;
    ULONG               LastGccQmpCbcr;
    USBFN_GEN2_REGS     LastRegs;
} USBFN_FLT_CTX, *PUSBFN_FLT_CTX;

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(USBFN_FLT_CTX, GetUsbFnFltCtx)

EVT_WDF_DRIVER_DEVICE_ADD              UsbFnEvtDeviceAdd;
EVT_WDF_DEVICE_PREPARE_HARDWARE        UsbFnEvtPrepareHardware;
EVT_WDF_DEVICE_RELEASE_HARDWARE        UsbFnEvtReleaseHardware;
EVT_WDF_DEVICE_D0_ENTRY                UsbFnEvtD0Entry;
EVT_WDF_DEVICE_D0_EXIT                 UsbFnEvtD0Exit;
EVT_WDF_TIMER                          UsbFnPostResetTimerCb;
EVT_WDF_WORKITEM                       UsbFnDiagWorkItemCb;

static __inline ULONG UsbFnRd32(_In_ PVOID Base, _In_ ULONG Offset)
{
    return READ_REGISTER_ULONG((volatile ULONG *)((PUCHAR)Base + Offset));
}

static __inline VOID UsbFnWr32(_In_ PVOID Base, _In_ ULONG Offset, _In_ ULONG Val)
{
    WRITE_REGISTER_ULONG((volatile ULONG *)((PUCHAR)Base + Offset), Val);
}

static ULONG UsbFnReadRegDword(_In_ HANDLE KeyHandle, _In_ PCWSTR Name, _In_ ULONG DefaultVal)
{
    UNICODE_STRING valName;
    UCHAR buf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)];
    ULONG resultLen = 0;
    NTSTATUS st;

    RtlInitUnicodeString(&valName, Name);
    st = ZwQueryValueKey(KeyHandle, &valName, KeyValuePartialInformation, buf, sizeof(buf), &resultLen);
    if (NT_SUCCESS(st)) {
        PKEY_VALUE_PARTIAL_INFORMATION info = (PKEY_VALUE_PARTIAL_INFORMATION)buf;
        if (info->Type == REG_DWORD && info->DataLength >= sizeof(ULONG)) {
            return *(const ULONG *)info->Data;
        }
    }
    return DefaultVal;
}

static VOID UsbFnWriteRegDword(_In_ HANDLE KeyHandle, _In_ PCWSTR Name, _In_ ULONG Value)
{
    UNICODE_STRING valName;
    RtlInitUnicodeString(&valName, Name);
    (VOID)ZwSetValueKey(KeyHandle, &valName, 0, REG_DWORD, &Value, sizeof(Value));
}

static BOOLEAN UsbFnWstrContainsAsciiI(_In_reads_(HaystackChars) PCWSTR Haystack, _In_ SIZE_T HaystackChars, _In_ PCSTR Needle)
{
    SIZE_T nLen = 0;
    while (Needle[nLen] != '\0') {
        nLen++;
    }
    if (nLen == 0 || HaystackChars < nLen) {
        return FALSE;
    }
    for (SIZE_T i = 0; i + nLen <= HaystackChars; i++) {
        BOOLEAN match = TRUE;
        for (SIZE_T j = 0; j < nLen; j++) {
            WCHAR c = Haystack[i + j];
            CHAR nc = Needle[j];
            if (c >= L'a' && c <= L'z') {
                c = (WCHAR)(c - L'a' + L'A');
            }
            if (nc >= 'a' && nc <= 'z') {
                nc = (CHAR)(nc - 'a' + 'A');
            }
            if ((WCHAR)(UCHAR)nc != c) {
                match = FALSE;
                break;
            }
        }
        if (match) {
            return TRUE;
        }
    }
    return FALSE;
}

static NP05J_FILTER_ROLE UsbFnDetectDeviceRole(_In_ WDFDEVICE Device)
{
    WDFKEY hDevKey = NULL;
    ULONG roleVal = 0;
    NTSTATUS st;
    WDFMEMORY hwidMem = NULL;

    st = WdfDeviceOpenRegistryKey(Device, PLUGPLAY_REGKEY_DEVICE, KEY_READ, WDF_NO_OBJECT_ATTRIBUTES, &hDevKey);
    if (NT_SUCCESS(st) && hDevKey != NULL) {
        UNICODE_STRING valName;
        RtlInitUnicodeString(&valName, L"Np05jFilterRole");
        if (NT_SUCCESS(WdfRegistryQueryULong(hDevKey, &valName, &roleVal))) {
            WdfRegistryClose(hDevKey);
            if (roleVal == NP05J_ROLE_HOST) {
                return NP05J_ROLE_HOST;
            }
            if (roleVal == NP05J_ROLE_FUNCTION) {
                return NP05J_ROLE_FUNCTION;
            }
        } else {
            WdfRegistryClose(hDevKey);
        }
    }

    st = WdfDeviceAllocAndQueryProperty(Device, DevicePropertyHardwareID, NonPagedPoolNx, WDF_NO_OBJECT_ATTRIBUTES, &hwidMem);
    if (NT_SUCCESS(st) && hwidMem != NULL) {
        SIZE_T bytes = 0;
        PCWSTR buf = (PCWSTR)WdfMemoryGetBuffer(hwidMem, &bytes);
        NP05J_FILTER_ROLE detected = NP05J_ROLE_UNKNOWN;
        if (buf != NULL && bytes >= sizeof(WCHAR)) {
            SIZE_T chars = bytes / sizeof(WCHAR);
            if (UsbFnWstrContainsAsciiI(buf, chars, "&HOST")) {
                detected = NP05J_ROLE_HOST;
            } else if (UsbFnWstrContainsAsciiI(buf, chars, "&FUNCTION")) {
                detected = NP05J_ROLE_FUNCTION;
            }
        }
        WdfObjectDelete(hwidMem);
        if (detected != NP05J_ROLE_UNKNOWN) {
            return detected;
        }
    }

    return NP05J_ROLE_FUNCTION;
}

static VOID UsbFnLoadParameters(_Inout_ PUSBFN_FLT_CTX Ctx)
{
    UNICODE_STRING keyPath;
    OBJECT_ATTRIBUTES oa;
    HANDLE hKey = NULL;
    NTSTATUS st;

    Ctx->Policy.enable_gen2_ssp = true;
    Ctx->Policy.disable_u1u2 = true;
    Ctx->Policy.disable_lpm = true;
    Ctx->ManageRepeater = TRUE;
    Ctx->ManageQmpPhy = TRUE;

    RtlInitUnicodeString(&keyPath, NP05J_USBFN_PARAMS_REGPATH);
    InitializeObjectAttributes(&oa, &keyPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    st = ZwOpenKey(&hKey, KEY_READ, &oa);
    if (NT_SUCCESS(st)) {
        Ctx->Policy.enable_gen2_ssp = (UsbFnReadRegDword(hKey, L"EnableGen2Ssp", 1U) != 0U);
        Ctx->Policy.disable_u1u2    = (UsbFnReadRegDword(hKey, L"DisableU1U2", 1U) != 0U);
        Ctx->Policy.disable_lpm     = (UsbFnReadRegDword(hKey, L"DisableLpm", 1U) != 0U);
        Ctx->ManageRepeater         = (UsbFnReadRegDword(hKey, L"ManageRepeater", 1U) != 0U) ? TRUE : FALSE;
        Ctx->ManageQmpPhy           = (UsbFnReadRegDword(hKey, L"ManageQmpPhy", 1U) != 0U) ? TRUE : FALSE;
        ZwClose(hKey);
    }
}

static BOOLEAN UsbFnCheckQmpLockedLocked(_Inout_ PUSBFN_FLT_CTX Ctx)
{
    ULONG cbcr;
    ULONG pcsStat;

    if (Ctx->GccQmpBase == NULL || Ctx->QmpBase == NULL) {
        return FALSE;
    }

    cbcr = UsbFnRd32(Ctx->GccQmpBase, NP05J_GCC_QMP_AUX_CBCR_OFF);
    Ctx->LastGccQmpCbcr = cbcr;
    if (!UsbFnIsQmpAuxClkOn(cbcr)) {
        return FALSE;
    }

    pcsStat = UsbFnRd32(Ctx->QmpBase, NP05J_QMP_PCS_STATUS1);
    Ctx->LastPcsStatus1 = pcsStat;
    Ctx->LastQmpTypeCCtrl = UsbFnRd32(Ctx->QmpBase, NP05J_QMP_COM_TYPEC_CTRL);
    return UsbFnIsQmpLocked(pcsStat) ? TRUE : FALSE;
}

/* Must be called at PASSIVE_LEVEL (D0Entry) — replays all 166 SM8750 QMP USB3 SERDES/PCS pairs if unlocked or flipped */
static BOOLEAN UsbFnEnsureQmpPhyLockedPassive(_Inout_ PUSBFN_FLT_CTX Ctx)
{
    ULONG cbcr;
    ULONG gpio61;
    ULONG desiredTypeC;
    ULONG curTypeC;
    ULONG finalTypeC;
    ULONG curMode;
    ULONG curPwrDn;
    ULONG pcsStat;
    ULONG lastInit;
    ULONG targetMode;
    KIRQL oldIrql;

    if (!Ctx->ManageQmpPhy || Ctx->GccQmpBase == NULL || Ctx->QmpBase == NULL) {
        return FALSE;
    }

    cbcr = UsbFnRd32(Ctx->GccQmpBase, NP05J_GCC_QMP_AUX_CBCR_OFF);
    if (!UsbFnIsQmpAuxClkOn(cbcr)) {
        KeAcquireSpinLock(&Ctx->Lock, &oldIrql);
        Ctx->LastGccQmpCbcr = cbcr;
        KeReleaseSpinLock(&Ctx->Lock, oldIrql);
        return FALSE;
    }

    curTypeC = UsbFnRd32(Ctx->QmpBase, NP05J_QMP_COM_TYPEC_CTRL);
    if (Ctx->Gpio61Base != NULL) {
        gpio61 = UsbFnRd32(Ctx->Gpio61Base, NP05J_TLMM_GPIO61_IN_OUT_OFF);
        desiredTypeC = UsbFnTypeCCtrlFromGpio61(gpio61);
    } else {
        desiredTypeC = ((curTypeC & 0x03U) == 0x03U) ? 0x03U : 0x02U;
    }

    curMode  = UsbFnRd32(Ctx->QmpBase, NP05J_QMP_COM_PHY_MODE_CTRL) & 0x03U;
    curPwrDn = UsbFnRd32(Ctx->QmpBase, NP05J_QMP_COM_POWER_DOWN_CTRL) & 0x01U;
    pcsStat  = UsbFnRd32(Ctx->QmpBase, NP05J_QMP_PCS_STATUS1);
    lastInit = (ULONG)InterlockedCompareExchange(&g_LastQmpInitTypeC, 0, 0);

    if (!UsbFnNeedQmpReinitEx(curPwrDn, curMode, pcsStat, curTypeC, lastInit, desiredTypeC)) {
        if (lastInit == 0U) {
            (VOID)InterlockedExchange(&g_LastQmpInitTypeC, (LONG)desiredTypeC);
        }
        finalTypeC = UsbFnRd32(Ctx->QmpBase, NP05J_QMP_COM_TYPEC_CTRL);
        KeAcquireSpinLock(&Ctx->Lock, &oldIrql);
        Ctx->LastGccQmpCbcr   = cbcr;
        Ctx->LastPcsStatus1   = pcsStat;
        Ctx->LastQmpTypeCCtrl = finalTypeC;
        KeReleaseSpinLock(&Ctx->Lock, oldIrql);
        return TRUE;
    }

    targetMode = (curMode == 0x03U) ? 0x03U : 0x01U;

    /* Exact SM8750 QMP USB3 PHY sequence (UsbConfigDxe @ 0x9fd8..0xa070 + vendor_boot_5.dts 166 pairs) */
    UsbFnWr32(Ctx->QmpBase, NP05J_QMP_PCS_SW_RESET,        0x01U);
    UsbFnWr32(Ctx->QmpBase, NP05J_QMP_COM_SW_RESET,        0x01U);
    UsbFnWr32(Ctx->QmpBase, NP05J_QMP_COM_POWER_DOWN_CTRL, 0x01U);
    UsbFnWr32(Ctx->QmpBase, NP05J_QMP_COM_PHY_MODE_CTRL,   targetMode);
    UsbFnWr32(Ctx->QmpBase, NP05J_QMP_COM_TYPEC_CTRL,      desiredTypeC);
    UsbFnWr32(Ctx->QmpBase, NP05J_QMP_PCS_PWR_DN_CTRL,     0x01U);

    for (ULONG i = 0U; i < NP05J_QMP_USB3_INIT_COUNT; i++) {
        UsbFnWr32(Ctx->QmpBase, (ULONG)g_Sm8750QmpUsb3InitSeq[i].off, (ULONG)g_Sm8750QmpUsb3InitSeq[i].val);
    }

    KeStallExecutionProcessor(50U);
    UsbFnWr32(Ctx->QmpBase, NP05J_QMP_COM_SW_RESET,  0x00U);
    UsbFnWr32(Ctx->QmpBase, NP05J_QMP_COM_SWI_CTRL,  0x00U);
    UsbFnWr32(Ctx->QmpBase, NP05J_QMP_PCS_SW_RESET,  0x00U);
    UsbFnWr32(Ctx->QmpBase, NP05J_QMP_PCS_START_CTRL, 0x03U);
    KeStallExecutionProcessor(50U);

    for (ULONG poll = 0U; poll < 25U; poll++) {
        pcsStat = UsbFnRd32(Ctx->QmpBase, NP05J_QMP_PCS_STATUS1);
        if (UsbFnIsQmpLocked(pcsStat)) {
            break;
        }
        LARGE_INTEGER wait1ms;
        wait1ms.QuadPart = -10000LL; /* 1 ms PASSIVE_LEVEL delay (avoids 5.2ms CPU busy-spin stall) */
        KeDelayExecutionThread(KernelMode, FALSE, &wait1ms);
    }

    (VOID)InterlockedExchange(&g_LastQmpInitTypeC, (LONG)desiredTypeC);
    finalTypeC = UsbFnRd32(Ctx->QmpBase, NP05J_QMP_COM_TYPEC_CTRL);
    KeAcquireSpinLock(&Ctx->Lock, &oldIrql);
    Ctx->LastGccQmpCbcr   = cbcr;
    Ctx->QmpReinitCount++;
    Ctx->LastPcsStatus1   = pcsStat;
    Ctx->LastQmpTypeCCtrl = finalTypeC;
    KeReleaseSpinLock(&Ctx->Lock, oldIrql);
    return UsbFnIsQmpLocked(pcsStat) ? TRUE : FALSE;
}

static VOID UsbFnProgramRepeaterPassive(_Inout_ PUSBFN_FLT_CTX Ctx, _In_ BOOLEAN HostMode)
{
    UCHAR enCtl1 = 0;
    UCHAR en5 = 0;
    UCHAR val5 = 0;
    UCHAR stReg = 0;
    KIRQL oldIrql;

    if (!Ctx->ManageRepeater || !Ctx->Eusb2OwnedByEe0 || Ctx->Eusb2Apid < 0) {
        return;
    }

    /* 1. Ensure PMIH0108 eusb2-repeater@fd00 is enabled + NP05J DTBO override tuning (0x51=0x0A, 0x53=0x02) */
    if (NT_SUCCESS(SpmiV7ReadByteByApid(&Ctx->Spmi, (ULONG)Ctx->Eusb2Apid, NP05J_EUSB2_REG_EN_CTL1, &enCtl1))) {
        UCHAR wantEn = (UCHAR)(enCtl1 | NP05J_EUSB2_RPTR_EN_BIT);
        if (wantEn != enCtl1) {
            (VOID)SpmiV7WriteByteByApid(&Ctx->Spmi, (ULONG)Ctx->Eusb2Apid, NP05J_EUSB2_REG_EN_CTL1, wantEn);
        }
    }
    (VOID)SpmiV7WriteByteByApid(&Ctx->Spmi, (ULONG)Ctx->Eusb2Apid, NP05J_EUSB2_REG_TUNE_IUSB2, NP05J_EUSB2_VAL_TUNE_IUSB2);
    (VOID)SpmiV7WriteByteByApid(&Ctx->Spmi, (ULONG)Ctx->Eusb2Apid, NP05J_EUSB2_REG_TUNE_HSDISC, NP05J_EUSB2_VAL_TUNE_HSDISC);

    /* 2. Apply phy-qcom-eusb2-repeater Host vs Device 19.2 MHz clock override (0xE8 / 0xED BIT6) */
    if (NT_SUCCESS(SpmiV7ReadByteByApid(&Ctx->Spmi, (ULONG)Ctx->Eusb2Apid, NP05J_EUSB2_REG_FORCE_EN_5, &en5)) &&
        NT_SUCCESS(SpmiV7ReadByteByApid(&Ctx->Spmi, (ULONG)Ctx->Eusb2Apid, NP05J_EUSB2_REG_FORCE_VAL_5, &val5))) {
        if (!Ctx->RepeaterSaved) {
            Ctx->OrigForceEn5  = en5;
            Ctx->OrigForceVal5 = val5;
            Ctx->RepeaterSaved = TRUE;
        }
        en5  = UsbFnComputeRepeaterForceByte(en5, HostMode ? true : false);
        val5 = UsbFnComputeRepeaterForceByte(val5, HostMode ? true : false);
        (VOID)SpmiV7WriteByteByApid(&Ctx->Spmi, (ULONG)Ctx->Eusb2Apid, NP05J_EUSB2_REG_FORCE_EN_5, en5);
        (VOID)SpmiV7WriteByteByApid(&Ctx->Spmi, (ULONG)Ctx->Eusb2Apid, NP05J_EUSB2_REG_FORCE_VAL_5, val5);
    }

    (VOID)SpmiV7ReadByteByApid(&Ctx->Spmi, (ULONG)Ctx->Eusb2Apid, NP05J_EUSB2_REG_STATUS, &stReg);
    (VOID)SpmiV7ReadByteByApid(&Ctx->Spmi, (ULONG)Ctx->Eusb2Apid, NP05J_EUSB2_REG_EN_CTL1, &enCtl1);
    KeAcquireSpinLock(&Ctx->Lock, &oldIrql);
    Ctx->LastEusb2Status    = stReg;
    Ctx->LastEusb2EnCtl1    = enCtl1;
    Ctx->LastEusb2ForceEn5  = en5;
    Ctx->LastEusb2ForceVal5 = val5;
    KeReleaseSpinLock(&Ctx->Lock, oldIrql);
}

static VOID UsbFnReadAllRegs(_In_ PVOID Base, _Out_ USBFN_GEN2_REGS *Regs)
{
    Regs->gsnpsid   = UsbFnRd32(Base, NP05J_DWC3_GSNPSID);
    Regs->gcfg      = UsbFnRd32(Base, NP05J_QSCRATCH_GENERAL_CFG);
    Regs->hspc      = UsbFnRd32(Base, NP05J_QSCRATCH_HS_PHY_CTRL);
    Regs->sspc      = UsbFnRd32(Base, NP05J_QSCRATCH_SS_PHY_CTRL);
    Regs->gsbuscfg1 = UsbFnRd32(Base, NP05J_DWC3_GSBUSCFG1);
    Regs->grxthrcfg = UsbFnRd32(Base, NP05J_DWC3_GRXTHRCFG);
    Regs->gctl      = UsbFnRd32(Base, NP05J_DWC3_GCTL);
    Regs->guctl1    = UsbFnRd32(Base, NP05J_DWC3_GUCTL1);
    Regs->u2pc      = UsbFnRd32(Base, NP05J_DWC3_GUSB2PHYCFG0);
    Regs->u3pp      = UsbFnRd32(Base, NP05J_DWC3_GUSB3PIPECTL0);
    Regs->guctl3    = UsbFnRd32(Base, NP05J_DWC3_GUCTL3);
    Regs->dcfg      = UsbFnRd32(Base, NP05J_DWC3_DCFG);
    Regs->dctl      = UsbFnRd32(Base, NP05J_DWC3_DCTL);
    Regs->dsts      = UsbFnRd32(Base, NP05J_DWC3_DSTS);
    Regs->lu3lfps   = UsbFnRd32(Base, NP05J_DWC31_LINK_LU3LFPSRXTIM);
    Regs->lluctl    = UsbFnRd32(Base, NP05J_DWC3_LLUCTL);
}

static VOID UsbFnApplyProgrammingLocked(_Inout_ PUSBFN_FLT_CTX Ctx, _In_ BOOLEAN IsPostReset)
{
    USBFN_GEN2_REGS orig;
    USBFN_GEN2_REGS next;
    BOOLEAN qmpLocked;

    if (Ctx->Dwc3Base == NULL) {
        return;
    }

    UsbFnReadAllRegs(Ctx->Dwc3Base, &orig);
    if (!UsbFnIsValidSnpsId(orig.gsnpsid)) {
        Ctx->LastRegs = orig;
        return;
    }

    /* Do not touch DWC3 registers while ufxsynopsys.sys has DCTL.CSFTRST (BIT30) active:
     * briefly poll (<= 50 us at DISPATCH_LEVEL), and bail out to retry on next timer tick if still resetting. */
    if (Ctx->Role == NP05J_ROLE_FUNCTION && UsbFnIsSoftResetActive(orig.dctl)) {
        ULONG dctlNow = orig.dctl;
        for (ULONG poll = 0U; poll < 10U; poll++) {
            KeStallExecutionProcessor(5U);
            dctlNow = UsbFnRd32(Ctx->Dwc3Base, NP05J_DWC3_DCTL);
            if (!UsbFnIsSoftResetActive(dctlNow)) {
                break;
            }
        }
        if (UsbFnIsSoftResetActive(dctlNow)) {
            orig.dctl = dctlNow;
            Ctx->LastRegs = orig;
            return;
        }
        UsbFnReadAllRegs(Ctx->Dwc3Base, &orig);
        if (!UsbFnIsValidSnpsId(orig.gsnpsid) || UsbFnIsSoftResetActive(orig.dctl)) {
            Ctx->LastRegs = orig;
            return;
        }
    }

    qmpLocked = UsbFnCheckQmpLockedLocked(Ctx);
    next = orig;

    if (Ctx->Role == NP05J_ROLE_HOST) {
        UsbFnComputeHostRegs(&next, &Ctx->Policy, qmpLocked ? true : false);
    } else {
        UsbFnComputeDeviceRegsEx(&next, &Ctx->Policy, IsPostReset ? true : false, qmpLocked ? true : false);
    }

    if (next.gcfg != orig.gcfg) {
        UsbFnWr32(Ctx->Dwc3Base, NP05J_QSCRATCH_GENERAL_CFG, next.gcfg);
    }
    if (next.hspc != orig.hspc) {
        UsbFnWr32(Ctx->Dwc3Base, NP05J_QSCRATCH_HS_PHY_CTRL, next.hspc);
    }
    if (next.sspc != orig.sspc) {
        UsbFnWr32(Ctx->Dwc3Base, NP05J_QSCRATCH_SS_PHY_CTRL, next.sspc);
    }
    if (next.gsbuscfg1 != orig.gsbuscfg1) {
        UsbFnWr32(Ctx->Dwc3Base, NP05J_DWC3_GSBUSCFG1, next.gsbuscfg1);
    }
    if (next.grxthrcfg != orig.grxthrcfg) {
        UsbFnWr32(Ctx->Dwc3Base, NP05J_DWC3_GRXTHRCFG, next.grxthrcfg);
    }
    if (next.gctl != orig.gctl) {
        UsbFnWr32(Ctx->Dwc3Base, NP05J_DWC3_GCTL, next.gctl);
    }
    if (next.guctl1 != orig.guctl1) {
        UsbFnWr32(Ctx->Dwc3Base, NP05J_DWC3_GUCTL1, next.guctl1);
    }
    if (next.u2pc != orig.u2pc) {
        UsbFnWr32(Ctx->Dwc3Base, NP05J_DWC3_GUSB2PHYCFG0, next.u2pc);
    }
    if (next.u3pp != orig.u3pp) {
        UsbFnWr32(Ctx->Dwc3Base, NP05J_DWC3_GUSB3PIPECTL0, next.u3pp);
    }
    if (next.guctl3 != orig.guctl3) {
        UsbFnWr32(Ctx->Dwc3Base, NP05J_DWC3_GUCTL3, next.guctl3);
    }
    if (next.lu3lfps != orig.lu3lfps) {
        UsbFnWr32(Ctx->Dwc3Base, NP05J_DWC31_LINK_LU3LFPSRXTIM, next.lu3lfps);
    }
    if (next.lluctl != orig.lluctl) {
        UsbFnWr32(Ctx->Dwc3Base, NP05J_DWC3_LLUCTL, next.lluctl);
    }
    if (Ctx->Role == NP05J_ROLE_FUNCTION &&
        Ctx->Policy.disable_u1u2 &&
        !UsbFnIsHostModeGctl(next.gctl) &&
        next.dctl != orig.dctl) {
        ULONG liveDctl = UsbFnRd32(Ctx->Dwc3Base, NP05J_DWC3_DCTL);
        ULONG liveGctl = UsbFnRd32(Ctx->Dwc3Base, NP05J_DWC3_GCTL);
        if (!UsbFnIsSoftResetActive(liveDctl) && !UsbFnIsHostModeGctl(liveGctl)) {
            /* Explicitly mask out CSFTRST (BIT30) and ULSTCHNGREQ (bits[8:5]) so RMW can never re-trigger reset/link cmd */
            ULONG safeDctl = liveDctl & ~(NP05J_DWC3_DCTL_U1U2_MASK |
                                          NP05J_DWC3_DCTL_CSFTRST |
                                          NP05J_DWC3_DCTL_ULSTCHNGREQ_MASK);
            if (safeDctl != liveDctl) {
                UsbFnWr32(Ctx->Dwc3Base, NP05J_DWC3_DCTL, safeDctl);
            }
        }
    }
    if (Ctx->Role == NP05J_ROLE_FUNCTION &&
        !UsbFnIsHostModeGctl(next.gctl) &&
        next.dcfg != orig.dcfg) {
        ULONG liveDctl = UsbFnRd32(Ctx->Dwc3Base, NP05J_DWC3_DCTL);
        ULONG liveGctl = UsbFnRd32(Ctx->Dwc3Base, NP05J_DWC3_GCTL);
        if (!UsbFnIsSoftResetActive(liveDctl) && !UsbFnIsHostModeGctl(liveGctl)) {
            UsbFnWr32(Ctx->Dwc3Base, NP05J_DWC3_DCFG, next.dcfg);
        }
    }

    UsbFnReadAllRegs(Ctx->Dwc3Base, &Ctx->LastRegs);
}

static VOID UsbFnUnmapResources(_Inout_ PUSBFN_FLT_CTX Ctx)
{
    if (Ctx->Dwc3Base != NULL) {
        MmUnmapIoSpace(Ctx->Dwc3Base, Ctx->Dwc3Len);
        Ctx->Dwc3Base = NULL;
        Ctx->Dwc3Len = 0;
    }
    if (Ctx->QmpBase != NULL) {
        MmUnmapIoSpace(Ctx->QmpBase, Ctx->QmpLen);
        Ctx->QmpBase = NULL;
        Ctx->QmpLen = 0;
    }
    if (Ctx->GccQmpBase != NULL) {
        MmUnmapIoSpace(Ctx->GccQmpBase, Ctx->GccQmpLen);
        Ctx->GccQmpBase = NULL;
        Ctx->GccQmpLen = 0;
    }
    if (Ctx->Gpio61Base != NULL) {
        MmUnmapIoSpace(Ctx->Gpio61Base, Ctx->Gpio61Len);
        Ctx->Gpio61Base = NULL;
        Ctx->Gpio61Len = 0;
    }
    if (Ctx->Spmi.ApidMapBase != NULL) {
        MmUnmapIoSpace(Ctx->Spmi.ApidMapBase, Ctx->Spmi.ApidMapLen);
        Ctx->Spmi.ApidMapBase = NULL;
    }
    if (Ctx->Spmi.CnfgBase != NULL) {
        MmUnmapIoSpace(Ctx->Spmi.CnfgBase, Ctx->Spmi.CnfgLen);
        Ctx->Spmi.CnfgBase = NULL;
    }
    if (Ctx->Spmi.ObsrvrBase != NULL) {
        MmUnmapIoSpace(Ctx->Spmi.ObsrvrBase, Ctx->Spmi.ObsrvrLen);
        Ctx->Spmi.ObsrvrBase = NULL;
    }
    if (Ctx->Spmi.ChnlsBase != NULL) {
        MmUnmapIoSpace(Ctx->Spmi.ChnlsBase, Ctx->Spmi.ChnlsLen);
        Ctx->Spmi.ChnlsBase = NULL;
    }
    Ctx->Eusb2Apid = -1;
    Ctx->Eusb2OwnedByEe0 = FALSE;
}

VOID UsbFnDiagWorkItemCb(_In_ WDFWORKITEM WorkItem)
{
    WDFDEVICE device = (WDFDEVICE)WdfWorkItemGetParentObject(WorkItem);
    PUSBFN_FLT_CTX ctx = GetUsbFnFltCtx(device);
    KIRQL oldIrql;
    USBFN_GEN2_REGS snap;
    LONG apid;
    BOOLEAN owned;
    ULONG reapply, qmpReinit, pcsStat, qmpTypeC, gccCbcr, roleVal;
    UCHAR eSt, eEn, eFEn, eFVal;
    BOOLEAN inD0;
    UNICODE_STRING keyPath;
    OBJECT_ATTRIBUTES oa;
    HANDLE hKey = NULL;
    NTSTATUS st;

    KeAcquireSpinLock(&ctx->Lock, &oldIrql);
    snap      = ctx->LastRegs;
    apid      = ctx->Eusb2Apid;
    owned     = ctx->Eusb2OwnedByEe0;
    reapply   = ctx->ReapplyCount;
    qmpReinit = ctx->QmpReinitCount;
    pcsStat   = ctx->LastPcsStatus1;
    qmpTypeC  = ctx->LastQmpTypeCCtrl;
    gccCbcr   = ctx->LastGccQmpCbcr;
    roleVal   = (ULONG)ctx->Role;
    eSt       = ctx->LastEusb2Status;
    eEn       = ctx->LastEusb2EnCtl1;
    eFEn      = ctx->LastEusb2ForceEn5;
    eFVal     = ctx->LastEusb2ForceVal5;
    inD0      = ctx->InD0;
    KeReleaseSpinLock(&ctx->Lock, oldIrql);

    RtlInitUnicodeString(&keyPath, NP05J_USBFN_PARAMS_REGPATH);
    InitializeObjectAttributes(&oa, &keyPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    st = ZwCreateKey(&hKey, KEY_WRITE, &oa, 0, NULL, REG_OPTION_NON_VOLATILE, NULL);
    if (NT_SUCCESS(st)) {
        UsbFnWriteRegDword(hKey, L"DriverVersion",   0x00020201U);
        UsbFnWriteRegDword(hKey, L"LastRole",        roleVal);
        UsbFnWriteRegDword(hKey, L"LastGsnpsid",     snap.gsnpsid);
        UsbFnWriteRegDword(hKey, L"LastGcfg",        snap.gcfg);
        UsbFnWriteRegDword(hKey, L"LastHspc",        snap.hspc);
        UsbFnWriteRegDword(hKey, L"LastSspc",        snap.sspc);
        UsbFnWriteRegDword(hKey, L"LastGctl",        snap.gctl);
        UsbFnWriteRegDword(hKey, L"LastGuctl1",      snap.guctl1);
        UsbFnWriteRegDword(hKey, L"LastGuctl3",      snap.guctl3);
        UsbFnWriteRegDword(hKey, L"LastGsbuscfg1",   snap.gsbuscfg1);
        UsbFnWriteRegDword(hKey, L"LastGrxthrcfg",   snap.grxthrcfg);
        UsbFnWriteRegDword(hKey, L"LastLu3Lfps",     snap.lu3lfps);
        UsbFnWriteRegDword(hKey, L"LastDcfg",        snap.dcfg);
        UsbFnWriteRegDword(hKey, L"LastDsts",        snap.dsts);
        UsbFnWriteRegDword(hKey, L"LastLluctl",      snap.lluctl);
        UsbFnWriteRegDword(hKey, L"LastPcsStatus1",  pcsStat);
        UsbFnWriteRegDword(hKey, L"LastQmpTypeC",    qmpTypeC);
        UsbFnWriteRegDword(hKey, L"LastGccQmpCbcr",  gccCbcr);
        UsbFnWriteRegDword(hKey, L"QmpReinitCount",  qmpReinit);
        UsbFnWriteRegDword(hKey, L"LastEusb2Apid",   (ULONG)apid);
        UsbFnWriteRegDword(hKey, L"LastEusb2Owned",  owned ? 1U : 0U);
        UsbFnWriteRegDword(hKey, L"LastEusb2Regs",   ((ULONG)eSt << 24) | ((ULONG)eEn << 16) | ((ULONG)eFEn << 8) | (ULONG)eFVal);
        UsbFnWriteRegDword(hKey, L"ReapplyCount",    reapply);
        UsbFnWriteRegDword(hKey, L"InDeviceMode",    (inD0 && roleVal == NP05J_ROLE_FUNCTION) ? 1U : 0U);
        UsbFnWriteRegDword(hKey, L"InHostMode",      (inD0 && roleVal == NP05J_ROLE_HOST) ? 1U : 0U);
        ZwClose(hKey);
    }
}

VOID UsbFnPostResetTimerCb(_In_ WDFTIMER Timer)
{
    WDFDEVICE device = (WDFDEVICE)WdfTimerGetParentObject(Timer);
    PUSBFN_FLT_CTX ctx = GetUsbFnFltCtx(device);
    KIRQL oldIrql;
    ULONG nextDelayMs = 0;
    BOOLEAN enqueueDiag = FALSE;

    KeAcquireSpinLock(&ctx->Lock, &oldIrql);
    if (ctx->InD0 && ctx->Dwc3Base != NULL) {
        UsbFnApplyProgrammingLocked(ctx, TRUE);
        ctx->ReapplyCount++;
        ctx->StepIndex++;
        nextDelayMs = UsbFnNextReapplyDelayMs(ctx->StepIndex);
        if (nextDelayMs != 0U) {
            (VOID)WdfTimerStart(ctx->PostResetTimer, WDF_REL_TIMEOUT_IN_MS(nextDelayMs));
        } else {
            enqueueDiag = TRUE;
        }
    }
    KeReleaseSpinLock(&ctx->Lock, oldIrql);

    if (enqueueDiag && ctx->DiagWorkItem != NULL) {
        WdfWorkItemEnqueue(ctx->DiagWorkItem);
    }
}

NTSTATUS UsbFnEvtPrepareHardware(
    _In_ WDFDEVICE Device,
    _In_ WDFCMRESLIST ResourcesRaw,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PUSBFN_FLT_CTX ctx = GetUsbFnFltCtx(Device);
    ULONG count;
    PHYSICAL_ADDRESS pa;

    (void)ResourcesRaw;

    UsbFnUnmapResources(ctx);

    if (ResourcesTranslated != NULL) {
        count = WdfCmResourceListGetCount(ResourcesTranslated);
        for (ULONG i = 0; i < count; i++) {
            PCM_PARTIAL_RESOURCE_DESCRIPTOR desc = WdfCmResourceListGetDescriptor(ResourcesTranslated, i);
            if (desc != NULL && desc->Type == CmResourceTypeMemory &&
                desc->u.Memory.Length >= NP05J_DWC3_PHYS_LEN) {
                ctx->Dwc3Base = MmMapIoSpaceEx(desc->u.Memory.Start, NP05J_DWC3_PHYS_LEN, PAGE_READWRITE | PAGE_NOCACHE);
                if (ctx->Dwc3Base != NULL) {
                    ctx->Dwc3Len = NP05J_DWC3_PHYS_LEN;
                    break;
                }
            }
        }
    }

    if (ctx->Dwc3Base == NULL) {
        pa.QuadPart = (LONGLONG)NP05J_DWC3_PHYS_BASE;
        ctx->Dwc3Base = MmMapIoSpaceEx(pa, NP05J_DWC3_PHYS_LEN, PAGE_READWRITE | PAGE_NOCACHE);
        if (ctx->Dwc3Base != NULL) {
            ctx->Dwc3Len = NP05J_DWC3_PHYS_LEN;
        }
    }

    if (ctx->Dwc3Base == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* Map QMP USB3 PHY (0x088E8000), GCC AUX CBCR guard (0x00139000), and TLMM GPIO61 (0x0F13D000) */
    pa.QuadPart = (LONGLONG)NP05J_QMP_PHYS_BASE;
    ctx->QmpBase = MmMapIoSpaceEx(pa, NP05J_QMP_PHYS_LEN, PAGE_READWRITE | PAGE_NOCACHE);
    ctx->QmpLen  = (ctx->QmpBase != NULL) ? NP05J_QMP_PHYS_LEN : 0U;

    pa.QuadPart = (LONGLONG)NP05J_GCC_QMP_AUX_CBCR_PAGE;
    ctx->GccQmpBase = MmMapIoSpaceEx(pa, NP05J_GCC_QMP_AUX_CBCR_LEN, PAGE_READWRITE | PAGE_NOCACHE);
    ctx->GccQmpLen  = (ctx->GccQmpBase != NULL) ? NP05J_GCC_QMP_AUX_CBCR_LEN : 0U;

    pa.QuadPart = (LONGLONG)NP05J_TLMM_GPIO61_PAGE;
    ctx->Gpio61Base = MmMapIoSpaceEx(pa, NP05J_TLMM_GPIO61_LEN, PAGE_READWRITE | PAGE_NOCACHE);
    ctx->Gpio61Len  = (ctx->Gpio61Base != NULL) ? NP05J_TLMM_GPIO61_LEN : 0U;

    /* Map SPMI v7 ARB regions strictly for EE0-owned PMIH0108 eusb2-repeater@fd00 check */
    pa.QuadPart = NP05J_SPMI_APID_MAP_PA;
    ctx->Spmi.ApidMapBase = MmMapIoSpaceEx(pa, NP05J_SPMI_APID_MAP_LEN, PAGE_READWRITE | PAGE_NOCACHE);
    ctx->Spmi.ApidMapLen  = (ctx->Spmi.ApidMapBase != NULL) ? NP05J_SPMI_APID_MAP_LEN : 0U;

    pa.QuadPart = NP05J_SPMI_CNFG_PA;
    ctx->Spmi.CnfgBase = MmMapIoSpaceEx(pa, NP05J_SPMI_CNFG_LEN, PAGE_READWRITE | PAGE_NOCACHE);
    ctx->Spmi.CnfgLen  = (ctx->Spmi.CnfgBase != NULL) ? NP05J_SPMI_CNFG_LEN : 0U;

    pa.QuadPart = NP05J_SPMI_OBSRVR_PA;
    ctx->Spmi.ObsrvrBase = MmMapIoSpaceEx(pa, NP05J_SPMI_OBSRVR_LEN, PAGE_READWRITE | PAGE_NOCACHE);
    ctx->Spmi.ObsrvrLen  = (ctx->Spmi.ObsrvrBase != NULL) ? NP05J_SPMI_OBSRVR_LEN : 0U;

    pa.QuadPart = NP05J_SPMI_CHNLS_PA;
    ctx->Spmi.ChnlsBase = MmMapIoSpaceEx(pa, NP05J_SPMI_CHNLS_LEN, PAGE_READWRITE | PAGE_NOCACHE);
    ctx->Spmi.ChnlsLen  = (ctx->Spmi.ChnlsBase != NULL) ? NP05J_SPMI_CHNLS_LEN : 0U;

    ctx->Eusb2Apid = SpmiV7FindApid(&ctx->Spmi, NP05J_EUSB2_RPTR_SID, NP05J_EUSB2_RPTR_PERIPH);
    if (ctx->Eusb2Apid >= 0 && SpmiV7IsApidOwnedByEe0(&ctx->Spmi, (ULONG)ctx->Eusb2Apid)) {
        ctx->Eusb2OwnedByEe0 = TRUE;
    } else {
        ctx->Eusb2OwnedByEe0 = FALSE;
    }

    return STATUS_SUCCESS;
}

NTSTATUS UsbFnEvtReleaseHardware(
    _In_ WDFDEVICE Device,
    _In_ WDFCMRESLIST ResourcesTranslated
    )
{
    PUSBFN_FLT_CTX ctx = GetUsbFnFltCtx(Device);
    KIRQL oldIrql;

    (void)ResourcesTranslated;

    KeAcquireSpinLock(&ctx->Lock, &oldIrql);
    ctx->InD0 = FALSE;
    KeReleaseSpinLock(&ctx->Lock, oldIrql);

    if (ctx->PostResetTimer != NULL) {
        (VOID)WdfTimerStop(ctx->PostResetTimer, TRUE);
    }
    if (ctx->DiagWorkItem != NULL) {
        WdfWorkItemFlush(ctx->DiagWorkItem);
    }

    UsbFnUnmapResources(ctx);
    return STATUS_SUCCESS;
}

NTSTATUS UsbFnEvtD0Entry(
    _In_ WDFDEVICE Device,
    _In_ WDF_POWER_DEVICE_STATE PreviousState
    )
{
    PUSBFN_FLT_CTX ctx = GetUsbFnFltCtx(Device);
    KIRQL oldIrql;
    ULONG delayMs;
    BOOLEAN isHost = (ctx->Role == NP05J_ROLE_HOST) ? TRUE : FALSE;

    (void)PreviousState;

    /* 1. Program PMIH0108 eusb2-repeater@fd00 for Host vs Function mode at PASSIVE_LEVEL */
    UsbFnProgramRepeaterPassive(ctx, isHost);

    /* 2. Ensure SM8750 QMP USB3 PHY is locked in the active CC1/CC2 orientation (166-pair init if needed) */
    (VOID)UsbFnEnsureQmpPhyLockedPassive(ctx);

    /* 3. Apply DWC3 + QSCRATCH Host/Function programming immediately and re-apply after FDO HCRST/soft-reset */
    KeAcquireSpinLock(&ctx->Lock, &oldIrql);
    ctx->InD0 = TRUE;
    ctx->StepIndex = 0U;
    UsbFnApplyProgrammingLocked(ctx, FALSE);
    ctx->ReapplyCount++;
    delayMs = UsbFnNextReapplyDelayMs(0U);
    if (ctx->PostResetTimer != NULL && delayMs != 0U) {
        (VOID)WdfTimerStart(ctx->PostResetTimer, WDF_REL_TIMEOUT_IN_MS(delayMs));
    }
    KeReleaseSpinLock(&ctx->Lock, oldIrql);

    if (ctx->DiagWorkItem != NULL) {
        WdfWorkItemEnqueue(ctx->DiagWorkItem);
    }

    return STATUS_SUCCESS;
}

NTSTATUS UsbFnEvtD0Exit(
    _In_ WDFDEVICE Device,
    _In_ WDF_POWER_DEVICE_STATE TargetState
    )
{
    PUSBFN_FLT_CTX ctx = GetUsbFnFltCtx(Device);
    KIRQL oldIrql;

    (void)TargetState;

    /* Mark InD0=FALSE BEFORE stopping timer so in-flight UsbFnPostResetTimerCb cannot re-arm itself! */
    KeAcquireSpinLock(&ctx->Lock, &oldIrql);
    ctx->InD0 = FALSE;
    KeReleaseSpinLock(&ctx->Lock, oldIrql);

    if (ctx->PostResetTimer != NULL) {
        (VOID)WdfTimerStop(ctx->PostResetTimer, TRUE);
    }
    if (ctx->DiagWorkItem != NULL) {
        WdfWorkItemFlush(ctx->DiagWorkItem);
    }

    KeAcquireSpinLock(&ctx->Lock, &oldIrql);
    if (ctx->Role == NP05J_ROLE_FUNCTION && ctx->Dwc3Base != NULL) {
        USBFN_GEN2_REGS regs;
        UsbFnReadAllRegs(ctx->Dwc3Base, &regs);
        if (UsbFnIsValidSnpsId(regs.gsnpsid)) {
            UsbFnComputeExitCleanup(&regs);
            UsbFnWr32(ctx->Dwc3Base, NP05J_QSCRATCH_HS_PHY_CTRL, regs.hspc);
            UsbFnWr32(ctx->Dwc3Base, NP05J_QSCRATCH_SS_PHY_CTRL, regs.sspc);
            UsbFnReadAllRegs(ctx->Dwc3Base, &ctx->LastRegs);
        }
    }
    KeReleaseSpinLock(&ctx->Lock, oldIrql);

    if (ctx->Role == NP05J_ROLE_FUNCTION && ctx->ManageRepeater &&
        ctx->Eusb2OwnedByEe0 && ctx->Eusb2Apid >= 0 && ctx->RepeaterSaved) {
        UsbFnProgramRepeaterPassive(ctx, TRUE);
    }

    return STATUS_SUCCESS;
}

NTSTATUS UsbFnEvtDeviceAdd(
    _In_ WDFDRIVER Driver,
    _Inout_ PWDFDEVICE_INIT DeviceInit
    )
{
    WDF_PNPPOWER_EVENT_CALLBACKS pnpCallbacks;
    WDF_OBJECT_ATTRIBUTES objAttr;
    WDF_TIMER_CONFIG timerCfg;
    WDF_WORKITEM_CONFIG wiCfg;
    WDFDEVICE device;
    PUSBFN_FLT_CTX ctx;
    NTSTATUS st;

    (void)Driver;

    WdfFdoInitSetFilter(DeviceInit);

    WDF_PNPPOWER_EVENT_CALLBACKS_INIT(&pnpCallbacks);
    pnpCallbacks.EvtDevicePrepareHardware = UsbFnEvtPrepareHardware;
    pnpCallbacks.EvtDeviceReleaseHardware = UsbFnEvtReleaseHardware;
    pnpCallbacks.EvtDeviceD0Entry         = UsbFnEvtD0Entry;
    pnpCallbacks.EvtDeviceD0Exit          = UsbFnEvtD0Exit;
    WdfDeviceInitSetPnpPowerEventCallbacks(DeviceInit, &pnpCallbacks);

    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&objAttr, USBFN_FLT_CTX);
    st = WdfDeviceCreate(&DeviceInit, &objAttr, &device);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    ctx = GetUsbFnFltCtx(device);
    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->Device = device;
    ctx->Eusb2Apid = -1;
    ctx->Role = UsbFnDetectDeviceRole(device);
    KeInitializeSpinLock(&ctx->Lock);
    UsbFnLoadParameters(ctx);

    WDF_TIMER_CONFIG_INIT(&timerCfg, UsbFnPostResetTimerCb);
    timerCfg.AutomaticSerialization = FALSE;
    WDF_OBJECT_ATTRIBUTES_INIT(&objAttr);
    objAttr.ExecutionLevel = WdfExecutionLevelDispatch;
    objAttr.ParentObject = device;
    st = WdfTimerCreate(&timerCfg, &objAttr, &ctx->PostResetTimer);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    WDF_WORKITEM_CONFIG_INIT(&wiCfg, UsbFnDiagWorkItemCb);
    WDF_OBJECT_ATTRIBUTES_INIT(&objAttr);
    objAttr.ParentObject = device;
    st = WdfWorkItemCreate(&wiCfg, &objAttr, &ctx->DiagWorkItem);
    if (!NT_SUCCESS(st)) {
        return st;
    }

    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
{
    WDF_DRIVER_CONFIG cfg;
    WDF_DRIVER_CONFIG_INIT(&cfg, UsbFnEvtDeviceAdd);
    return WdfDriverCreate(DriverObject, RegistryPath, WDF_NO_OBJECT_ATTRIBUTES, &cfg, WDF_NO_HANDLE);
}
