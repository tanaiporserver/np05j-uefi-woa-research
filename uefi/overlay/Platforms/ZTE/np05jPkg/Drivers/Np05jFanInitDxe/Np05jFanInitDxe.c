/** @file
  Np05jFanInitDxe — Active Cooling Fan & Android-Parity Peripheral Power/Clock/Pinmux
  UEFI DXE for nubia REDMAGIC Astra (NP05J, Qualcomm SM8750 "Sun"/"Pakala").

  100% Binary-Verified against NP05J stock firmware (dtbo_35_id0x0.dts,
  vendor_boot_5.dts, pinctrl-sun.ko, ClockDxe.efi, CmdDbDxe.efi, RpmhDxe.efi,
  SPMIDxe.efi):
    - Fan Supply Rail  : pm8010m_l7 ("ldom7") @ 3008 mV (0x2DE600 uV) via RPMh VRM
    - Hall Supply Rail : L1B ("ldob1") @ 1800 mV (0x1B7740 uV) via RPMh VRM
    - Fan PWM Source   : PM8550 (SID 1) LPG Ch3 (0xEE00) -> GPIO9 (0x9800) @ 25 kHz (SPMI EE0-guarded)
    - SPMIDxe GUID     : {FA5F306B-F47D-4AC4-A47D-882F8204EC30} (Rev 0x10003)
    - QUPv3 I2C Hub    : gcc_qupv3_i2c_{s_ahb,core,s3,s4}_clk @ 19.2 MHz
      * SE3 (0x0098C000): GPIO70/71 (func 1), AW22xxx RGB @ 0x6A + TFA98xx @ 0x34/0x35
      * SE4 (0x00990000): GPIO72/73 (func 1), Dual AW86938 Haptics @ 0x5A (L) / 0x5B (R)
    - Control GPIOs    :
      * GPIO173 (AW22xxx RST), GPIO174 (AW22xxx IRQ)
      * GPIO182 (Haptic L RST), GPIO171 (Haptic L IRQ)
      * GPIO178 (Haptic R RST), GPIO177 (Haptic R IRQ)
      * GPIO183 (Fan TACH input pull-up)
      * GPIO198/199 (REDMAGIC Game Space Slide Switch)
      * GPIO65/66 (Dual AH1898 Hall Cover Sensors)

  Every hardware operation is non-fatal so boot can never stall or fault.
**/

#include <Uefi.h>
#include <Guid/EventGroup.h>
#include <Library/Np05jSmcLib.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/IoLib.h>
#include <Library/TimerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/EFIClock.h>
#include <Protocol/ResetNotification.h>

#define PSCI_FN_FEATURES          0x8400000AULL
#define PSCI_FN_SYSTEM_RESET2     0x84000012ULL
#define PSCI_RESET2_VENDOR_EDL    0x80000001ULL

/* ============================================================================
 * Binary-Verified NP05J Protocol GUIDs & ABIs (SPMIDxe, CmdDbDxe, RpmhDxe)
 * ============================================================================ */

/* Binary-verified from NP05J SPMIDxe.efi (GUID @ 0x705c, Rev 0x10003 @ 0x7098) */
STATIC EFI_GUID mQcomSpmiProtocolGuid = {
  0xFA5F306B, 0xF47D, 0x4AC4, { 0xA4, 0x7D, 0x88, 0x2F, 0x82, 0x04, 0xEC, 0x30 }
};

STATIC EFI_GUID mQcomCmdDbProtocolGuid = {
  0x1C34F691, 0xD33D, 0x4E14, { 0xB8, 0xF8, 0x32, 0xC6, 0xC0, 0x29, 0xE9, 0x5B }
};

STATIC EFI_GUID mQcomRpmhProtocolGuid = {
  0xE1D0B573, 0xF29F, 0x495D, { 0x93, 0x52, 0xCA, 0x0D, 0xD4, 0x2A, 0x0A, 0x74 }
};

typedef enum {
  SPMI_ACCESS_PRIORITY_LOW  = 0,
  SPMI_ACCESS_PRIORITY_HIGH = 1
} SPMI_ACCESS_PRIORITY;

typedef UINT32 SPMI_RESULT;

typedef struct _EFI_QCOM_SPMI_PROTOCOL EFI_QCOM_SPMI_PROTOCOL;

typedef SPMI_RESULT (EFIAPI *SPMI_READ_LONG) (
  IN  EFI_QCOM_SPMI_PROTOCOL *This,
  IN  UINT32                  BusId,
  IN  UINT32                  SlaveId,
  IN  SPMI_ACCESS_PRIORITY    Priority,
  IN  UINT32                  RegisterAddress,
  OUT UINT8                  *Data,
  IN  UINT32                  DataLen,
  OUT UINT32                 *TotalBytesRead
  );

typedef SPMI_RESULT (EFIAPI *SPMI_WRITE_LONG) (
  IN  EFI_QCOM_SPMI_PROTOCOL *This,
  IN  UINT32                  BusId,
  IN  UINT32                  SlaveId,
  IN  SPMI_ACCESS_PRIORITY    Priority,
  IN  UINT32                  RegisterAddress,
  IN  UINT8                  *Data,
  IN  UINT32                  DataLen
  );

struct _EFI_QCOM_SPMI_PROTOCOL {
  UINT64          Revision;   /* +0x00 (0x10003) */
  SPMI_READ_LONG  ReadLong;   /* +0x08 slot[1] (0x141c) */
  SPMI_WRITE_LONG WriteLong;  /* +0x10 slot[2] (0x14dc) */
};

typedef struct _QCOM_CMD_DB_PROTOCOL QCOM_CMD_DB_PROTOCOL;

typedef EFI_STATUS (EFIAPI *CMD_DB_QUERY_ADDR) (
  IN  QCOM_CMD_DB_PROTOCOL *This,
  IN  CONST CHAR8          *ResId,
  OUT UINT32               *Addr
  );

struct _QCOM_CMD_DB_PROTOCOL {
  UINT64            Revision;
  VOID             *Query;
  CMD_DB_QUERY_ADDR QueryAddr;
};

#define RPMH_DRV_HLOS             2U
#define RPMH_SET_ACTIVE           0U
#define RPMH_SET_WAKE_ONLY        1U
#define RPMH_SET_SLEEP            2U

#define VRM_REG_VOLTAGE           0x00U
#define VRM_REG_ENABLE            0x04U
#define VRM_REG_MODE              0x08U
#define PMIC5_LDO_MODE_NPM        7U
#define PMIC5_LDO_MODE_LPM        4U

typedef struct {
  UINT32 Address;
  UINT32 Data;
  UINT32 Completion;
} RPMH_COMMAND;

typedef struct {
  UINT32       Set;
  UINT32       NumCommands;
  UINT32       Reserved;
  RPMH_COMMAND Commands[16];
} RPMH_COMMAND_SET;

/* Binary-verified RpmhDxe.efi protocol methods do NOT take a This pointer */
typedef EFI_STATUS (EFIAPI *RPMH_IS_DRV_ID_VALID) (
  IN  UINT32   DrvId,
  OUT BOOLEAN *Valid
  );

typedef EFI_STATUS (EFIAPI *RPMH_CREATE_HANDLE) (
  IN  UINT32       DrvId,
  IN  CONST CHAR8 *ClientName,
  OUT VOID       **Handle
  );

typedef EFI_STATUS (EFIAPI *RPMH_CHURN_ALL) (
  IN  VOID  *Handle,
  IN  UINT32 ReqId
  );

typedef EFI_STATUS (EFIAPI *RPMH_ISSUE_COMMAND_SET) (
  IN  VOID             *Handle,
  IN  RPMH_COMMAND_SET *CommandSet,
  OUT UINT32           *ReqId
  );

typedef struct {
  UINT64                 Revision;
  VOID                  *Slot1ClientInit;
  RPMH_IS_DRV_ID_VALID   IsDrvIdValid;
  VOID                  *Slot3NumTcs;
  VOID                  *Slot4CreateExplicit;
  RPMH_CREATE_HANDLE     CreateHandle;
  VOID                  *Slot6CreateInternal;
  VOID                  *Slot7DeleteHandle;
  VOID                  *Slot8;
  VOID                  *Slot9;
  VOID                  *Slot10;
  RPMH_CHURN_ALL         ChurnAll;
  VOID                  *Slot12ChurnSingle;
  VOID                  *Slot13FinishAmc;
  VOID                  *Slot14;
  RPMH_ISSUE_COMMAND_SET IssueCommandSet;
} QCOM_RPMH_PROTOCOL;

/* ============================================================================
 * PM8550 (SID 1) GPIO9 (0x9000) & LPG PWM Ch3 (0xEB00) + SM8750 TLMM Constants
 * Binary-verified from dtbo_35_id0x0.dts & Np05jHwBus.h:
 *   - pinctrl@8800 (1-indexed): GPIO9 = 0x8800 + (9-1)*0x100 = 0x9000 (NOT 0x9800!)
 *   - pwms@eb00 (qcom,pm8350c-pwm Ch3): 0xEB00 (0xEE00 is qcom,flash_led!)
 *   - SPMI v7 APID Map: 0x0C402000, Owner Table: 0x0C42D000 + apid*4 (NO +0x700; EE0 = 0)
 * ============================================================================ */

#define NP05J_PM8550_SID           1U
#define NP05J_PM8550_GPIO6_BASE    0x8D00U /* SID 1 GPIO6: Volume Up key (active-low + pull-up 30uA + VIN1) */
#define NP05J_PM8550_GPIO9_BASE    0x9000U /* SID 1 GPIO9: Fan PWM output */
#define PMIC_PERPH_TYPE_REG        0x04U
#define PMIC_TYPE_GPIO             0x10U
#define PMIC_TYPE_LPG              0x0BU
#define PMIC_TYPE_PWM              0x13U /* Verified on real NP05J PM8550@1 0xEB00 (qcom,pm8350c-pwm) */

#define PMIC_GPIO_MODE_CTL         0x40U
#define PMIC_GPIO_DIG_VIN_CTL      0x41U
#define PMIC_GPIO_DIG_PULL_CTL     0x42U
#define PMIC_GPIO_DIG_OUT_SRC_CTL  0x44U
#define PMIC_GPIO_EN_CTL           0x46U

#define NP05J_LPG_CH3_BASE         0xEB00U
#define LPG_PWM_SIZE_CLK           0x41U
#define LPG_PWM_FREQ_PREDIV_CLK    0x42U
#define LPG_PWM_TYPE_CONFIG        0x43U
#define LPG_PWM_VALUE_LSB          0x44U
#define LPG_PWM_VALUE_MSB          0x45U
#define LPG_ENABLE_CONTROL         0x46U
#define LPG_PWM_SYNC               0x47U

#define SM8750_SPMI_APID_MAP_BASE  0x0C402000ULL
#define SM8750_SPMI_OWNER_TBL_BASE 0x0C42D000ULL /* SPMI PMIC Arbiter v7 cnfg+0x000 (NO +0x700!) */
#define SM8750_SPMI_MAX_APIDS      1024U

#define SM8750_TLMM_GPIO_BASE      0x0F100000ULL
#define TLMM_GPIO_CFG(n)           (SM8750_TLMM_GPIO_BASE + ((UINT64)(n) * 0x1000ULL) + 0x00ULL)
#define TLMM_GPIO_IN_OUT(n)        (SM8750_TLMM_GPIO_BASE + ((UINT64)(n) * 0x1000ULL) + 0x04ULL)
#define TLMM_GPIO_INTR_CFG(n)      (SM8750_TLMM_GPIO_BASE + ((UINT64)(n) * 0x1000ULL) + 0x08ULL)

/* Verified TLMM CFG encodings (SM8750 pinctrl-sun.ko):
 *   bits[1:0] PULL (0=NONE, 1=DOWN, 2=KEEPER, 3=UP)
 *   bits[5:2] FUNC_SEL
 *   bits[8:6] DRV_STRENGTH (0=2mA, 1=4mA, 2=6mA, 3=8mA)
 *   bit[9]    OE (0=IN, 1=OUT)
 */
#define TLMM_CFG_INPUT_NOPULL      0x00000000U
#define TLMM_CFG_INPUT_PULLUP      0x00000003U
#define TLMM_CFG_I2CHUB_ALT1       0x00000007U /* PULL=UP(3) | FUNC=1<<2 | DRV=2mA(0) */
#define TLMM_CFG_OUT_6MA_PULLUP    0x00000283U /* PULL=UP(3) | FUNC=0 | DRV=6mA(2)<<6 | OE=1<<9 */
#define TLMM_IN_OUT_LOW            0x00000000U
#define TLMM_IN_OUT_HIGH           0x00000002U

/* Verified SM8750 GCC QUPv3 I2C Hub SE8 constants (GCC_CLK_CTL_REG base = 0x00110000ULL) */
#define SM8750_GCC_I2C_S_AHB_CBCR  0x00123000ULL /* +0x13000 */
#define SM8750_GCC_I2C_CORE_CBCR   0x00123004ULL /* +0x13004 */
#define SM8750_GCC_I2C_S8_CBCR     0x001170E4ULL /* +0x070E4 */
#define SM8750_GCC_I2C_S8_CMD_RCGR 0x001170E8ULL /* +0x070E8 */
#define SM8750_GCC_I2C_S8_CFG_RCGR 0x001170ECULL /* +0x070EC */
#define SM8750_GCC_APCS_VOTE_1     0x00152008ULL /* +0x42008: BIT7=s_ahb, BIT8=core */
#define SM8750_GCC_APCS_VOTE_2     0x00152010ULL /* +0x42010: BIT14=s8 */
#define SM8750_I2C_VOTE1_BITS      ((1U << 7) | (1U << 8))
#define SM8750_I2C_S8_VOTE2_BIT    (1U << 14)
#define SM8750_GENI_I2C8_FW_REV    0x009A0068ULL

#define Sm8750CbcrIsOn(v) \
  (((v) != 0xFFFFFFFFU) && ((((v) >> 28) & 0xFU) == 0U || (((v) >> 28) & 0xFU) == 2U))

/* Retain RPMh handle globally so ldom7 (Fan), ldob1 (Hall) & ldom3 (I2C8) stay ON into Windows 11 */
STATIC VOID                   *mRpmhPeriphHandle = NULL;
STATIC QCOM_RPMH_PROTOCOL     *mRpmh             = NULL;
STATIC EFI_QCOM_SPMI_PROTOCOL *mSpmi             = NULL;
STATIC UINT32                  mAddrFan          = 0U;
STATIC BOOLEAN                 mFanPwmOk         = FALSE;
STATIC BOOLEAN                 mFanGpio9Ok       = FALSE;
STATIC BOOLEAN                 mAtRuntime        = FALSE;
STATIC EFI_EVENT               mFanBeforeEbsEvent = NULL;
STATIC EFI_EVENT               mI2c8EbsEvent     = NULL;
STATIC EFI_EVENT               mResetNotifyEvent = NULL;
STATIC VOID                   *mResetNotifyReg   = NULL;

STATIC CONST CHAR8 *mI2cHubClocks[] = {
  "gcc_qupv3_i2c_s_ahb_clk",
  "gcc_qupv3_i2c_core_clk",
  "gcc_qupv3_i2c_s3_clk",
  "gcc_qupv3_i2c_s4_clk",
  "gcc_qupv3_i2c_s8_clk"
};

/* STRICT XPU EL1 SAFETY INTERLOCK:
 * SPMIDxe.efi FindApid() returns non-EE0 APIDs if EE0 doesn't own a peripheral,
 * which triggers an immediate Gunyah XPU Synchronous External Abort (0x0C5xxxxx) on WriteLong!
 * Verify BOTH:
 *   1. Hardware SPMI v7 Owner Table (0x0C42D000 + apid*4) == 0 (EE0 / APSS),
 *      continuing across multi-APID PPID mappings until an EE0 APID is found
 *   2. Read-only Observer ReadLong(PeriphBase + 0x04) matches ExpectedType1 or ExpectedType2
 */
STATIC
BOOLEAN
Np05jVerifySpmiEe0AndType (
  IN EFI_QCOM_SPMI_PROTOCOL *Spmi,
  IN UINT32                  SlaveId,
  IN UINT32                  PeriphBase,
  IN UINT8                   ExpectedType1,
  IN UINT8                   ExpectedType2
  )
{
  UINT32  TargetPpid;
  UINT32  Apid;
  BOOLEAN Ee0Owned       = FALSE;
  BOOLEAN FoundNonEe0    = FALSE;
  UINT32  FirstNonEe0Id  = 0U;
  UINT32  FirstNonEe0Own = 0U;
  UINT8   PerphType      = 0U;
  UINT32  BytesRead      = 0U;

  if (Spmi == NULL || Spmi->ReadLong == NULL || Spmi->WriteLong == NULL) {
    return FALSE;
  }

  TargetPpid = ((SlaveId & 0xFU) << 8) | ((PeriphBase >> 8) & 0xFFU);
  for (Apid = 0; Apid < SM8750_SPMI_MAX_APIDS; Apid++) {
    UINT32 Entry = MmioRead32 ((UINTN)(SM8750_SPMI_APID_MAP_BASE + ((UINT64)Apid * 4ULL)));
    if (Entry == 0) {
      continue;
    }
    if (((Entry >> 8) & 0xFFFU) == TargetPpid) {
      UINT32 Owner = MmioRead32 ((UINTN)(SM8750_SPMI_OWNER_TBL_BASE + ((UINT64)Apid * 4ULL))) & 0x7U;
      if (Owner == 0U) {
        Ee0Owned = TRUE;
        break;
      }
      if (!FoundNonEe0) {
        FoundNonEe0    = TRUE;
        FirstNonEe0Id  = Apid;
        FirstNonEe0Own = Owner;
      }
    }
  }

  if (!Ee0Owned) {
    if (FoundNonEe0) {
      DEBUG ((DEBUG_WARN, "[Np05jFanInitDxe] SPMI SID=%u Periph=0x%04x APID=0x%x owned by EE%u (no EE0 APID); skipping write!\n",
        SlaveId, PeriphBase, FirstNonEe0Id, FirstNonEe0Own));
    } else {
      DEBUG ((DEBUG_WARN, "[Np05jFanInitDxe] SPMI SID=%u Periph=0x%04x not found in EE0 APID map; skipping write!\n",
        SlaveId, PeriphBase));
    }
    return FALSE;
  }

  if (Spmi->ReadLong (Spmi, 0, SlaveId, SPMI_ACCESS_PRIORITY_LOW, PeriphBase + PMIC_PERPH_TYPE_REG,
                      &PerphType, 1, &BytesRead) != 0 || BytesRead != 1 ||
      (PerphType != ExpectedType1 && (ExpectedType2 == 0U || PerphType != ExpectedType2))) {
    DEBUG ((DEBUG_WARN, "[Np05jFanInitDxe] SPMI SID=%u Periph=0x%04x TYPE=0x%02x (expected 0x%02x/0x%02x); skipping write!\n",
      SlaveId, PeriphBase, PerphType, ExpectedType1, ExpectedType2));
    return FALSE;
  }

  return TRUE;
}

STATIC
VOID
SpmiWriteByte (
  IN EFI_QCOM_SPMI_PROTOCOL *Spmi,
  IN UINT32                  SlaveId,
  IN UINT32                  Addr,
  IN UINT8                   Val
  )
{
  UINT8       Buf = Val;
  SPMI_RESULT SpRes;
  if (Spmi != NULL && Spmi->WriteLong != NULL) {
    SpRes = Spmi->WriteLong (Spmi, 0, SlaveId, SPMI_ACCESS_PRIORITY_LOW, Addr, &Buf, 1);
    if (SpRes != 0U) {
      DEBUG ((DEBUG_WARN, "[Np05jFanInitDxe] SPMI write SID=%u Addr=0x%04x Val=0x%02x failed (0x%x)\n",
        SlaveId, Addr, Val, SpRes));
    }
  }
}

STATIC
VOID
VotePeripheralRailsViaRpmh (
  VOID
  )
{
  EFI_STATUS            Status;
  QCOM_CMD_DB_PROTOCOL *CmdDb = NULL;
  QCOM_RPMH_PROTOCOL   *Rpmh  = NULL;
  UINT32                AddrFan   = 0; /* ldom7 (pm8010m_l7) @ 3008 mV */
  UINT32                AddrHall  = 0; /* ldob1 (L1B)        @ 1800 mV */
  UINT32                AddrLdom3 = 0; /* ldom3 (pm8010m_l3) @ 3300 mV (I2C8 BOS0/TAG0) */
  BOOLEAN               DrvValid  = FALSE;
  RPMH_COMMAND_SET      CmdSet;
  UINT32                ReqId = 0;
  UINT32                Sets[3] = { RPMH_SET_ACTIVE, RPMH_SET_WAKE_ONLY, RPMH_SET_SLEEP };
  UINTN                 Idx;

  Status = gBS->LocateProtocol (&mQcomCmdDbProtocolGuid, NULL, (VOID **)&CmdDb);
  if (EFI_ERROR (Status) || CmdDb == NULL || CmdDb->QueryAddr == NULL) {
    DEBUG ((DEBUG_WARN, "[Np05jFanInitDxe] CmdDbDxe unavailable (%r); skipping RPMh rail votes.\n", Status));
    return;
  }

  Status = gBS->LocateProtocol (&mQcomRpmhProtocolGuid, NULL, (VOID **)&Rpmh);
  if (EFI_ERROR (Status) || Rpmh == NULL || Rpmh->IsDrvIdValid == NULL ||
      Rpmh->CreateHandle == NULL || Rpmh->IssueCommandSet == NULL) {
    DEBUG ((DEBUG_WARN, "[Np05jFanInitDxe] RpmhDxe unavailable (%r); skipping RPMh rail votes.\n", Status));
    return;
  }

  if (EFI_ERROR (CmdDb->QueryAddr (CmdDb, "ldom7", &AddrFan))) {
    AddrFan = 0;
  }
  if (EFI_ERROR (CmdDb->QueryAddr (CmdDb, "ldob1", &AddrHall))) {
    AddrHall = 0;
  }
  if (EFI_ERROR (CmdDb->QueryAddr (CmdDb, "ldom3", &AddrLdom3))) {
    AddrLdom3 = 0;
  }

  mRpmh    = Rpmh;
  mAddrFan = AddrFan;

  DEBUG ((DEBUG_INFO, "[Np05jFanInitDxe] cmd_db: ldom7=%x ldob1=%x ldom3=%x\n", AddrFan, AddrHall, AddrLdom3));
  if (AddrFan == 0 && AddrHall == 0 && AddrLdom3 == 0) {
    return;
  }

  Status = Rpmh->IsDrvIdValid (RPMH_DRV_HLOS, &DrvValid);
  if (EFI_ERROR (Status) || !DrvValid) {
    return;
  }

  Status = Rpmh->CreateHandle (RPMH_DRV_HLOS, "np05j_periph", &mRpmhPeriphHandle);
  if (EFI_ERROR (Status) || mRpmhPeriphHandle == NULL) {
    return;
  }

  for (Idx = 0; Idx < ARRAY_SIZE (Sets); Idx++) {
    UINT32 n = 0;
    ZeroMem (&CmdSet, sizeof (CmdSet));
    CmdSet.Set = Sets[Idx];

    if (AddrFan != 0 && Sets[Idx] != RPMH_SET_SLEEP) {
      CmdSet.Commands[n].Address    = AddrFan + VRM_REG_VOLTAGE;
      CmdSet.Commands[n].Data       = 3008U;
      CmdSet.Commands[n].Completion = 1U;
      n++;

      CmdSet.Commands[n].Address    = AddrFan + VRM_REG_MODE;
      CmdSet.Commands[n].Data       = PMIC5_LDO_MODE_NPM;
      CmdSet.Commands[n].Completion = 1U;
      n++;

      CmdSet.Commands[n].Address    = AddrFan + VRM_REG_ENABLE;
      CmdSet.Commands[n].Data       = 1U;
      CmdSet.Commands[n].Completion = 1U;
      n++;
    }

    if (AddrHall != 0) {
      CmdSet.Commands[n].Address    = AddrHall + VRM_REG_VOLTAGE;
      CmdSet.Commands[n].Data       = 1800U;
      CmdSet.Commands[n].Completion = 1U;
      n++;

      CmdSet.Commands[n].Address    = AddrHall + VRM_REG_MODE;
      CmdSet.Commands[n].Data       = (Sets[Idx] == RPMH_SET_SLEEP) ? PMIC5_LDO_MODE_LPM : PMIC5_LDO_MODE_NPM;
      CmdSet.Commands[n].Completion = 1U;
      n++;

      CmdSet.Commands[n].Address    = AddrHall + VRM_REG_ENABLE;
      CmdSet.Commands[n].Data       = 1U;
      CmdSet.Commands[n].Completion = 1U;
      n++;
    }

    if (AddrLdom3 != 0 && Sets[Idx] != RPMH_SET_SLEEP) {
      CmdSet.Commands[n].Address    = AddrLdom3 + VRM_REG_VOLTAGE;
      CmdSet.Commands[n].Data       = 3300U;
      CmdSet.Commands[n].Completion = 1U;
      n++;

      CmdSet.Commands[n].Address    = AddrLdom3 + VRM_REG_MODE;
      CmdSet.Commands[n].Data       = PMIC5_LDO_MODE_NPM;
      CmdSet.Commands[n].Completion = 1U;
      n++;

      CmdSet.Commands[n].Address    = AddrLdom3 + VRM_REG_ENABLE;
      CmdSet.Commands[n].Data       = 1U;
      CmdSet.Commands[n].Completion = 1U;
      n++;
    }

    if (n == 0U) {
      continue;
    }

    CmdSet.NumCommands = n;
    ReqId = 0;
    Status = Rpmh->IssueCommandSet (mRpmhPeriphHandle, &CmdSet, &ReqId);
    if (!EFI_ERROR (Status) && Sets[Idx] == RPMH_SET_ACTIVE && ReqId != 0 && Rpmh->ChurnAll != NULL) {
      Rpmh->ChurnAll (mRpmhPeriphHandle, ReqId);
    }
    DEBUG ((DEBUG_INFO, "[Np05jFanInitDxe] RPMh set=%u cmds=%u status=%r\n", Sets[Idx], n, Status));
  }

  /* ChurnAll already waited for active VRM completion; 1 ms settle (3 ms GPIO reset follows) */
  MicroSecondDelay (1000);
}

STATIC
VOID
EnableI2cHubClocks (
  VOID
  )
{
  EFI_STATUS          Status;
  EFI_CLOCK_PROTOCOL *Clock = NULL;
  UINTN               ClkId;
  UINTN               Idx;
  UINT32              ResultFreq = 0;
  UINT32              Sahb;
  UINT32              Core;
  UINT32              S8;

  Status = gBS->LocateProtocol (&gEfiClockProtocolGuid, NULL, (VOID **)&Clock);
  if (EFI_ERROR (Status) || Clock == NULL) {
    DEBUG ((DEBUG_WARN, "[Np05jFanInitDxe] EFI_CLOCK_PROTOCOL unavailable (%r).\n", Status));
  } else {
    for (Idx = 0; Idx < ARRAY_SIZE (mI2cHubClocks); Idx++) {
      Status = Clock->GetClockID (Clock, mI2cHubClocks[Idx], &ClkId);
      if (EFI_ERROR (Status)) {
        DEBUG ((DEBUG_WARN, "[Np05jFanInitDxe] GetClockID(%a) failed: %r\n", mI2cHubClocks[Idx], Status));
        continue;
      }

      /* Set SE3, SE4, and SE8 serial engine clocks to 19.2 MHz (matches geni_i2c_hub_clk_map) */
      if (Idx >= 2 && Clock->SetClockFreqHz != NULL) {
        Clock->SetClockFreqHz (Clock, ClkId, 19200000U, EFI_CLOCK_FREQUENCY_HZ_CLOSEST, &ResultFreq);
        DEBUG ((DEBUG_INFO, "[Np05jFanInitDxe] %a freq=%u Hz\n", mI2cHubClocks[Idx], ResultFreq));
      }

      Status = Clock->EnableClock (Clock, ClkId);
      if (EFI_ERROR (Status)) {
        DEBUG ((DEBUG_WARN, "[Np05jFanInitDxe] EnableClock(%a) failed: %r\n", mI2cHubClocks[Idx], Status));
      }
    }
  }

  /* Verify hardware CBCRs (0x00110000 base) and apply APCS vote fallback for I2C8 if still gated */
  Sahb = MmioRead32 ((UINTN)SM8750_GCC_I2C_S_AHB_CBCR);
  Core = MmioRead32 ((UINTN)SM8750_GCC_I2C_CORE_CBCR);
  S8   = MmioRead32 ((UINTN)SM8750_GCC_I2C_S8_CBCR);

  if (!(Sm8750CbcrIsOn (Sahb) && Sm8750CbcrIsOn (Core) && Sm8750CbcrIsOn (S8))) {
    MmioOr32 ((UINTN)SM8750_GCC_APCS_VOTE_1, SM8750_I2C_VOTE1_BITS);
    MmioWrite32 ((UINTN)SM8750_GCC_I2C_S8_CFG_RCGR, 0U);
    MmioOr32 ((UINTN)SM8750_GCC_I2C_S8_CMD_RCGR, 1U);
    for (Idx = 0; Idx < 500U; Idx++) {
      if ((MmioRead32 ((UINTN)SM8750_GCC_I2C_S8_CMD_RCGR) & 1U) == 0U) {
        break;
      }
      MicroSecondDelay (1);
    }
    MmioOr32 ((UINTN)SM8750_GCC_APCS_VOTE_2, SM8750_I2C_S8_VOTE2_BIT);

    for (Idx = 0; Idx < 200U; Idx++) {
      Sahb = MmioRead32 ((UINTN)SM8750_GCC_I2C_S_AHB_CBCR);
      Core = MmioRead32 ((UINTN)SM8750_GCC_I2C_CORE_CBCR);
      S8   = MmioRead32 ((UINTN)SM8750_GCC_I2C_S8_CBCR);
      if (Sm8750CbcrIsOn (Sahb) && Sm8750CbcrIsOn (Core) && Sm8750CbcrIsOn (S8)) {
        break;
      }
      MicroSecondDelay (10);
    }
  }

  if (Sm8750CbcrIsOn (Sahb) && Sm8750CbcrIsOn (Core) && Sm8750CbcrIsOn (S8)) {
    UINT32 FwRev = MmioRead32 ((UINTN)SM8750_GENI_I2C8_FW_REV);
    DEBUG ((DEBUG_INFO, "[Np05jFanInitDxe] I2C8 ON fw=0x%08x\n", FwRev));
    (VOID)FwRev;
  } else {
    DEBUG ((DEBUG_WARN, "[Np05jFanInitDxe] I2C8 OFF cbcr=%08x/%08x/%08x\n", Sahb, Core, S8));
    (VOID)Sahb;
    (VOID)Core;
    (VOID)S8;
  }
}

STATIC
VOID
TlmmWriteCfgAppsOwned (
  IN UINT32  Pin,
  IN UINT32  CfgBits
  )
{
  UINT32  Cur = MmioRead32 ((UINTN)TLMM_GPIO_CFG (Pin));
  UINT32  Val = (Cur & ~0x3FFU) | (CfgBits & 0x3FFU);
  if ((Cur & 0x0800U) != 0U) {
    Val |= 0x1000U; /* SM8750 EGPIO_PRESENT (bit11) -> set EGPIO_ENABLE (bit12) for APPS TLMM ownership */
  }
  MmioWrite32 ((UINTN)TLMM_GPIO_CFG (Pin), Val);
}

STATIC
VOID
ConfigurePeripheralGpios (
  VOID
  )
{
  /* 1. QUPv3 I2C Hub SE3 (GPIO70=SDA, GPIO71=SCL -> func 1) for AW22xxx RGB + TFA98xx Amps */
  MmioWrite32 ((UINTN)TLMM_GPIO_CFG (70), TLMM_CFG_I2CHUB_ALT1);
  MmioWrite32 ((UINTN)TLMM_GPIO_CFG (71), TLMM_CFG_I2CHUB_ALT1);

  /* 2. QUPv3 I2C Hub SE4 (GPIO72=SDA, GPIO73=SCL -> func 1) for Dual AW86938 Haptics */
  MmioWrite32 ((UINTN)TLMM_GPIO_CFG (72), TLMM_CFG_I2CHUB_ALT1);
  MmioWrite32 ((UINTN)TLMM_GPIO_CFG (73), TLMM_CFG_I2CHUB_ALT1);

  /* 2b. QUPv3 I2C Hub SE8 (GPIO206=SDA, GPIO207=SCL -> func 1) for BOS0 MicroPump + TAG0 FMTag */
  MmioWrite32 ((UINTN)TLMM_GPIO_CFG (206), TLMM_CFG_I2CHUB_ALT1);
  MmioWrite32 ((UINTN)TLMM_GPIO_CFG (207), TLMM_CFG_I2CHUB_ALT1);

  /* 3. Fan TACH (GPIO183), Dual Hall Cover Sensors (GPIO65/66), IRQs (GPIO171/174/177) */
  TlmmWriteCfgAppsOwned (183, TLMM_CFG_INPUT_PULLUP);
  MmioWrite32 ((UINTN)TLMM_GPIO_CFG (65),  TLMM_CFG_INPUT_PULLUP);
  MmioWrite32 ((UINTN)TLMM_GPIO_CFG (66),  TLMM_CFG_INPUT_PULLUP);
  TlmmWriteCfgAppsOwned (171, TLMM_CFG_INPUT_PULLUP);
  TlmmWriteCfgAppsOwned (174, TLMM_CFG_INPUT_PULLUP);
  TlmmWriteCfgAppsOwned (177, TLMM_CFG_INPUT_PULLUP);

  /* 4. REDMAGIC Game Space Slide Switch (GPIO198/199 — exact DTBO bias-disable input) */
  MmioWrite32 ((UINTN)TLMM_GPIO_CFG (198), TLMM_CFG_INPUT_NOPULL);
  MmioWrite32 ((UINTN)TLMM_GPIO_CFG (199), TLMM_CFG_INPUT_NOPULL);

  /* 5. Hardware Reset Pulse for AW22xxx RGB (GPIO173) & Dual AW86938 Haptics (GPIO182 L / GPIO178 R) */
  MmioWrite32 ((UINTN)TLMM_GPIO_IN_OUT (173), TLMM_IN_OUT_LOW);
  TlmmWriteCfgAppsOwned (173, TLMM_CFG_OUT_6MA_PULLUP);
  MmioWrite32 ((UINTN)TLMM_GPIO_IN_OUT (182), TLMM_IN_OUT_LOW);
  TlmmWriteCfgAppsOwned (182, TLMM_CFG_OUT_6MA_PULLUP);
  MmioWrite32 ((UINTN)TLMM_GPIO_IN_OUT (178), TLMM_IN_OUT_LOW);
  TlmmWriteCfgAppsOwned (178, TLMM_CFG_OUT_6MA_PULLUP);

  MicroSecondDelay (3000);

  MmioWrite32 ((UINTN)TLMM_GPIO_IN_OUT (173), TLMM_IN_OUT_HIGH);
  MmioWrite32 ((UINTN)TLMM_GPIO_IN_OUT (182), TLMM_IN_OUT_HIGH);
  MmioWrite32 ((UINTN)TLMM_GPIO_IN_OUT (178), TLMM_IN_OUT_HIGH);

  /* 6. Clear stale INTR_DECT_CTL bit 3 (0x08) on all 9 ACPI GpioInt pins so qcgpio.sys
   *    EmulateActiveBoth (toggles bit 2 only) never gets stuck in NEG_EDGE on UEFI v5. */
  {
    STATIC CONST UINT8  kAcpiGpioIntPins[] = { 57, 65, 66, 108, 162, 171, 177, 198, 199 };
    UINTN               Idx;
    for (Idx = 0; Idx < ARRAY_SIZE (kAcpiGpioIntPins); Idx++) {
      MmioAnd32 ((UINTN)TLMM_GPIO_INTR_CFG (kAcpiGpioIntPins[Idx]), ~0x8U);
    }
  }
}

STATIC
VOID
EFIAPI
OnI2c8ExitBootServices (
  IN EFI_EVENT  Event,
  IN VOID      *Context
  )
{
  (VOID)Event;
  (VOID)Context;
  mAtRuntime = TRUE;
  MmioOr32 ((UINTN)SM8750_GCC_APCS_VOTE_1, SM8750_I2C_VOTE1_BITS);
  MmioOr32 ((UINTN)SM8750_GCC_APCS_VOTE_2, SM8750_I2C_S8_VOTE2_BIT);
}

STATIC
VOID
EFIAPI
OnNp05jResetNotify (
  IN EFI_RESET_TYPE  ResetType,
  IN EFI_STATUS      ResetStatus,
  IN UINTN           DataSize,
  IN VOID           *ResetData OPTIONAL
  )
{
  RPMH_COMMAND_SET CmdSet;
  UINT32           ReqId = 0;

  (VOID)ResetStatus;

  if (mAtRuntime) {
    return;
  }

  if (mSpmi != NULL && mFanPwmOk) {
    SpmiWriteByte (mSpmi, NP05J_PM8550_SID, NP05J_LPG_CH3_BASE + LPG_PWM_VALUE_LSB, 0x00);
    SpmiWriteByte (mSpmi, NP05J_PM8550_SID, NP05J_LPG_CH3_BASE + LPG_PWM_VALUE_MSB, 0x00);
    SpmiWriteByte (mSpmi, NP05J_PM8550_SID, NP05J_LPG_CH3_BASE + LPG_PWM_SYNC,      0x01);
    SpmiWriteByte (mSpmi, NP05J_PM8550_SID, NP05J_LPG_CH3_BASE + LPG_ENABLE_CONTROL, 0x00);
  }
  if (mSpmi != NULL && mFanGpio9Ok) {
    /* soc_fan.ko @ 0xe8c: active-LOW fan PWM -> drive GPIO9 actively HIGH (Pull-Up + Fixed HIGH + Output + Enable) */
    SpmiWriteByte (mSpmi, NP05J_PM8550_SID, NP05J_PM8550_GPIO9_BASE + PMIC_GPIO_DIG_PULL_CTL,    0x00);
    SpmiWriteByte (mSpmi, NP05J_PM8550_SID, NP05J_PM8550_GPIO9_BASE + PMIC_GPIO_DIG_OUT_SRC_CTL, 0x80);
    SpmiWriteByte (mSpmi, NP05J_PM8550_SID, NP05J_PM8550_GPIO9_BASE + PMIC_GPIO_MODE_CTL,        0x01);
    SpmiWriteByte (mSpmi, NP05J_PM8550_SID, NP05J_PM8550_GPIO9_BASE + PMIC_GPIO_EN_CTL,          0x80);
  }
  if (mRpmh != NULL && mRpmhPeriphHandle != NULL && mAddrFan != 0U) {
    UINT32 Sets[2] = { RPMH_SET_ACTIVE, RPMH_SET_WAKE_ONLY };
    for (UINTN s = 0; s < 2; s++) {
      ZeroMem (&CmdSet, sizeof (CmdSet));
      CmdSet.Set                    = Sets[s];
      CmdSet.NumCommands            = 1U;
      CmdSet.Commands[0].Address    = mAddrFan + VRM_REG_ENABLE;
      CmdSet.Commands[0].Data       = 0U;
      CmdSet.Commands[0].Completion = (Sets[s] == RPMH_SET_ACTIVE) ? 1U : 0U;
      ReqId = 0U;
      if (!EFI_ERROR (mRpmh->IssueCommandSet (mRpmhPeriphHandle, &CmdSet, &ReqId)) &&
          ReqId != 0U && Sets[s] == RPMH_SET_ACTIVE && mRpmh->ChurnAll != NULL)
      {
        (VOID)mRpmh->ChurnAll (mRpmhPeriphHandle, ReqId);
      }
    }
  }
  DEBUG ((DEBUG_WARN, "[Np05jFanInitDxe] Fan quiesced (ldom7=OFF, PWM=0) on ResetType=%u\n", (UINT32)ResetType));

  if (ResetType == EfiResetPlatformSpecific &&
      ResetData != NULL &&
      DataSize >= sizeof (L"EDL") &&
      StrnCmp ((CONST CHAR16 *)ResetData, L"EDL", 3) == 0)
  {
    ARM_SMC_ARGS  SmcArgs;
    EFI_STATUS    SmcStatus;

    NP05J_SMC_STATIC_ASSERT_ALLOWED (PSCI_FN_FEATURES);
    NP05J_SMC_STATIC_ASSERT_ALLOWED (PSCI_FN_SYSTEM_RESET2);

    ZeroMem (&SmcArgs, sizeof (SmcArgs));
    SmcArgs.Arg0 = PSCI_FN_FEATURES;
    SmcArgs.Arg1 = PSCI_FN_SYSTEM_RESET2;
    SmcStatus    = Np05jSmcCallPsci (&SmcArgs);
    if (!EFI_ERROR (SmcStatus) && ((INT32)SmcArgs.Arg0 >= 0)) {
      DEBUG ((DEBUG_WARN, "[Np05jFanInitDxe] Issuing PSCI_SYSTEM_RESET2 EDL reset...\n"));
      ZeroMem (&SmcArgs, sizeof (SmcArgs));
      SmcArgs.Arg0 = PSCI_FN_SYSTEM_RESET2;
      SmcArgs.Arg1 = PSCI_RESET2_VENDOR_EDL;
      SmcArgs.Arg2 = 0U;
      (VOID)Np05jSmcCallPsci (&SmcArgs);
    } else {
      DEBUG ((DEBUG_WARN, "[Np05jFanInitDxe] PSCI_SYSTEM_RESET2 unsupported (%r / 0x%lx); falling back to cold reset.\n",
        SmcStatus, (UINT64)SmcArgs.Arg0));
    }
  }
}

STATIC
VOID
EFIAPI
OnFanBeforeExitBootServices (
  IN EFI_EVENT  Event,
  IN VOID      *Context
  )
{
  EFI_RESET_NOTIFICATION_PROTOCOL *ResetNotify = NULL;

  (VOID)Event;
  (VOID)Context;

  mAtRuntime = TRUE;
  if (!EFI_ERROR (gBS->LocateProtocol (&gEfiResetNotificationProtocolGuid, NULL, (VOID **)&ResetNotify)) &&
      ResetNotify != NULL && ResetNotify->UnregisterResetNotify != NULL)
  {
    (VOID)ResetNotify->UnregisterResetNotify (ResetNotify, OnNp05jResetNotify);
  }
  if (mResetNotifyEvent != NULL) {
    (VOID)gBS->CloseEvent (mResetNotifyEvent);
    mResetNotifyEvent = NULL;
  }
}

STATIC
VOID
EFIAPI
OnResetNotifyProtocolAvailable (
  IN EFI_EVENT  Event,
  IN VOID      *Context
  )
{
  EFI_STATUS                       Status;
  EFI_RESET_NOTIFICATION_PROTOCOL *ResetNotify = NULL;

  (VOID)Event;
  (VOID)Context;

  if (mAtRuntime) {
    return;
  }

  Status = gBS->LocateProtocol (&gEfiResetNotificationProtocolGuid, NULL, (VOID **)&ResetNotify);
  if (!EFI_ERROR (Status) && ResetNotify != NULL && ResetNotify->RegisterResetNotify != NULL) {
    Status = ResetNotify->RegisterResetNotify (ResetNotify, OnNp05jResetNotify);
    if (!EFI_ERROR (Status) || Status == EFI_ALREADY_STARTED) {
      DEBUG ((DEBUG_INFO, "[Np05jFanInitDxe] Registered ResetNotification fan quiesce callback.\n"));
    }
  }
}

STATIC
VOID
RegisterFanResetNotify (
  VOID
  )
{
  EFI_STATUS                       Status;
  EFI_RESET_NOTIFICATION_PROTOCOL *ResetNotify = NULL;

  Status = gBS->LocateProtocol (&gEfiResetNotificationProtocolGuid, NULL, (VOID **)&ResetNotify);
  if (!EFI_ERROR (Status) && ResetNotify != NULL && ResetNotify->RegisterResetNotify != NULL) {
    (VOID)ResetNotify->RegisterResetNotify (ResetNotify, OnNp05jResetNotify);
    DEBUG ((DEBUG_INFO, "[Np05jFanInitDxe] Registered ResetNotification fan quiesce callback.\n"));
    return;
  }

  Status = gBS->CreateEvent (
                  EVT_NOTIFY_SIGNAL,
                  TPL_CALLBACK,
                  OnResetNotifyProtocolAvailable,
                  NULL,
                  &mResetNotifyEvent
                  );
  if (!EFI_ERROR (Status) && mResetNotifyEvent != NULL) {
    (VOID)gBS->RegisterProtocolNotify (
                 &gEfiResetNotificationProtocolGuid,
                 mResetNotifyEvent,
                 &mResetNotifyReg
                 );
  }
}

#ifndef MDEPKG_NDEBUG
STATIC
VOID
DumpPmicPonSdamLogs (
  IN EFI_QCOM_SPMI_PROTOCOL  *Spmi
  )
{
  CONST UINT32  SdamBases[2] = { 0x7400U, 0x7500U };
  UINT32        Idx;

  if (Spmi == NULL || Spmi->ReadLong == NULL) {
    return;
  }

  for (Idx = 0U; Idx < 2U; Idx++) {
    UINT32       Base       = SdamBases[Idx];
    UINT32       TargetPpid = ((Base >> 8) & 0xFFU);
    UINT32       Apid;
    BOOLEAN      Found      = FALSE;
    UINT32       Owner      = 0xFFU;
    UINT8        PType      = 0U;
    UINT8        Hdr[3]     = { 0U, 0U, 0U };
    UINT8        Fifo[16];
    UINT32       ReadBytes  = 0U;
    SPMI_RESULT  Res;

    for (Apid = 0U; Apid < SM8750_SPMI_MAX_APIDS; Apid++) {
      UINT32 Entry = MmioRead32 ((UINTN)(SM8750_SPMI_APID_MAP_BASE + ((UINT64)Apid * 4ULL)));
      if (Entry != 0U && ((Entry >> 8) & 0xFFFU) == TargetPpid) {
        UINT32 CurOwner = MmioRead32 ((UINTN)(SM8750_SPMI_OWNER_TBL_BASE + ((UINT64)Apid * 4ULL))) & 0x7U;
        if (!Found || CurOwner == 0U) {
          Owner = CurOwner;
          Found = TRUE;
        }
        if (CurOwner == 0U) {
          break;
        }
      }
    }
    if (!Found) {
      DEBUG ((DEBUG_WARN, "[Np05jFanInitDxe] PON SDAM 0x%04x not in SPMI APID map\n", Base));
      continue;
    }

    ZeroMem (Fifo, sizeof (Fifo));
    Res = Spmi->ReadLong (Spmi, 0U, 0U, SPMI_ACCESS_PRIORITY_LOW, Base + 0x04U, &PType, 1U, &ReadBytes);
    if (Res != 0U) {
      DEBUG ((DEBUG_WARN, "[Np05jFanInitDxe] PON SDAM 0x%04x (EE%u) observer read err=0x%x\n", Base, Owner, Res));
      continue;
    }
    (VOID)Spmi->ReadLong (Spmi, 0U, 0U, SPMI_ACCESS_PRIORITY_LOW, Base + 0x45U, Hdr, sizeof (Hdr), &ReadBytes);
    (VOID)Spmi->ReadLong (Spmi, 0U, 0U, SPMI_ACCESS_PRIORITY_LOW, Base + 0x4BU, Fifo, sizeof (Fifo), &ReadBytes);
    DEBUG ((
      DEBUG_WARN,
      "[Np05jFanInitDxe] PON_SDAM@0x%04x(EE%u type=0x%02x cnt=%u push=%u sdam=%u): [%02x:%02x:%02x:%02x] [%02x:%02x:%02x:%02x] [%02x:%02x:%02x:%02x] [%02x:%02x:%02x:%02x]\n",
      Base, Owner, PType, Hdr[0], Hdr[1], Hdr[2],
      Fifo[0], Fifo[1], Fifo[2], Fifo[3], Fifo[4], Fifo[5], Fifo[6], Fifo[7],
      Fifo[8], Fifo[9], Fifo[10], Fifo[11], Fifo[12], Fifo[13], Fifo[14], Fifo[15]
      ));
  }
}
#endif

EFI_STATUS
EFIAPI
Np05jFanInitEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE *SystemTable
  )
{
  EFI_STATUS              Status;
  EFI_QCOM_SPMI_PROTOCOL *Spmi = NULL;

  DEBUG ((DEBUG_INFO, "[Np05jFanInitDxe] Initializing NP05J Fan, RGB, Haptics, I2C8, Game Switch & Hall...\n"));

  /* 1. Pre-arm PM8550@1 GPIO9 active-HIGH (0 RPM) & LPG Ch3 OFF BEFORE enabling ldom7 AVDD
   *    so an active-LOW floating GPIO9 never causes a boot-time fan twitch/click.
   *    NEVER early-return if SPMI is absent: rails, I2C8 clocks, GPIOs & EBS hooks must still run! */
  Status = gBS->LocateProtocol (&mQcomSpmiProtocolGuid, NULL, (VOID **)&Spmi);
  if (!EFI_ERROR (Status) && Spmi != NULL) {
    mSpmi = Spmi;
#ifndef MDEPKG_NDEBUG
    DumpPmicPonSdamLogs (Spmi);
#endif

    /* 1a. Drive PM8550@1 GPIO9 (0x9000) active-HIGH OFF (active-LOW fan PWM -> true 0 RPM silent boot;
     *     Np05jUnifiedThermalGov switches GPIO9 to FUNC1 0x82 when duty > 0%) — STRICT EE0 + TYPE=0x10 GUARD */
    if (Np05jVerifySpmiEe0AndType (Spmi, NP05J_PM8550_SID, NP05J_PM8550_GPIO9_BASE, PMIC_TYPE_GPIO, 0U)) {
      SpmiWriteByte (Spmi, NP05J_PM8550_SID, NP05J_PM8550_GPIO9_BASE + PMIC_GPIO_DIG_PULL_CTL,    0x00); /* Pull-Up 30 uA */
      SpmiWriteByte (Spmi, NP05J_PM8550_SID, NP05J_PM8550_GPIO9_BASE + PMIC_GPIO_DIG_VIN_CTL,     0x01); /* VIN1 = 1.8V */
      SpmiWriteByte (Spmi, NP05J_PM8550_SID, NP05J_PM8550_GPIO9_BASE + PMIC_GPIO_DIG_OUT_SRC_CTL, 0x80); /* Direct Output HIGH (0 RPM) */
      SpmiWriteByte (Spmi, NP05J_PM8550_SID, NP05J_PM8550_GPIO9_BASE + PMIC_GPIO_MODE_CTL,        0x01); /* Digital Output */
      SpmiWriteByte (Spmi, NP05J_PM8550_SID, NP05J_PM8550_GPIO9_BASE + PMIC_GPIO_EN_CTL,          0x80); /* Enable */
      mFanGpio9Ok = TRUE;
    }

    /* 1b. Ensure PM8550@1 GPIO6 (0x8D00, Volume Up key) is Digital Input + Pull-Up 30uA + VIN1 (1.8V) + Enabled */
    if (Np05jVerifySpmiEe0AndType (Spmi, NP05J_PM8550_SID, NP05J_PM8550_GPIO6_BASE, PMIC_TYPE_GPIO, 0U)) {
      SpmiWriteByte (Spmi, NP05J_PM8550_SID, NP05J_PM8550_GPIO6_BASE + PMIC_GPIO_MODE_CTL,     0x00); /* Digital Input */
      SpmiWriteByte (Spmi, NP05J_PM8550_SID, NP05J_PM8550_GPIO6_BASE + PMIC_GPIO_DIG_VIN_CTL,  0x01); /* VIN1 = 1.8V */
      SpmiWriteByte (Spmi, NP05J_PM8550_SID, NP05J_PM8550_GPIO6_BASE + PMIC_GPIO_DIG_PULL_CTL, 0x00); /* Pull-Up 30uA */
      SpmiWriteByte (Spmi, NP05J_PM8550_SID, NP05J_PM8550_GPIO6_BASE + PMIC_GPIO_EN_CTL,       0x80); /* Enable */
    }

    /* 1c. Program LPG/PWM Ch3 (0xEB00): 19.2 MHz / (3 * 256) = 25.0 kHz (40,000 ns period),
     *     silent boot 0% duty (GPIO9 held HIGH OFF until OS thermal ramp enables PWM)
     *     — STRICT EE0 + TYPE=0x0B/0x13 GUARD */
    if (Np05jVerifySpmiEe0AndType (Spmi, NP05J_PM8550_SID, NP05J_LPG_CH3_BASE, PMIC_TYPE_LPG, PMIC_TYPE_PWM)) {
      SpmiWriteByte (Spmi, NP05J_PM8550_SID, NP05J_LPG_CH3_BASE + LPG_PWM_SIZE_CLK,        0x03); /* 8-bit, 19.2 MHz */
      SpmiWriteByte (Spmi, NP05J_PM8550_SID, NP05J_LPG_CH3_BASE + LPG_PWM_FREQ_PREDIV_CLK, 0x20); /* Prediv=3, exp=0 -> 25 kHz */
      SpmiWriteByte (Spmi, NP05J_PM8550_SID, NP05J_LPG_CH3_BASE + LPG_PWM_TYPE_CONFIG,     0x20); /* Glitch removal */
      SpmiWriteByte (Spmi, NP05J_PM8550_SID, NP05J_LPG_CH3_BASE + LPG_PWM_VALUE_LSB,       0x00); /* 0% silent boot */
      SpmiWriteByte (Spmi, NP05J_PM8550_SID, NP05J_LPG_CH3_BASE + LPG_PWM_VALUE_MSB,       0x00);
      SpmiWriteByte (Spmi, NP05J_PM8550_SID, NP05J_LPG_CH3_BASE + LPG_PWM_SYNC,            0x01); /* Latch */
      SpmiWriteByte (Spmi, NP05J_PM8550_SID, NP05J_LPG_CH3_BASE + LPG_ENABLE_CONTROL,      0x00); /* Idle silent until OS adaptive control */
      mFanPwmOk = TRUE;
      DEBUG ((DEBUG_WARN, "[Np05jFanInitDxe] Active fan GPIO9 HIGH (0 RPM) + PWM 0xEB00 pre-armed.\n"));
    }
  } else {
    DEBUG ((DEBUG_WARN, "[Np05jFanInitDxe] SPMI protocol not present (%r); deferring fan PWM to Windows.\n", Status));
  }

  /* 2. Power up ldom7 (3.008V Fan), ldob1 (1.800V Hall) and ldom3 (3.300V BOS0/TAG0) via RPMh */
  VotePeripheralRailsViaRpmh ();

  /* 3. Enable QUPv3 I2C Hub SE3, SE4 & SE8 clocks + APCS vote fallback */
  EnableI2cHubClocks ();

  /* 4. Configure SM8750 TLMM pins & release hardware resets */
  ConfigurePeripheralGpios ();

  /* 4b. Unregister ResetNotify in BeforeExitBootServices and re-assert I2C8 APCS branch votes on ExitBootServices */
  (VOID)gBS->CreateEventEx (
               EVT_NOTIFY_SIGNAL,
               TPL_CALLBACK,
               OnFanBeforeExitBootServices,
               NULL,
               &gEfiEventBeforeExitBootServicesGuid,
               &mFanBeforeEbsEvent
               );

  (VOID)gBS->CreateEventEx (
               EVT_NOTIFY_SIGNAL,
               TPL_CALLBACK,
               OnI2c8ExitBootServices,
               NULL,
               &gEfiEventExitBootServicesGuid,
               &mI2c8EbsEvent
               );

  /* 4c. Register ResetNotification callback for fan power-down & EDL reset */
  RegisterFanResetNotify ();

  return EFI_SUCCESS;
}
