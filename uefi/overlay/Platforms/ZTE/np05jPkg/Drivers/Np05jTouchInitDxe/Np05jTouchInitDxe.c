/** @file
  Np05jTouchInitDxe — Touch Power Rails (L4B 1.8V + L14B 3.2V), QUPv3_1 SE4
  (SPI4 @ 0x00A90000) Clocks, TLMM Pinmux (GPIO48..51, 161, 162) & Hardware Reset
  for nubia REDMAGIC Astra (NP05J, Qualcomm SM8750 "Sun"/"Pakala").

  All addresses, protocol GUIDs, vtable offsets, rail voltages, clock names,
  and GPIO configurations are binary-verified from NP05J stock firmware:
    - dtbo_35_id0x0.dts  : synaptics_tcm@0 on qupv3_se4_spi (0x00A90000)
                           vdd-supply = L4B (1.800 V), avdd-supply = L14B (3.200 V)
                           Reset = GPIO161 (active low 20 ms, post-reset 200 ms)
                           IRQ   = GPIO162 (active low, pull-up)
    - vendor_boot_5.dts  : rpmh-regulator-ldob4 (0x1B7740 = 1800 mV)
                           rpmh-regulator-ldob14 (0x30D400 = 3200 mV)
                           qupv3_se4_spi_pins = GPIO48..51 (func 1, 6 mA, pull-down)
    - xbl_cfg_1.dts      : pinctrl@f100000 (stride 0x1000), TOP_QUP_1_SE_4
                           se_clock = gcc_qupv3_wrap1_s4_clk
    - CmdDbDxe.efi       : GUID {1C34F691-D33D-4E14-B8F8-32C6C029E95B}, slot[2] QueryAddr
    - RpmhDxe.efi        : GUID {E1D0B573-F29F-495D-9352-CA0DD42A0A74}, RSC_DRV_HLOS = 2,
                           slot[2] IsDrvIdValid, slot[5] CreateHandle,
                           slot[11] ChurnAll, slot[15] IssueCommandSet

  Completely non-fatal on every step so boot can never stall or fault.
**/

#include <Uefi.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/IoLib.h>
#include <Library/TimerLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/EFIClock.h>

/* ============================================================================
 * Binary-Verified Qualcomm CmdDbDxe & RpmhDxe Protocol Interfaces (NP05J)
 * ============================================================================ */

STATIC EFI_GUID mQcomCmdDbProtocolGuid = {
  0x1C34F691, 0xD33D, 0x4E14, { 0xB8, 0xF8, 0x32, 0xC6, 0xC0, 0x29, 0xE9, 0x5B }
};

STATIC EFI_GUID mQcomRpmhProtocolGuid = {
  0xE1D0B573, 0xF29F, 0x495D, { 0x93, 0x52, 0xCA, 0x0D, 0xD4, 0x2A, 0x0A, 0x74 }
};

typedef struct _QCOM_CMD_DB_PROTOCOL QCOM_CMD_DB_PROTOCOL;

typedef EFI_STATUS (EFIAPI *CMD_DB_QUERY_ADDR) (
  IN  QCOM_CMD_DB_PROTOCOL *This,
  IN  CONST CHAR8          *ResId,
  OUT UINT32               *Addr
  );

struct _QCOM_CMD_DB_PROTOCOL {
  UINT64            Revision;    /* +0x00 (0x10000) */
  VOID             *Query;       /* +0x08 slot[1] */
  CMD_DB_QUERY_ADDR QueryAddr;   /* +0x10 slot[2] */
};

/* Binary-verified RpmhDxe.efi (0x2e1c..0x2f44) command set & command layout */
#define RPMH_DRV_HLOS             2U
#define RPMH_SET_ACTIVE           0U
#define RPMH_SET_WAKE_ONLY        1U
#define RPMH_SET_SLEEP            2U

/* VRM regulator register offsets relative to cmd_db base address */
#define VRM_REG_VOLTAGE           0x00U  /* mV */
#define VRM_REG_ENABLE            0x04U  /* 0=off, 1=on */
#define VRM_REG_MODE              0x08U  /* PMIC5 LDO: 7=NPM/HPM, 4=LPM */
#define PMIC5_LDO_MODE_NPM        7U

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

/* Note: Binary-verified RpmhDxe.efi protocol wrappers do NOT take a This pointer! */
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
  UINT64                 Revision;               /* +0x00 (0x10001) */
  VOID                  *Slot1ClientInit;        /* +0x08 */
  RPMH_IS_DRV_ID_VALID   IsDrvIdValid;           /* +0x10 slot[2] */
  VOID                  *Slot3NumTcs;            /* +0x18 */
  VOID                  *Slot4CreateExplicit;    /* +0x20 */
  RPMH_CREATE_HANDLE     CreateHandle;           /* +0x28 slot[5] */
  VOID                  *Slot6CreateInternal;    /* +0x30 */
  VOID                  *Slot7DeleteHandle;      /* +0x38 */
  VOID                  *Slot8;                  /* +0x40 */
  VOID                  *Slot9;                  /* +0x48 */
  VOID                  *Slot10;                 /* +0x50 */
  RPMH_CHURN_ALL         ChurnAll;               /* +0x58 slot[11] */
  VOID                  *Slot12ChurnSingle;      /* +0x60 */
  VOID                  *Slot13FinishAmc;        /* +0x68 */
  VOID                  *Slot14;                 /* +0x70 */
  RPMH_ISSUE_COMMAND_SET IssueCommandSet;        /* +0x78 slot[15] */
} QCOM_RPMH_PROTOCOL;

/* ============================================================================
 * SM8750 TLMM & QUPv3_1 SE4 (SPI4) Verified Hardware Constants
 * ============================================================================ */

#define SM8750_TLMM_GPIO_BASE       0x0F100000ULL
#define TLMM_GPIO_CFG(n)            (SM8750_TLMM_GPIO_BASE + ((UINT64)(n) * 0x1000ULL) + 0x00ULL)
#define TLMM_GPIO_IN_OUT(n)         (SM8750_TLMM_GPIO_BASE + ((UINT64)(n) * 0x1000ULL) + 0x04ULL)

/* QUP1_SE4 SPI4 pins (vendor_boot_5.dts & xbl_cfg_1.dts): GPIO48..51, FUNC=1, 6mA, PULL_DOWN */
#define NP05J_SPI4_GPIO_MISO        48U
#define NP05J_SPI4_GPIO_MOSI        49U
#define NP05J_SPI4_GPIO_CLK         50U
#define NP05J_SPI4_GPIO_CS0         51U
#define TLMM_CFG_QUP1_SE4_SPI       0x00000085U /* PULL=DOWN(1) | FUNC=1<<2 | DRV=2(6mA)<<6 */

/* Touch control GPIOs (dtbo_35_id0x0.dts): Reset=GPIO161 (0xA1), IRQ=GPIO162 (0xA2) */
#define NP05J_TOUCH_GPIO_RESET      161U
#define NP05J_TOUCH_GPIO_IRQ        162U
#define TLMM_CFG_TOUCH_RESET_OUT    0x000002C3U /* PULL=UP(3) | FUNC=0 | DRV=3(8mA)<<6 | OE=1<<9 */
#define TLMM_CFG_TOUCH_IRQ_IN       0x000000C3U /* PULL=UP(3) | FUNC=0 | DRV=3(8mA)<<6 | OE=0 */
#define TLMM_IN_OUT_LOW             0x00000000U
#define TLMM_IN_OUT_HIGH            0x00000002U

/* QUPv3_1 SE4 GENI SPI4 base (vendor_boot_5.dts: spi@a90000) */
#define NP05J_QUP1_SE4_BASE         0x00A90000ULL
#define GENI_FW_REVISION_RO         0x0068ULL

/* Retain RPMh handle globally so L4B/L14B votes remain active into Windows 11 */
STATIC VOID *mRpmhTouchHandle = NULL;

STATIC CONST CHAR8 *mQup1Se4Clocks[] = {
  "gcc_qupv3_wrap_1_m_ahb_clk",
  "gcc_qupv3_wrap_1_s_ahb_clk",
  "gcc_qupv3_wrap1_core_clk",
  "gcc_qupv3_wrap1_core_2x_clk",
  "gcc_qupv3_wrap1_s4_clk"
};

STATIC
VOID
VoteTouchRailsViaRpmh (
  VOID
  )
{
  EFI_STATUS            Status;
  QCOM_CMD_DB_PROTOCOL *CmdDb = NULL;
  QCOM_RPMH_PROTOCOL   *Rpmh  = NULL;
  UINT32                AddrL4b  = 0;
  UINT32                AddrL14b = 0;
  BOOLEAN               DrvValid = FALSE;
  RPMH_COMMAND_SET      CmdSet;
  UINT32                ReqId = 0;
  UINT32                Sets[2] = { RPMH_SET_ACTIVE, RPMH_SET_WAKE_ONLY };
  UINTN                 Idx;

  Status = gBS->LocateProtocol (&mQcomCmdDbProtocolGuid, NULL, (VOID **)&CmdDb);
  if (EFI_ERROR (Status) || CmdDb == NULL || CmdDb->QueryAddr == NULL) {
    DEBUG ((DEBUG_WARN, "[Np05jTouchInitDxe] CmdDbDxe unavailable (%r); skipping L4B/L14B vote.\n", Status));
    return;
  }

  Status = gBS->LocateProtocol (&mQcomRpmhProtocolGuid, NULL, (VOID **)&Rpmh);
  if (EFI_ERROR (Status) || Rpmh == NULL || Rpmh->IsDrvIdValid == NULL ||
      Rpmh->CreateHandle == NULL || Rpmh->IssueCommandSet == NULL) {
    DEBUG ((DEBUG_WARN, "[Np05jTouchInitDxe] RpmhDxe unavailable (%r); skipping L4B/L14B vote.\n", Status));
    return;
  }

  Status = CmdDb->QueryAddr (CmdDb, "ldob4", &AddrL4b);
  if (EFI_ERROR (Status)) {
    AddrL4b = 0;
  }
  Status = CmdDb->QueryAddr (CmdDb, "ldob14", &AddrL14b);
  if (EFI_ERROR (Status)) {
    AddrL14b = 0;
  }

  DEBUG ((DEBUG_INFO, "[Np05jTouchInitDxe] cmd_db: ldob4=0x%08x, ldob14=0x%08x\n", AddrL4b, AddrL14b));
  if (AddrL4b == 0 && AddrL14b == 0) {
    return;
  }

  Status = Rpmh->IsDrvIdValid (RPMH_DRV_HLOS, &DrvValid);
  if (EFI_ERROR (Status) || !DrvValid) {
    DEBUG ((DEBUG_WARN, "[Np05jTouchInitDxe] RPMh HLOS DRV_ID=%u invalid (%r).\n", RPMH_DRV_HLOS, Status));
    return;
  }

  Status = Rpmh->CreateHandle (RPMH_DRV_HLOS, "np05j_tp", &mRpmhTouchHandle);
  if (EFI_ERROR (Status) || mRpmhTouchHandle == NULL) {
    DEBUG ((DEBUG_WARN, "[Np05jTouchInitDxe] RpmhCreateHandle failed (%r).\n", Status));
    return;
  }

  /* Vote L4B (1.800 V VIO) & L14B (3.200 V AVDD) across ACTIVE and WAKE_ONLY sets */
  for (Idx = 0; Idx < ARRAY_SIZE (Sets); Idx++) {
    UINT32 n = 0;
    ZeroMem (&CmdSet, sizeof (CmdSet));
    CmdSet.Set = Sets[Idx];

    if (AddrL4b != 0) {
      CmdSet.Commands[n].Address    = AddrL4b + VRM_REG_VOLTAGE;
      CmdSet.Commands[n].Data       = 1800U;
      CmdSet.Commands[n].Completion = 1U;
      n++;

      CmdSet.Commands[n].Address    = AddrL4b + VRM_REG_MODE;
      CmdSet.Commands[n].Data       = PMIC5_LDO_MODE_NPM;
      CmdSet.Commands[n].Completion = 1U;
      n++;

      CmdSet.Commands[n].Address    = AddrL4b + VRM_REG_ENABLE;
      CmdSet.Commands[n].Data       = 1U;
      CmdSet.Commands[n].Completion = 1U;
      n++;
    }

    if (AddrL14b != 0) {
      CmdSet.Commands[n].Address    = AddrL14b + VRM_REG_VOLTAGE;
      CmdSet.Commands[n].Data       = 3200U;
      CmdSet.Commands[n].Completion = 1U;
      n++;

      CmdSet.Commands[n].Address    = AddrL14b + VRM_REG_MODE;
      CmdSet.Commands[n].Data       = PMIC5_LDO_MODE_NPM;
      CmdSet.Commands[n].Completion = 1U;
      n++;

      CmdSet.Commands[n].Address    = AddrL14b + VRM_REG_ENABLE;
      CmdSet.Commands[n].Data       = 1U;
      CmdSet.Commands[n].Completion = 1U;
      n++;
    }

    CmdSet.NumCommands = n;
    ReqId = 0;
    Status = Rpmh->IssueCommandSet (mRpmhTouchHandle, &CmdSet, &ReqId);
    if (!EFI_ERROR (Status) && Sets[Idx] == RPMH_SET_ACTIVE && ReqId != 0 && Rpmh->ChurnAll != NULL) {
      Rpmh->ChurnAll (mRpmhTouchHandle, ReqId);
    }
    DEBUG ((DEBUG_INFO, "[Np05jTouchInitDxe] RPMh set=%u cmds=%u status=%r req=%u\n",
      Sets[Idx], n, Status, ReqId));
  }

  /* L4B (1.8 V) and L14B (3.2 V) rail ramp overlaps QUP1/QUP2 clock setup before touch reset */
}

STATIC
BOOLEAN
EnableQup1Se4Clocks (
  VOID
  )
{
  EFI_STATUS          Status;
  EFI_CLOCK_PROTOCOL *Clock = NULL;
  UINTN               ClkId;
  UINTN               Idx;
  UINT32              ResultFreq = 0;
  BOOLEAN             AllOk = TRUE;

  Status = gBS->LocateProtocol (&gEfiClockProtocolGuid, NULL, (VOID **)&Clock);
  if (EFI_ERROR (Status) || Clock == NULL) {
    DEBUG ((DEBUG_WARN, "[Np05jTouchInitDxe] EFI_CLOCK_PROTOCOL unavailable (%r).\n", Status));
    return FALSE;
  }

  for (Idx = 0; Idx < ARRAY_SIZE (mQup1Se4Clocks); Idx++) {
    Status = Clock->GetClockID (Clock, mQup1Se4Clocks[Idx], &ClkId);
    if (EFI_ERROR (Status)) {
      DEBUG ((DEBUG_WARN, "[Np05jTouchInitDxe] GetClockID(%a) failed: %r\n", mQup1Se4Clocks[Idx], Status));
      AllOk = FALSE;
      continue;
    }

    /* Set SE4 serial engine root clock to 50 MHz (fallback 19.2 MHz) so SPI4 divides cleanly to 5 MHz */
    if (Idx == 4 && Clock->SetClockFreqHz != NULL) {
      Status = Clock->SetClockFreqHz (Clock, ClkId, 50000000U, EFI_CLOCK_FREQUENCY_HZ_CLOSEST, &ResultFreq);
      if (EFI_ERROR (Status)) {
        Status = Clock->SetClockFreqHz (Clock, ClkId, 19200000U, EFI_CLOCK_FREQUENCY_HZ_CLOSEST, &ResultFreq);
      }
      DEBUG ((DEBUG_INFO, "[Np05jTouchInitDxe] gcc_qupv3_wrap1_s4_clk freq=%u Hz (%r)\n", ResultFreq, Status));
    }

    Status = Clock->EnableClock (Clock, ClkId);
    if (EFI_ERROR (Status)) {
      DEBUG ((DEBUG_WARN, "[Np05jTouchInitDxe] EnableClock(%a) failed: %r\n", mQup1Se4Clocks[Idx], Status));
      AllOk = FALSE;
    }
  }

  /* Also pre-enable Stage 2-3 QUPv3 peripheral clocks (non-fatal) so qci2c8480 (I2CS/I2C5)
   * and qcuart8480 (Bluetooth UAR1 @ 0x00898000) never hit an unclocked ARM64 SEA without qcpep. */
  {
    STATIC CONST CHAR8 *ExtraQupClocks[] = {
      "gcc_qupv3_wrap1_s3_clk",      /* I2CS @ 0x00A8C000 (WCD939x SBUX) */
      "gcc_qupv3_wrap1_s5_clk",      /* I2C5 @ 0x00A94000 (NB7VPQ904M Redriver) */
      "gcc_qupv3_wrap_2_m_ahb_clk",
      "gcc_qupv3_wrap_2_s_ahb_clk",
      "gcc_qupv3_wrap2_core_clk",
      "gcc_qupv3_wrap2_core_2x_clk",
      "gcc_qupv3_wrap2_s6_clk"       /* UAR1 @ 0x00898000 (Bluetooth BTH0) */
    };
    BOOLEAN Qup2S6On = FALSE;
    for (Idx = 0; Idx < ARRAY_SIZE (ExtraQupClocks); Idx++) {
      UINTN ExtraId = 0;
      if (!EFI_ERROR (Clock->GetClockID (Clock, ExtraQupClocks[Idx], &ExtraId))) {
        if ((Idx == 0 || Idx == 1) && Clock->SetClockFreqHz != NULL) {
          Clock->SetClockFreqHz (Clock, ExtraId, 19200000U, EFI_CLOCK_FREQUENCY_HZ_CLOSEST, &ResultFreq);
        } else if (Idx == 6 && Clock->SetClockFreqHz != NULL) {
          /* Exact 7.3728 MHz root clock for WCN7861 BT HSUART14 115200 bps initial HCI sync */
          Clock->SetClockFreqHz (Clock, ExtraId, 7372800U, EFI_CLOCK_FREQUENCY_HZ_CLOSEST, &ResultFreq);
          DEBUG ((DEBUG_INFO, "[Np05jTouchInitDxe] gcc_qupv3_wrap2_s6_clk freq=%u Hz\n", ResultFreq));
        }
        (VOID)Clock->EnableClock (Clock, ExtraId);
        if (Idx == 6 && Clock->IsClockOn != NULL) {
          (VOID)Clock->IsClockOn (Clock, ExtraId, &Qup2S6On);
        }
      }
    }
    if (Qup2S6On) {
      /* Mux TLMM GPIO 24..27 -> qup2_se6_l0..l3 (FUNC=1, 2mA: CTS=none, RTS=pd, TX=pu, RX=none) */
      MmioWrite32 (0x0F118000U, 0x00000004U); /* GPIO 24: CTS */
      MmioWrite32 (0x0F119000U, 0x00000005U); /* GPIO 25: RTS */
      MmioWrite32 (0x0F11A000U, 0x00000007U); /* GPIO 26: TX  */
      MmioWrite32 (0x0F11B000U, 0x00000004U); /* GPIO 27: RX  */

      /* Quiesce sticky boot M_IRQ (0x00C00000) on QUP2_SE6 (0x00898000) so qcuart8480.sys
       * never hits a DIRQL level-triggered IRQ storm on GSIV 493 while the port is closed. */
      UINTN Se6 = 0x00898000U;
      MmioWrite32 (Se6 + 0x620U, 0xFFFFFFFFU); /* M_IRQ_EN_CLEAR */
      MmioWrite32 (Se6 + 0x650U, 0xFFFFFFFFU); /* S_IRQ_EN_CLEAR */
      MmioWrite32 (Se6 + 0x618U, 0xFFFFFFFFU); /* M_IRQ_CLEAR */
      MmioWrite32 (Se6 + 0x648U, 0xFFFFFFFFU); /* S_IRQ_CLEAR */
      MmioWrite32 (Se6 + 0x258U, 0U);          /* DMA_MODE_EN = 0 */
      MmioWrite32 (0x16000280U + (15U * 4U), (1U << 13)); /* GICD_ICPENDR[15] GSIV 493 */
    }
  }

  if (AllOk && Clock->IsClockOn != NULL) {
    BOOLEAN IsOn = FALSE;
    if (!EFI_ERROR (Clock->GetClockID (Clock, "gcc_qupv3_wrap1_s4_clk", &ClkId)) &&
        !EFI_ERROR (Clock->IsClockOn (Clock, ClkId, &IsOn))) {
      AllOk = IsOn;
    }
  }

  return AllOk;
}

STATIC
VOID
ConfigureTouchSpiAndIrqPins (
  VOID
  )
{
  /* 1. Configure QUP1_SE4 SPI4 pins (GPIO48..51 -> qup1_se4_l0..l3, 6 mA, pull-down) */
  MmioWrite32 ((UINTN)TLMM_GPIO_CFG (NP05J_SPI4_GPIO_MISO), TLMM_CFG_QUP1_SE4_SPI);
  MmioWrite32 ((UINTN)TLMM_GPIO_CFG (NP05J_SPI4_GPIO_MOSI), TLMM_CFG_QUP1_SE4_SPI);
  MmioWrite32 ((UINTN)TLMM_GPIO_CFG (NP05J_SPI4_GPIO_CLK),  TLMM_CFG_QUP1_SE4_SPI);
  MmioWrite32 ((UINTN)TLMM_GPIO_CFG (NP05J_SPI4_GPIO_CS0),  TLMM_CFG_QUP1_SE4_SPI);

  /* 2. Configure Touch IRQ (GPIO162) as input with pull-up (active-low ATTN) */
  MmioWrite32 ((UINTN)TLMM_GPIO_CFG (NP05J_TOUCH_GPIO_IRQ), TLMM_CFG_TOUCH_IRQ_IN);
}

EFI_STATUS
EFIAPI
Np05jTouchInitEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE *SystemTable
  )
{
  BOOLEAN ClocksOn;
  UINT64  RailStartTicks;
  UINT64  ResetLowStartTicks;
  UINT64  NowTicks;
  UINT64  ElapsedRailUs;
  UINT64  ElapsedResetUs;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  DEBUG ((DEBUG_INFO, "[Np05jTouchInitDxe] Initializing NP05J touch rails (L4B/L14B), QUP1_SE4 SPI4 clocks & GPIOs...\n"));

  /* 1. Enable L4B (1.8 V VIO) & L14B (3.2 V AVDD) via RPMh VRM */
  VoteTouchRailsViaRpmh ();
  RailStartTicks = GetPerformanceCounter ();

  /* 2. Assert Touch Reset (GPIO161) LOW early so >=20 ms active-low pulse overlaps QUP clock setup */
  MmioWrite32 ((UINTN)TLMM_GPIO_IN_OUT (NP05J_TOUCH_GPIO_RESET), TLMM_IN_OUT_LOW);
  MmioWrite32 ((UINTN)TLMM_GPIO_CFG (NP05J_TOUCH_GPIO_RESET),    TLMM_CFG_TOUCH_RESET_OUT);
  ResetLowStartTicks = GetPerformanceCounter ();

  /* 3. Enable QUPv3_1 SE4 (SPI4 @ 0x00A90000) + Stage 2-3 QUP clocks (~7-10 ms while rails ramp) */
  ClocksOn = EnableQup1Se4Clocks ();

  /* 4. Configure SPI4 pinmux (GPIO48..51) & Touch IRQ (GPIO162) BEFORE releasing nRST HIGH */
  ConfigureTouchSpiAndIrqPins ();

  /* 5. Guarantee BOTH >=5 ms post-rail settle AND >=20 ms total nRST LOW before releasing GPIO161 HIGH */
  NowTicks       = GetPerformanceCounter ();
  ElapsedRailUs  = (NowTicks >= RailStartTicks)
                     ? (GetTimeInNanoSecond (NowTicks - RailStartTicks) / 1000ULL)
                     : 0ULL;
  ElapsedResetUs = (NowTicks >= ResetLowStartTicks)
                     ? (GetTimeInNanoSecond (NowTicks - ResetLowStartTicks) / 1000ULL)
                     : 0ULL;
  {
    UINT64 NeedRailUs  = (ElapsedRailUs < 5000ULL) ? (5000ULL - ElapsedRailUs) : 0ULL;
    UINT64 NeedResetUs = (ElapsedResetUs < 20000ULL) ? (20000ULL - ElapsedResetUs) : 0ULL;
    UINT64 WaitUs      = (NeedResetUs > NeedRailUs) ? NeedResetUs : NeedRailUs;
    if (WaitUs > 0ULL) {
      MicroSecondDelay ((UINTN)WaitUs);
    }
  }
  MmioWrite32 ((UINTN)TLMM_GPIO_IN_OUT (NP05J_TOUCH_GPIO_RESET), TLMM_IN_OUT_HIGH);

  /* Touch IC will finish its 200 ms boot while UEFI continues loading Windows Boot Manager */

  /* 6. Safely inspect GENI SE4 firmware revision if clocks are active */
  if (ClocksOn) {
    UINT32 FwRev = MmioRead32 ((UINTN)(NP05J_QUP1_SE4_BASE + GENI_FW_REVISION_RO));
    UINT32 Proto = (FwRev >> 8) & 0xFFU;
    UINT32 IrqPin = MmioRead32 ((UINTN)TLMM_GPIO_IN_OUT (NP05J_TOUCH_GPIO_IRQ)) & 1U;
    DEBUG ((DEBUG_INFO, "[Np05jTouchInitDxe] QUP1_SE4 ready: GENI_FW_REV=0x%08x (PROTO=%u), GPIO162_IRQ=%u\n",
      FwRev, Proto, IrqPin));
  } else {
    DEBUG ((DEBUG_WARN, "[Np05jTouchInitDxe] QUP1_SE4 clocks not active; skipped GENI probe safely.\n"));
  }

  return EFI_SUCCESS;
}
