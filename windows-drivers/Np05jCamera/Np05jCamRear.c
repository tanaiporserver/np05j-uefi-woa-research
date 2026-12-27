/*
 * Np05jCamRear.c — NP05J Rear Camera (cam-sensor0: CCI0 M1 GPIO115/116, CSIPHY2 @ 0x0ADAD000, MCLK2 GPIO91)
 * Bare-metal SM8750 CAMSS AVStream NV12 Driver
 *
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
#include "np05j_cam_hw.h"
#include "np05j_cam_core.h"

static const NP05J_CAM_CONFIG gRearCamConfig = {
    L"Np05jCamRear",
    L"\\SystemRoot\\System32\\drivers\\np05j_cam_rear.bin",
    0U,                          /* Role: Rear */
    NP05J_REAR_DEFAULT_ROT_DEG,  /* DTBO roll = 90 */

    NP05J_REAR_SDA_GPIO,         /* GPIO 115 */
    NP05J_REAR_SCL_GPIO,         /* GPIO 116 */
    NP05J_REAR_MCLK_GPIO,        /* GPIO 91 (cam_asc_mclk2) */
    NP05J_REAR_RESET_GPIO,       /* GPIO 3 (CAM_RESET2) */
    NP05J_REAR_VANA_EN_GPIO,     /* GPIO 110 (CAM_VANA1) */

    NP05J_REAR_CSIPHY_BASE,      /* 0x0ADAD000 */
    NP05J_REAR_CSIPHY_SIZE,      /* 0x2000 */
    NP05J_REAR_CSID_PHY_SEL,     /* 3 */
    NP05J_REAR_BIST_RCG_CMD,     /* 0x4038 */
    NP05J_REAR_BIST_BRANCH,      /* 0x4050 */
    NP05J_REAR_TIMER_RCG_CMD,    /* 0x10044 */
    NP05J_REAR_TIMER_BRANCH,     /* 0x1005C */
    NP05J_REAR_CSIPHY_BRANCH,    /* 0x10060 */

    3U,
    {
        { "ldom5", 1800U, 7U, 1500U }, /* cam_vio  (1.80 V) */
        { "ldom1", 1104U, 7U, 1500U }, /* cam_vdig (1.104 V) */
        { "ldom6", 2800U, 7U, 8000U }, /* cam_vaf  (2.80 V) */
        { NULL,    0U,    0U, 0U    }
    }
};

NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
{
    return Np05jCamInitializeDriver(DriverObject, RegistryPath, &gRearCamConfig);
}
