/*
 * Np05jCamFront.c — NP05J Front Camera (cam-sensor1: CCI1 M0 GPIO117/118, CSIPHY3 @ 0x0ADAF000, MCLK4 GPIO93)
 * Bare-metal SM8750 CAMSS AVStream NV12 Driver
 *
 * SPDX-License-Identifier: BSD-2-Clause-Patent
 */
#include "np05j_cam_hw.h"
#include "np05j_cam_core.h"

static const NP05J_CAM_CONFIG gFrontCamConfig = {
    L"Np05jCamFront",
    L"\\SystemRoot\\System32\\drivers\\np05j_cam_front.bin",
    1U,                           /* Role: Front */
    NP05J_FRONT_DEFAULT_ROT_DEG,  /* DTBO roll = 270 */

    NP05J_FRONT_SDA_GPIO,         /* GPIO 117 */
    NP05J_FRONT_SCL_GPIO,         /* GPIO 118 */
    NP05J_FRONT_MCLK_GPIO,        /* GPIO 93 (cam_asc_mclk4) */
    NP05J_FRONT_RESET_GPIO,       /* GPIO 7 (CAM_RESET4) */
    NP05J_FRONT_AUX_GPIO,         /* GPIO 4 (DTBO aux) */

    NP05J_FRONT_CSIPHY_BASE,      /* 0x0ADAF000 */
    NP05J_FRONT_CSIPHY_SIZE,      /* 0x2000 */
    NP05J_FRONT_CSID_PHY_SEL,     /* 4 */
    NP05J_FRONT_BIST_RCG_CMD,     /* 0x4070 */
    NP05J_FRONT_BIST_BRANCH,      /* 0x4088 */
    NP05J_FRONT_TIMER_RCG_CMD,    /* 0x10064 */
    NP05J_FRONT_TIMER_BRANCH,     /* 0x1007C */
    NP05J_FRONT_CSIPHY_BRANCH,    /* 0x10080 */

    3U,
    {
        { "ldom5", 1800U, 7U, 1500U }, /* cam_vio  (1.80 V) */
        { "ldom2", 1056U, 7U, 1500U }, /* cam_vdig (1.056 V) */
        { "ldom4", 2800U, 7U, 8000U }, /* cam_vana (2.80 V) */
        { NULL,    0U,    0U, 0U    }
    }
};

NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT  DriverObject,
    _In_ PUNICODE_STRING RegistryPath
    )
{
    return Np05jCamInitializeDriver(DriverObject, RegistryPath, &gFrontCamConfig);
}
