/*
 * Np05jPmicBcIoctl.h — Shared ADSP Battery Charger (MSG_OWNER_BC 0x800A) Raw Bridge Contract
 *
 * Served on \DosDevices\Global\QCOMBATTMGR by patched qcpmicglink8480.sys (v685.13804.20.12+).
 * Consumed by Np05jChargeBypass and Np05jUnifiedThermalGov at PASSIVE_LEVEL.
 */
#pragma once

#ifdef _NTDDK_
#include <ntddk.h>
#else
#include <windows.h>
#include <winioctl.h>
#endif

/* FILE_DEVICE = 0x8009 (QCOMBATTMGR), Function = 0x812, METHOD_BUFFERED, FILE_ANY_ACCESS */
#define IOCTL_NP05J_PMIC_BC_RAW         0x80092048U

/* Supported ADSP MSG_OWNER_BC (0x800A) opcodes via IOCTL_NP05J_PMIC_BC_RAW */
#define NP05J_BC_OP_BATTERY_STATUS_GET  0x30U
#define NP05J_BC_OP_BATTERY_STATUS_SET  0x31U
#define NP05J_BC_OP_USB_STATUS_GET      0x32U
#define NP05J_BC_OP_USB_STATUS_SET      0x33U
#define NP05J_BC_OP_SHUTDOWN_NOTIFY     0x47U

/* MSG_OWNER_BC Battery Property IDs (verified against ZTE qti_battery_charger.c) */
#define NP05J_BC_PROP_BATT_CAPACITY     0x04U
#define NP05J_BC_PROP_CHG_CTRL_LIM      0x0AU
#define NP05J_BC_PROP_BATT_TEMP         0x0CU   /* Real battery NTC in centi-degC (e.g. 3730 = 37.30 C) */
#define NP05J_BC_PROP_CHG_CTRL_EN       0x18U
#define NP05J_BC_PROP_CHG_CTRL_START    0x19U
#define NP05J_BC_PROP_CHG_CTRL_END      0x1AU
#define NP05J_BC_PROP_FCC_USER          0x1EU
#define NP05J_BC_PROP_SCREEN_ON         0x25U
#define NP05J_BC_PROP_PMIC_TEMP         0x26U
#define NP05J_BC_PROP_SMB139X_TEMP1     0x27U
#define NP05J_BC_PROP_SMB139X_TEMP2     0x28U
#define NP05J_BC_PROP_SKIN_TEMP         0x2AU

/* MSG_OWNER_BC USB Property IDs */
#define NP05J_BC_USB_INPUT_CURR_LIMIT   0x05U

#pragma pack(push, 4)
typedef struct _NP05J_PMIC_BC_RAW_REQ {
    ULONG Opcode;
    ULONG BatteryId;
    ULONG PropertyId;
    ULONG Value;
} NP05J_PMIC_BC_RAW_REQ;

typedef struct _NP05J_PMIC_BC_RAW_RESP {
    ULONG Opcode;
    ULONG PropertyId;
    ULONG Value;
    ULONG RetCode;
} NP05J_PMIC_BC_RAW_RESP;
#pragma pack(pop)
